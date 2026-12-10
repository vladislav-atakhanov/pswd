use std::{
    collections::HashSet,
    io::{Error, ErrorKind, Result},
};

use crate::{MAX_PLAINTEXT, PAGE_SIZE, PageKind, PageStore, PassName, StorageBackend};

mod build;
mod insert;
mod node;
mod remove;
mod scan;
#[cfg(test)]
mod test_util;

pub(crate) use build::build_tree;
pub(crate) use insert::upsert_at;
pub(crate) use node::{InternalNode, LeafNode, TreeEntry};
use node::{invalid_input, invalid_node, valid_entry_offset};
pub(crate) use remove::remove_at;
pub(crate) use scan::{live_bytes, lookup, oldest, scan_prefix, scan_prefix_iter};

const U16_LEN: usize = 2;
const U64_LEN: usize = 8;
const ENTRY_META_LEN: usize = 4 + U64_LEN + U64_LEN;

enum Node {
    Leaf(LeafNode),
    Internal(InternalNode),
}

enum Mutation {
    Unchanged,
    Empty,
    Node {
        offset: u64,
        min: MinUpdate,
    },
    Split {
        offset: u64,
        min: MinUpdate,
        sep: String,
        right: u64,
    },
}

enum MinUpdate {
    Same,
    Now(Option<String>),
}

fn read_node<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    offset: u64,
) -> Result<Node> {
    match page_store.read(backend, offset, PageKind::TreeLeaf, 0) {
        Ok(plaintext) => Ok(Node::Leaf(LeafNode::decode(&plaintext)?)),
        Err(error) if error.kind() == ErrorKind::InvalidData => {
            let plaintext = page_store.read(backend, offset, PageKind::TreeInternal, 0)?;
            Ok(Node::Internal(InternalNode::decode(&plaintext)?))
        }
        Err(error) => Err(error),
    }
}

fn normalized_min(entries: &[TreeEntry]) -> Option<String> {
    entries
        .first()
        .map(|entry| entry.name.normalized().to_owned())
}

fn min_change(old: Option<String>, new: Option<String>) -> MinUpdate {
    if old == new {
        MinUpdate::Same
    } else {
        MinUpdate::Now(new)
    }
}

fn update_separator(node: &mut InternalNode, index: usize, min: &MinUpdate) {
    if index > 0
        && let MinUpdate::Now(Some(minimum)) = min
    {
        node.separators[index - 1] = minimum.clone();
    }
}

/// The minimum update to report to a parent, given the child at `index`.
fn min_for_parent(node: &InternalNode, index: usize, child: &MinUpdate) -> MinUpdate {
    if index != 0 {
        return MinUpdate::Same;
    }
    match child {
        MinUpdate::Same => MinUpdate::Same,
        MinUpdate::Now(Some(minimum)) => MinUpdate::Now(Some(minimum.clone())),
        // An empty first child has no minimum; the separator is a safe lower bound.
        MinUpdate::Now(None) => MinUpdate::Now(node.separators.first().cloned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::test_util::*;

    #[test]
    fn mutations_replace_case_insensitively_and_preserve_noops() {
        let (mut backend, mut store) = store();
        let root = upsert_at(&mut backend, &mut store, 0, GENERATION, entry("Alpha", 4)).unwrap();
        assert_ne!(root, 0);
        assert_eq!(
            lookup(&mut backend, &store, root, "alpha")
                .unwrap()
                .unwrap()
                .name
                .as_str(),
            "Alpha"
        );

        let before = store.next_offset();
        assert_eq!(
            upsert_at(
                &mut backend,
                &mut store,
                root,
                GENERATION,
                entry("Alpha", 4)
            )
            .unwrap(),
            root
        );
        assert_eq!(store.next_offset(), before);
        assert_eq!(
            remove_at(&mut backend, &mut store, root, GENERATION, "missing").unwrap(),
            root
        );
        assert_eq!(store.next_offset(), before);

        let replaced = upsert_at(
            &mut backend,
            &mut store,
            root,
            GENERATION,
            entry("aLPHa", 9),
        )
        .unwrap();
        let current = lookup(&mut backend, &store, replaced, "ALPHA")
            .unwrap()
            .unwrap();
        assert_eq!(current.name.as_str(), "aLPHa");
        assert_eq!(current.modified_at, 9);
        let empty = remove_at(&mut backend, &mut store, replaced, GENERATION, "alpha").unwrap();
        assert_eq!(empty, 0);
        assert!(
            lookup(&mut backend, &store, empty, "alpha")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn mutations_split_and_shrink() {
        let (mut backend, mut store) = store();
        let mut root = 0;
        // Long keys keep internal fanout small, exercising multiple internal levels too.
        for index in 0..36 {
            let key = format!("{:03}-{}", index, "x".repeat(700));
            root = upsert_at(
                &mut backend,
                &mut store,
                root,
                GENERATION,
                entry(&key, index),
            )
            .unwrap();
        }
        let entries = scan_prefix(&mut backend, &store, root, "").unwrap();
        assert_eq!(entries.len(), 36);
        assert!(root != 0);
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            (0..36)
                .map(|index| format!("{index:03}-{}", "x".repeat(700)))
                .collect::<Vec<_>>()
        );

        for index in 0..35 {
            let key = format!("{:03}-{}", index, "x".repeat(700));
            root = remove_at(&mut backend, &mut store, root, GENERATION, &key).unwrap();
        }
        assert_eq!(
            scan_prefix(&mut backend, &store, root, "").unwrap().len(),
            1
        );
        root = remove_at(
            &mut backend,
            &mut store,
            root,
            GENERATION,
            &format!("035-{}", "x".repeat(700)),
        )
        .unwrap();
        assert_eq!(root, 0);
        assert_eq!(
            scan_prefix(&mut backend, &store, root, "").unwrap().len(),
            0
        );
        assert!(oldest(&mut backend, &store, root).unwrap().is_none());
    }

    #[test]
    fn deterministic_mutations_match_map() {
        use std::collections::BTreeMap;
        let (mut backend, mut store) = store();
        let mut root = 0;
        let mut expected = BTreeMap::<String, (String, u32, u64, u64)>::new();
        let mut state = 0x1234_5678u32;
        for step in 0..120u32 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let id = state % 30;
            let key = format!("Key-{id:02}");
            if state & 3 == 0 {
                let before = root;
                let before_offset = store.next_offset();
                root = remove_at(
                    &mut backend,
                    &mut store,
                    root,
                    GENERATION,
                    &format!("KEY-{id:02}"),
                )
                .unwrap();
                assert_eq!(
                    expected.remove(&format!("key-{id:02}")).is_some(),
                    before != root
                );
                if before == root {
                    assert_eq!(store.next_offset(), before_offset);
                }
            } else {
                let value = entry(&key, step);
                let key_norm = key.to_lowercase();
                let same = expected.get(&key_norm).is_some_and(|old| {
                    old == &(key.clone(), step, crate::DATA_START, key.len() as u64)
                });
                let before_offset = store.next_offset();
                let old_root = root;
                root = upsert_at(&mut backend, &mut store, root, GENERATION, value).unwrap();
                expected.insert(
                    key_norm,
                    (key.clone(), step, crate::DATA_START, key.len() as u64),
                );
                if same {
                    assert_eq!(root, old_root);
                    assert_eq!(store.next_offset(), before_offset);
                }
            }
            let entries = scan_prefix(&mut backend, &store, root, "").unwrap();
            assert_eq!(entries.len(), expected.len());
            for (normalized, (original, modified_at, offset, length)) in &expected {
                let actual = lookup(&mut backend, &store, root, normalized)
                    .unwrap()
                    .unwrap();
                assert_eq!(actual.name.as_str(), original);
                assert_eq!(
                    (actual.modified_at, actual.offset, actual.length),
                    (*modified_at, *offset, *length)
                );
            }
            assert_eq!(
                entries
                    .iter()
                    .map(|entry| entry.name.normalized())
                    .collect::<Vec<_>>(),
                expected.keys().map(String::as_str).collect::<Vec<_>>()
            );
            assert_eq!(
                oldest(&mut backend, &store, root)
                    .unwrap()
                    .map(|entry| entry.modified_at),
                expected.values().map(|entry| entry.1).min()
            );
        }
    }
}
