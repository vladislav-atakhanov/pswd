use super::*;

pub(crate) fn lookup<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    root: u64,
    query: &str,
) -> Result<Option<TreeEntry>> {
    let query = query.to_lowercase();
    let Some(leaf) = descend(backend, page_store, root, &query)? else {
        return Ok(None);
    };
    Ok(leaf
        .entries
        .binary_search_by(|entry| entry.name.normalized().cmp(&query))
        .ok()
        .map(|index| leaf.entries[index].clone()))
}

pub(crate) fn scan_prefix<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    root: u64,
    query: &str,
) -> Result<Vec<TreeEntry>> {
    scan_prefix_iter(backend, page_store.clone(), root, query)?.collect()
}

/// Lazily walks the tree from the child that can contain `prefix`, holding one
/// leaf at a time, until the sorted keys can no longer match it.
pub(crate) fn scan_prefix_iter<'a, B: StorageBackend>(
    backend: &'a mut B,
    page_store: PageStore,
    root: u64,
    query: &str,
) -> Result<PrefixScan<'a, B>> {
    let file_len = backend.len()?;
    Ok(PrefixScan {
        backend,
        page_store,
        prefix: query.to_lowercase(),
        file_len,
        page_bytes: 0,
        previous: None,
        stack: if root == 0 {
            Vec::new()
        } else {
            vec![(root, 1)]
        },
        leaf: Vec::new().into_iter(),
        done: false,
    })
}

pub(crate) struct PrefixScan<'a, B: StorageBackend> {
    backend: &'a mut B,
    page_store: PageStore,
    prefix: String,
    file_len: u64,
    page_bytes: u64,
    previous: Option<String>,
    stack: Vec<(u64, usize)>,
    leaf: std::vec::IntoIter<TreeEntry>,
    done: bool,
}

impl<B: StorageBackend> Iterator for PrefixScan<'_, B> {
    type Item = Result<TreeEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.done {
                return None;
            }
            if let Some(entry) = self.leaf.next() {
                let key = entry.name.normalized();
                if self
                    .previous
                    .as_deref()
                    .is_some_and(|previous| previous >= key)
                {
                    self.done = true;
                    return Some(Err(invalid_node()));
                }
                self.previous = Some(key.to_owned());
                if key < self.prefix.as_str() {
                    continue;
                }
                if !key.starts_with(self.prefix.as_str()) {
                    self.done = true;
                    return None;
                }
                return Some(Ok(entry));
            }
            let Some((offset, depth)) = self.stack.pop() else {
                self.done = true;
                return None;
            };
            if offset == 0 {
                continue;
            }
            if depth > MAX_TREE_DEPTH {
                self.done = true;
                return Some(Err(invalid_node()));
            }
            let page_len = match self.page_store.stored_len(&mut *self.backend, offset) {
                Ok(page_len) => page_len,
                Err(error) => {
                    self.done = true;
                    return Some(Err(error));
                }
            };
            self.page_bytes = match self.page_bytes.checked_add(page_len) {
                Some(total) if total <= self.file_len => total,
                _ => {
                    self.done = true;
                    return Some(Err(invalid_node()));
                }
            };
            match read_node(&mut *self.backend, &self.page_store, offset) {
                Ok(Node::Leaf(leaf)) => self.leaf = leaf.entries.into_iter(),
                Ok(Node::Internal(node)) => {
                    let start = node
                        .separators
                        .partition_point(|separator| separator.as_str() <= self.prefix.as_str());
                    self.stack.extend(
                        node.children[start..]
                            .iter()
                            .rev()
                            .map(|&child| (child, depth + 1)),
                    );
                }
                Err(error) => {
                    self.done = true;
                    return Some(Err(error));
                }
            }
        }
    }
}

/// Deepest tree accepted while reading. The writer keeps the tree balanced with
/// at least two children per internal node, so even a u64-sized vault cannot
/// legitimately exceed this.
pub(super) const MAX_TREE_DEPTH: usize = 64;

/// Walks leaves in key order through the tree (not the leaf links), validating
/// that keys are strictly increasing. Returns the summed stored length of the
/// visited pages.
///
/// Deliberately keeps no set of visited offsets: a cycle or a node that repeats
/// a child exhausts the depth or byte budget and is rejected as corruption.
fn walk_entries<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    root: u64,
    visit: &mut dyn FnMut(&TreeEntry) -> Result<()>,
) -> Result<u64> {
    if root == 0 {
        return Ok(0);
    }
    let file_len = backend.len()?;
    let mut page_bytes = 0u64;
    let mut previous: Option<String> = None;
    let mut stack = vec![(root, 1usize)];
    while let Some((offset, depth)) = stack.pop() {
        if offset == 0 {
            continue;
        }
        if depth > MAX_TREE_DEPTH {
            return Err(invalid_node());
        }
        // Live pages never add up to more bytes than the whole file, so this
        // bounds the walk without remembering every offset.
        page_bytes = page_bytes
            .checked_add(page_store.stored_len(backend, offset)?)
            .filter(|total| *total <= file_len)
            .ok_or_else(invalid_node)?;
        match read_node(backend, page_store, offset)? {
            Node::Leaf(leaf) => {
                for entry in &leaf.entries {
                    let key = entry.name.normalized();
                    if previous.as_deref().is_some_and(|previous| previous >= key) {
                        return Err(invalid_node());
                    }
                    previous = Some(key.to_owned());
                    visit(entry)?;
                }
            }
            Node::Internal(node) => {
                stack.extend(
                    node.children
                        .into_iter()
                        .rev()
                        .map(|child| (child, depth + 1)),
                );
            }
        }
    }
    Ok(page_bytes)
}

/// Counts the bytes reachable from `root`: the header and commit slots, the
/// tree pages, and the data records referenced by the live entries.
pub(crate) fn live_bytes<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    root: u64,
) -> Result<u64> {
    let file_len = backend.len()?;
    let mut data_bytes = 0u64;
    let page_bytes = walk_entries(backend, page_store, root, &mut |entry| {
        if entry.length == 0 {
            return Ok(());
        }
        let stored = crate::data::stored_len(entry.length);
        let end = entry.offset.checked_add(stored).ok_or_else(invalid_node)?;
        if entry.offset < crate::DATA_START || end > file_len {
            return Err(invalid_node());
        }
        data_bytes = data_bytes.checked_add(stored).ok_or_else(invalid_node)?;
        Ok(())
    })?;
    let total = crate::DATA_START
        .checked_add(page_bytes)
        .and_then(|total| total.checked_add(data_bytes))
        .filter(|total| *total <= file_len)
        .ok_or_else(invalid_node)?;
    Ok(total)
}

pub(crate) fn oldest<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    root: u64,
) -> Result<Option<TreeEntry>> {
    let mut best: Option<TreeEntry> = None;
    walk_entries(backend, page_store, root, &mut |entry| {
        if best
            .as_ref()
            .is_none_or(|current| entry.modified_at < current.modified_at)
        {
            best = Some(entry.clone());
        }
        Ok(())
    })?;
    Ok(best)
}

fn descend<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    mut offset: u64,
    key: &str,
) -> Result<Option<LeafNode>> {
    if offset == 0 {
        return Ok(None);
    }
    let mut seen = HashSet::new();
    loop {
        if !seen.insert(offset) {
            return Err(invalid_node());
        }
        match read_node(backend, page_store, offset)? {
            Node::Leaf(leaf) => return Ok(Some(leaf)),
            Node::Internal(node) => {
                let index = node
                    .separators
                    .partition_point(|separator| separator.as_str() <= key);
                offset = node.children[index];
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::test_util::*;
    use std::io::Cursor;

    #[test]
    fn lookup_and_prefix_scan_follow_internal_and_leaf_links() {
        let (mut backend, mut store) = store();
        let right = write_leaf(
            &mut backend,
            &mut store,
            &LeafNode {
                entries: vec![entry("Beta", 2), entry("Betamax", 1), entry("Zulu", 0)],
            },
        );
        let left = write_leaf(
            &mut backend,
            &mut store,
            &LeafNode {
                entries: vec![entry("Alpha", 4), entry("Baker", 3)],
            },
        );
        let root = store
            .alloc_write(
                &mut backend,
                PageKind::TreeInternal,
                GENERATION,
                0,
                &InternalNode {
                    separators: vec!["beta".into()],
                    children: vec![left, right],
                }
                .encode()
                .unwrap(),
            )
            .unwrap();

        assert_eq!(
            lookup(&mut backend, &store, root, "bEtA")
                .unwrap()
                .unwrap()
                .name
                .as_str(),
            "Beta"
        );
        assert!(
            lookup(&mut backend, &store, root, "missing")
                .unwrap()
                .is_none()
        );
        let names: Vec<_> = scan_prefix(&mut backend, &store, root, "be")
            .unwrap()
            .into_iter()
            .map(|entry| entry.name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["Beta", "Betamax"]);
        assert_eq!(
            oldest(&mut backend, &store, root)
                .unwrap()
                .unwrap()
                .name
                .as_str(),
            "Zulu"
        );
    }

    #[test]
    fn corrupted_pages_and_tree_cycles_are_rejected() {
        let (mut backend, mut store) = store();
        let leaf = write_leaf(
            &mut backend,
            &mut store,
            &LeafNode {
                entries: vec![entry("A", 0)],
            },
        );
        let mut corrupted = backend.get_ref().clone();
        corrupted[leaf as usize + 40] ^= 1;
        assert_eq!(
            lookup(&mut Cursor::new(corrupted), &store, leaf, "a")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );

        let offset = store.next_offset();
        let cyclic = InternalNode {
            separators: vec!["b".into()],
            children: vec![offset, offset],
        };
        assert_eq!(
            store
                .alloc_write(
                    &mut backend,
                    PageKind::TreeInternal,
                    GENERATION,
                    0,
                    &cyclic.encode().unwrap(),
                )
                .unwrap(),
            offset
        );
        assert_eq!(
            scan_prefix(&mut backend, &store, offset, "")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn live_bytes_and_oldest_reject_cyclic_trees() {
        let (mut backend, mut store) = store();
        let offset = store.next_offset();
        let cyclic = InternalNode {
            separators: vec!["b".into()],
            children: vec![offset, offset],
        };
        store
            .alloc_write(
                &mut backend,
                PageKind::TreeInternal,
                GENERATION,
                0,
                &cyclic.encode().unwrap(),
            )
            .unwrap();

        assert_eq!(
            live_bytes(&mut backend, &store, offset).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            oldest(&mut backend, &store, offset).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn live_bytes_rejects_a_tree_deeper_than_the_limit() {
        let (mut backend, mut store) = store();
        let leaf = write_leaf(
            &mut backend,
            &mut store,
            &LeafNode {
                entries: vec![entry("a", 0)],
            },
        );
        let mut root = leaf;
        for _ in 0..=MAX_TREE_DEPTH {
            let node = InternalNode {
                separators: vec!["z".into()],
                children: vec![root, leaf],
            };
            root = store
                .alloc_write(
                    &mut backend,
                    PageKind::TreeInternal,
                    GENERATION,
                    0,
                    &node.encode().unwrap(),
                )
                .unwrap();
        }

        assert_eq!(
            live_bytes(&mut backend, &store, root).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn live_bytes_rejects_entry_data_outside_the_file() {
        let (mut backend, mut store) = store();
        let leaf = write_leaf(
            &mut backend,
            &mut store,
            &LeafNode {
                entries: vec![TreeEntry {
                    name: PassName::new("a"),
                    modified_at: 0,
                    offset: crate::DATA_START,
                    length: u64::MAX,
                }],
            },
        );

        assert_eq!(
            live_bytes(&mut backend, &store, leaf).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn scan_prefix_order_survives_a_series_of_edits() {
        use std::collections::BTreeMap;
        let (mut backend, mut store) = store();
        let mut root = 0;
        let mut expected = BTreeMap::new();
        for index in 0..20 {
            let name = format!("Key-{index:02}");
            root = upsert_at(
                &mut backend,
                &mut store,
                root,
                GENERATION,
                entry(&name, index),
            )
            .unwrap();
            expected.insert(name.to_lowercase(), name);
        }
        for index in (0..20).step_by(2) {
            let name = format!("Key-{index:02}");
            root = remove_at(&mut backend, &mut store, root, GENERATION, &name).unwrap();
            expected.remove(&name.to_lowercase());
        }
        for index in (1..20).step_by(4) {
            let name = format!("Key-{index:02}");
            root = upsert_at(
                &mut backend,
                &mut store,
                root,
                GENERATION,
                entry(&name, 100 + index),
            )
            .unwrap();
        }
        let got: Vec<_> = scan_prefix(&mut backend, &store, root, "key-")
            .unwrap()
            .into_iter()
            .map(|entry| entry.name.normalized().to_owned())
            .collect();
        assert_eq!(got, expected.keys().cloned().collect::<Vec<_>>());
        assert_eq!(
            scan_prefix(&mut backend, &store, root, "key-1")
                .unwrap()
                .len(),
            expected
                .keys()
                .filter(|key| key.starts_with("key-1"))
                .count()
        );
    }

    #[test]
    fn scan_prefix_iter_yields_matches_lazily_in_order() {
        let (mut backend, mut store) = store();
        let mut root = 0;
        let mut expected = Vec::new();
        for index in 0..20 {
            let name = format!("Key-{index:02}");
            root = upsert_at(
                &mut backend,
                &mut store,
                root,
                GENERATION,
                entry(&name, index),
            )
            .unwrap();
            expected.push(name.to_lowercase());
        }
        expected.sort();

        let got: Vec<_> = scan_prefix_iter(&mut backend, store.clone(), root, "key-")
            .unwrap()
            .map(|entry| entry.unwrap().name.normalized().to_owned())
            .collect();
        assert_eq!(got, expected);

        let first: Vec<_> = scan_prefix_iter(&mut backend, store.clone(), root, "key-")
            .unwrap()
            .take(3)
            .map(|entry| entry.unwrap().name.normalized().to_owned())
            .collect();
        assert_eq!(first, expected[..3]);

        assert!(
            scan_prefix_iter(&mut backend, store, root, "zzz")
                .unwrap()
                .next()
                .is_none()
        );
    }
}
