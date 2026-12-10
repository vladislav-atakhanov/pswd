use super::*;
use std::io::Cursor;

pub(super) const KEY: [u8; 32] = [42; 32];
pub(super) const GENERATION: u64 = 7;

pub(super) fn entry(name: &str, modified_at: u32) -> TreeEntry {
    TreeEntry {
        name: PassName::new(name),
        modified_at,
        offset: crate::DATA_START,
        length: name.len() as u64,
    }
}

pub(super) fn store() -> (Cursor<Vec<u8>>, PageStore) {
    let mut backend = Cursor::new(vec![0; crate::DATA_START as usize]);
    let page_store = PageStore::new(&mut backend, &KEY).unwrap();
    (backend, page_store)
}

pub(super) fn write_leaf(
    backend: &mut Cursor<Vec<u8>>,
    store: &mut PageStore,
    node: &LeafNode,
) -> u64 {
    store
        .alloc_write(
            backend,
            PageKind::TreeLeaf,
            GENERATION,
            0,
            &node.encode().unwrap(),
        )
        .unwrap()
}

pub(super) fn depth_for(
    backend: &mut Cursor<Vec<u8>>,
    store: &PageStore,
    root: u64,
    key: &str,
) -> usize {
    let mut offset = root;
    let mut depth = 0;
    loop {
        depth += 1;
        match read_node(backend, store, offset).unwrap() {
            Node::Leaf(_) => return depth,
            Node::Internal(node) => {
                let index = node
                    .separators
                    .partition_point(|separator| separator.as_str() <= key);
                offset = node.children[index];
            }
        }
    }
}

pub(super) fn leaf_offsets(
    backend: &mut Cursor<Vec<u8>>,
    store: &PageStore,
    root: u64,
) -> Vec<u64> {
    let mut leaves = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![root];
    while let Some(offset) = stack.pop() {
        if offset == 0 || !seen.insert(offset) {
            continue;
        }
        match read_node(backend, store, offset).unwrap() {
            Node::Leaf(_) => leaves.push(offset),
            Node::Internal(node) => stack.extend(node.children),
        }
    }
    leaves.sort_unstable();
    leaves
}
