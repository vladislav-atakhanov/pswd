use super::*;

pub(crate) fn upsert_at<B: StorageBackend>(
    backend: &mut B,
    page_store: &mut PageStore,
    root: u64,
    write_generation: u64,
    entry: TreeEntry,
) -> Result<u64> {
    if root == 0 {
        return build_tree(backend, page_store, write_generation, vec![entry]);
    }
    match insert_at(backend, page_store, root, write_generation, entry)? {
        Mutation::Unchanged => Ok(root),
        Mutation::Empty => Err(invalid_node()),
        Mutation::Node { offset, .. } => Ok(offset),
        Mutation::Split {
            offset, sep, right, ..
        } => {
            let node = InternalNode {
                separators: vec![sep],
                children: vec![offset, right],
            };
            page_store.alloc_write(
                backend,
                PageKind::TreeInternal,
                write_generation,
                0,
                &node.encode()?,
            )
        }
    }
}
fn insert_at<B: StorageBackend>(
    backend: &mut B,
    page_store: &mut PageStore,
    offset: u64,
    generation: u64,
    entry: TreeEntry,
) -> Result<Mutation> {
    match read_node(backend, page_store, offset)? {
        Node::Leaf(leaf) => insert_leaf(backend, page_store, generation, leaf, entry),
        Node::Internal(node) => {
            let key = entry.name.normalized().to_owned();
            let index = node
                .separators
                .partition_point(|separator| separator.as_str() <= key.as_str());
            let mutation = insert_at(backend, page_store, node.children[index], generation, entry)?;
            insert_internal(backend, page_store, generation, node, index, mutation)
        }
    }
}

fn insert_leaf<B: StorageBackend>(
    backend: &mut B,
    page_store: &mut PageStore,
    generation: u64,
    mut leaf: LeafNode,
    entry: TreeEntry,
) -> Result<Mutation> {
    let old_min = normalized_min(&leaf.entries);
    match leaf
        .entries
        .binary_search_by(|current| current.name.normalized().cmp(entry.name.normalized()))
    {
        Ok(index) => {
            let current = &leaf.entries[index];
            if current.name.as_str() == entry.name.as_str()
                && current.modified_at == entry.modified_at
                && current.offset == entry.offset
                && current.length == entry.length
            {
                return Ok(Mutation::Unchanged);
            }
            leaf.entries[index] = entry;
        }
        Err(index) => leaf.entries.insert(index, entry),
    }
    let min = min_change(old_min, normalized_min(&leaf.entries));
    match leaf.encode() {
        Ok(plaintext) => {
            let offset =
                page_store.alloc_write(backend, PageKind::TreeLeaf, generation, 0, &plaintext)?;
            Ok(Mutation::Node { offset, min })
        }
        Err(_) => {
            let right_entries = leaf.entries.split_off(leaf.entries.len() / 2);
            let right = LeafNode {
                entries: right_entries,
            };
            let sep = right.entries[0].name.normalized().to_owned();
            let right = page_store.alloc_write(
                backend,
                PageKind::TreeLeaf,
                generation,
                0,
                &right.encode()?,
            )?;
            let left = LeafNode {
                entries: leaf.entries,
            };
            let min = MinUpdate::Now(normalized_min(&left.entries));
            let offset = page_store.alloc_write(
                backend,
                PageKind::TreeLeaf,
                generation,
                0,
                &left.encode()?,
            )?;
            Ok(Mutation::Split {
                offset,
                min,
                sep,
                right,
            })
        }
    }
}

fn insert_internal<B: StorageBackend>(
    backend: &mut B,
    page_store: &mut PageStore,
    generation: u64,
    mut node: InternalNode,
    index: usize,
    mutation: Mutation,
) -> Result<Mutation> {
    let min = match mutation {
        Mutation::Unchanged => return Ok(Mutation::Unchanged),
        Mutation::Empty => return Err(invalid_node()),
        Mutation::Node { offset, min } => {
            node.children[index] = offset;
            update_separator(&mut node, index, &min);
            min_for_parent(&node, index, &min)
        }
        Mutation::Split {
            offset,
            min,
            sep,
            right,
        } => {
            node.children[index] = offset;
            node.children.insert(index + 1, right);
            node.separators.insert(index, sep);
            update_separator(&mut node, index, &min);
            if index == 0 {
                match &min {
                    MinUpdate::Same => MinUpdate::Same,
                    MinUpdate::Now(Some(minimum)) => MinUpdate::Now(Some(minimum.clone())),
                    MinUpdate::Now(None) => MinUpdate::Now(node.separators.first().cloned()),
                }
            } else {
                MinUpdate::Same
            }
        }
    };
    match node.encode() {
        Ok(plaintext) => {
            let offset = page_store.alloc_write(
                backend,
                PageKind::TreeInternal,
                generation,
                0,
                &plaintext,
            )?;
            Ok(Mutation::Node { offset, min })
        }
        Err(_) => split_internal(backend, page_store, generation, node),
    }
}

fn split_internal<B: StorageBackend>(
    backend: &mut B,
    page_store: &mut PageStore,
    generation: u64,
    node: InternalNode,
) -> Result<Mutation> {
    let mid = node.children.len() / 2;
    let sep = node.separators[mid - 1].clone();
    let left = InternalNode {
        separators: node.separators[..mid - 1].to_vec(),
        children: node.children[..mid].to_vec(),
    };
    let right = InternalNode {
        separators: node.separators[mid..].to_vec(),
        children: node.children[mid..].to_vec(),
    };
    let min = MinUpdate::Now(leftmost_min(backend, page_store, &left)?);
    let right = page_store.alloc_write(
        backend,
        PageKind::TreeInternal,
        generation,
        0,
        &right.encode()?,
    )?;
    let offset = page_store.alloc_write(
        backend,
        PageKind::TreeInternal,
        generation,
        0,
        &left.encode()?,
    )?;
    Ok(Mutation::Split {
        offset,
        min,
        sep,
        right,
    })
}

/// Minimum key reachable from the leftmost child, or a safe lower bound when
/// that subtree is empty.
fn leftmost_min<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    node: &InternalNode,
) -> Result<Option<String>> {
    let mut seen = HashSet::new();
    let mut offset = node.children[0];
    let mut fallback = node.separators.first().cloned();
    loop {
        if !seen.insert(offset) {
            return Err(invalid_node());
        }
        match read_node(backend, page_store, offset)? {
            Node::Leaf(leaf) => return Ok(normalized_min(&leaf.entries).or(fallback)),
            Node::Internal(inner) => {
                offset = inner.children[0];
                if let Some(separator) = inner.separators.first() {
                    fallback = Some(separator.clone());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::test_util::*;

    #[test]
    fn path_copy_writes_only_the_path_and_shares_untouched_leaves() {
        let (mut backend, mut store) = store();
        let mut root = 0;
        for index in 0..24 {
            let key = format!("{index:03}-{}", "x".repeat(300));
            root = upsert_at(
                &mut backend,
                &mut store,
                root,
                GENERATION,
                entry(&key, index),
            )
            .unwrap();
        }
        let max_key = format!("{:03}-{}", 23, "x".repeat(300));
        let depth = depth_for(&mut backend, &store, root, &max_key);
        let old_leaves = leaf_offsets(&mut backend, &store, root);
        let old_root = root;
        let before = store.next_offset();

        root = upsert_at(
            &mut backend,
            &mut store,
            root,
            GENERATION,
            entry(&max_key, 999),
        )
        .unwrap();

        let written_bytes = store.next_offset() - before;
        assert!(
            written_bytes <= (depth as u64 + 1) * PAGE_SIZE as u64,
            "wrote {written_bytes} bytes for depth {depth}"
        );
        let new_leaves = leaf_offsets(&mut backend, &store, root);
        let shared = old_leaves
            .iter()
            .filter(|leaf| new_leaves.contains(leaf))
            .count();
        assert!(
            shared >= old_leaves.len() - 1,
            "only {shared}/{} leaves were shared",
            old_leaves.len()
        );
        assert_eq!(
            lookup(&mut backend, &store, root, &max_key)
                .unwrap()
                .unwrap()
                .modified_at,
            999
        );
        // The previous root is still a complete, readable snapshot.
        assert_eq!(
            lookup(&mut backend, &store, old_root, &max_key)
                .unwrap()
                .unwrap()
                .modified_at,
            23
        );
    }
}
