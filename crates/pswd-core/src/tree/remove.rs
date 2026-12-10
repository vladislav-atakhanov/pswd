use super::*;

pub(crate) fn remove_at<B: StorageBackend>(
    backend: &mut B,
    page_store: &mut PageStore,
    root: u64,
    write_generation: u64,
    name: &str,
) -> Result<u64> {
    if root == 0 {
        return Ok(0);
    }
    let root = match remove_node(backend, page_store, root, write_generation, name)? {
        Mutation::Unchanged => return Ok(root),
        Mutation::Node { offset, .. } => offset,
        Mutation::Empty => return Ok(0),
        // Removal never grows a node, so a split cannot happen.
        Mutation::Split { .. } => return Err(invalid_node()),
    };
    let mut root = root;
    loop {
        match read_node(backend, page_store, root)? {
            Node::Internal(node) if node.children.len() == 1 => root = node.children[0],
            _ => return Ok(root),
        }
    }
}
fn remove_node<B: StorageBackend>(
    backend: &mut B,
    page_store: &mut PageStore,
    offset: u64,
    generation: u64,
    name: &str,
) -> Result<Mutation> {
    match read_node(backend, page_store, offset)? {
        Node::Leaf(leaf) => remove_leaf(backend, page_store, generation, leaf, name),
        Node::Internal(mut node) => {
            let key = name.to_lowercase();
            let index = node
                .separators
                .partition_point(|separator| separator.as_str() <= key.as_str());
            let mutation =
                remove_node(backend, page_store, node.children[index], generation, name)?;
            let min = match mutation {
                Mutation::Unchanged => return Ok(Mutation::Unchanged),
                Mutation::Empty => {
                    let new_min = if index == 0 {
                        node.separators.first().cloned()
                    } else {
                        None
                    };
                    node.children.remove(index);
                    if !node.separators.is_empty() {
                        node.separators.remove(if index < node.separators.len() {
                            index
                        } else {
                            index - 1
                        });
                    }
                    if node.children.is_empty() {
                        return Ok(Mutation::Empty);
                    }
                    let min = if index == 0 {
                        MinUpdate::Now(new_min)
                    } else {
                        MinUpdate::Same
                    };
                    if node.children.len() > 1 {
                        let merge_index = index.saturating_sub(1).min(node.children.len() - 2);
                        merge_children(backend, page_store, generation, &mut node, merge_index)?;
                    }
                    if node.children.len() == 1 {
                        return Ok(Mutation::Node {
                            offset: node.children[0],
                            min,
                        });
                    }
                    min
                }
                Mutation::Node { offset, min } => {
                    node.children[index] = offset;
                    update_separator(&mut node, index, &min);
                    let min = min_for_parent(&node, index, &min);
                    if index > 0 {
                        merge_children(backend, page_store, generation, &mut node, index - 1)?;
                    }
                    if index < node.children.len() - 1 {
                        merge_children(backend, page_store, generation, &mut node, index)?;
                    }
                    min
                }
                Mutation::Split { .. } => return Err(invalid_node()),
            };
            if node.children.len() == 1 {
                return Ok(Mutation::Node {
                    offset: node.children[0],
                    min,
                });
            }
            let plaintext = node.encode()?;
            let offset = page_store.alloc_write(
                backend,
                PageKind::TreeInternal,
                generation,
                0,
                &plaintext,
            )?;
            Ok(Mutation::Node { offset, min })
        }
    }
}

fn remove_leaf<B: StorageBackend>(
    backend: &mut B,
    page_store: &mut PageStore,
    generation: u64,
    mut leaf: LeafNode,
    name: &str,
) -> Result<Mutation> {
    let key = name.to_lowercase();
    let old_min = normalized_min(&leaf.entries);
    let Ok(index) = leaf
        .entries
        .binary_search_by(|entry| entry.name.normalized().cmp(&key))
    else {
        return Ok(Mutation::Unchanged);
    };
    leaf.entries.remove(index);
    if leaf.entries.is_empty() {
        return Ok(Mutation::Empty);
    }
    let min = min_change(old_min, normalized_min(&leaf.entries));
    let plaintext = leaf.encode()?;
    let offset = page_store.alloc_write(backend, PageKind::TreeLeaf, generation, 0, &plaintext)?;
    Ok(Mutation::Node { offset, min })
}

fn merge_children<B: StorageBackend>(
    backend: &mut B,
    page_store: &mut PageStore,
    generation: u64,
    parent: &mut InternalNode,
    left_index: usize,
) -> Result<bool> {
    let left = read_node(backend, page_store, parent.children[left_index])?;
    let right = read_node(backend, page_store, parent.children[left_index + 1])?;
    let (kind, plaintext) = match (left, right) {
        (Node::Leaf(mut left), Node::Leaf(right)) => {
            left.entries.extend(right.entries);
            match left.encode() {
                Ok(plaintext) => (PageKind::TreeLeaf, plaintext),
                Err(_) => return Ok(false),
            }
        }
        (Node::Internal(mut left), Node::Internal(right)) => {
            left.separators.push(parent.separators[left_index].clone());
            left.separators.extend(right.separators);
            left.children.extend(right.children);
            match left.encode() {
                Ok(plaintext) => (PageKind::TreeInternal, plaintext),
                Err(_) => return Ok(false),
            }
        }
        _ => return Ok(false),
    };
    let offset = page_store.alloc_write(backend, kind, generation, 0, &plaintext)?;
    parent.children[left_index] = offset;
    parent.children.remove(left_index + 1);
    parent.separators.remove(left_index);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::test_util::*;

    #[test]
    fn deleting_leftmost_leaf_keeps_parent_separators_valid() {
        let (mut backend, mut store) = store();
        let mut root = 0;
        for index in 0..12 {
            root = upsert_at(
                &mut backend,
                &mut store,
                root,
                GENERATION,
                entry(&format!("{index:03}-{}", "x".repeat(700)), index),
            )
            .unwrap();
        }
        for index in 0..12 {
            root = remove_at(
                &mut backend,
                &mut store,
                root,
                GENERATION,
                &format!("{index:03}-{}", "x".repeat(700)),
            )
            .unwrap();
            assert_eq!(
                scan_prefix(&mut backend, &store, root, "").unwrap().len(),
                11 - index as usize
            );
        }
        assert_eq!(root, 0);
    }

    #[test]
    fn inserting_and_removing_a_new_minimum_keeps_lookups_correct() {
        let (mut backend, mut store) = store();
        let mut root = 0;
        for index in 0..30 {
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
        let new_min = format!("000-{}", "0".repeat(300));
        root = upsert_at(
            &mut backend,
            &mut store,
            root,
            GENERATION,
            entry(&new_min, 100),
        )
        .unwrap();
        assert_eq!(
            lookup(&mut backend, &store, root, &new_min)
                .unwrap()
                .unwrap()
                .modified_at,
            100
        );
        for index in 0..30 {
            let key = format!("{index:03}-{}", "x".repeat(300));
            assert!(lookup(&mut backend, &store, root, &key).unwrap().is_some());
        }

        root = remove_at(&mut backend, &mut store, root, GENERATION, &new_min).unwrap();
        assert!(
            lookup(&mut backend, &store, root, &new_min)
                .unwrap()
                .is_none()
        );
        let first = format!("000-{}", "x".repeat(300));
        root = remove_at(&mut backend, &mut store, root, GENERATION, &first).unwrap();
        assert!(
            lookup(&mut backend, &store, root, &first)
                .unwrap()
                .is_none()
        );
        assert!(
            lookup(
                &mut backend,
                &store,
                root,
                &format!("001-{}", "x".repeat(300))
            )
            .unwrap()
            .is_some()
        );
    }
}
