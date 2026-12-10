use super::*;

#[derive(Clone)]
struct ChildRef {
    offset: u64,
    minimum: String,
}

pub(crate) fn build_tree<B: StorageBackend>(
    backend: &mut B,
    page_store: &mut PageStore,
    generation: u64,
    entries: Vec<TreeEntry>,
) -> Result<u64> {
    if entries.is_empty() {
        return Ok(0);
    }
    let mut chunks: Vec<Vec<TreeEntry>> = Vec::new();
    let mut chunk = Vec::new();
    let mut chunk_size = U16_LEN;
    for entry in entries {
        let name_len = u16::try_from(entry.name.as_str().len()).map_err(|_| invalid_input())?;
        if !valid_entry_offset(entry.offset, entry.length)
            || chunk
                .last()
                .is_some_and(|last: &TreeEntry| last.name.normalized() >= entry.name.normalized())
        {
            return Err(invalid_input());
        }
        let entry_size = U16_LEN + name_len as usize + ENTRY_META_LEN;
        if chunk.len() == u16::MAX as usize || chunk_size + entry_size > MAX_PLAINTEXT {
            if chunk.is_empty() {
                return Err(invalid_input());
            }
            chunks.push(std::mem::take(&mut chunk));
            chunk_size = U16_LEN;
            if chunk_size + entry_size > MAX_PLAINTEXT {
                return Err(invalid_input());
            }
        }
        chunk_size += entry_size;
        chunk.push(entry);
    }
    if !chunk.is_empty() {
        chunks.push(chunk);
    }

    let mut level = Vec::with_capacity(chunks.len());
    for entries in chunks {
        let node = LeafNode { entries };
        let offset =
            page_store.alloc_write(backend, PageKind::TreeLeaf, generation, 0, &node.encode()?)?;
        level.push(ChildRef {
            offset,
            minimum: node.entries[0].name.normalized().to_owned(),
        });
    }

    while level.len() > 1 {
        let mut groups: Vec<Vec<ChildRef>> = Vec::new();
        let mut group = Vec::new();
        for child in level {
            group.push(child);
            if internal_for(&group).encode().is_err() {
                let last = group.pop().unwrap();
                if group.is_empty() {
                    return Err(invalid_input());
                }
                groups.push(std::mem::take(&mut group));
                group.push(last);
                internal_for(&group).encode()?;
            }
        }
        if !group.is_empty() {
            groups.push(group);
        }
        let mut next_level = Vec::with_capacity(groups.len());
        for group in groups {
            let minimum = group[0].minimum.clone();
            let node = internal_for(&group);
            let offset = page_store.alloc_write(
                backend,
                PageKind::TreeInternal,
                generation,
                0,
                &node.encode()?,
            )?;
            next_level.push(ChildRef { offset, minimum });
        }
        level = next_level;
    }
    Ok(level[0].offset)
}

fn internal_for(children: &[ChildRef]) -> InternalNode {
    InternalNode {
        separators: children
            .iter()
            .skip(1)
            .map(|child| child.minimum.clone())
            .collect(),
        children: children.iter().map(|child| child.offset).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::test_util::*;

    #[test]
    fn build_tree_sizes_leaf_entries_without_encoding_each_prefix() {
        let (mut backend, mut store) = store();
        let max_name_len = MAX_PLAINTEXT - U16_LEN * 2 - ENTRY_META_LEN;
        let root = build_tree(
            &mut backend,
            &mut store,
            GENERATION,
            vec![entry(&"a".repeat(max_name_len), 0)],
        )
        .unwrap();
        assert!(matches!(
            read_node(&mut backend, &store, root).unwrap(),
            Node::Leaf(_)
        ));

        assert_eq!(
            build_tree(
                &mut backend,
                &mut store,
                GENERATION,
                vec![entry(&"a".repeat(max_name_len + 1), 0)],
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidInput
        );
    }
}
