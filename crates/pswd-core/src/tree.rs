use std::{
    collections::HashSet,
    io::{Error, ErrorKind, Result},
};

use crate::{MAX_PLAINTEXT, PAGE_SIZE, PageKind, PageStore, PassName, StorageBackend};

const U16_LEN: usize = 2;
const U64_LEN: usize = 8;
const ENTRY_META_LEN: usize = 4 + U64_LEN + U64_LEN;

#[derive(Debug, Clone)]
pub(crate) struct TreeEntry {
    pub(crate) name: PassName,
    pub(crate) modified_at: u32,
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct LeafNode {
    pub(crate) entries: Vec<TreeEntry>,
}

#[derive(Debug, Clone)]
pub(crate) struct InternalNode {
    // Each separator is the smallest key in the child immediately to its right.
    pub(crate) separators: Vec<String>,
    pub(crate) children: Vec<u64>,
}

impl LeafNode {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        if self.entries.len() > u16::MAX as usize {
            return Err(invalid_input());
        }
        validate_sorted(self.entries.iter().map(|entry| entry.name.normalized()))?;
        let mut output = Vec::new();
        output.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        for entry in &self.entries {
            if !valid_entry_offset(entry.offset, entry.length) {
                return Err(invalid_input());
            }
            put_string(&mut output, entry.name.as_str().as_bytes())?;
            output.extend_from_slice(&entry.modified_at.to_le_bytes());
            output.extend_from_slice(&entry.offset.to_le_bytes());
            output.extend_from_slice(&entry.length.to_le_bytes());
        }
        check_size(&output)?;
        Ok(output)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        check_input_size(bytes)?;
        let mut input = Input::new(bytes);
        let count = input.u16()? as usize;
        let per_entry = ENTRY_META_LEN + U16_LEN;
        let mut entries = Vec::with_capacity(count.min(bytes.len() / per_entry));
        for _ in 0..count {
            let name = PassName::new(input.string()?);
            let entry = TreeEntry {
                name,
                modified_at: input.u32()?,
                offset: input.u64()?,
                length: input.u64()?,
            };
            if !valid_entry_offset(entry.offset, entry.length) {
                return Err(invalid_node());
            }
            entries.push(entry);
        }
        input.finish()?;
        validate_sorted(entries.iter().map(|entry| entry.name.normalized()))
            .map_err(|_| invalid_node())?;
        Ok(Self { entries })
    }
}

impl InternalNode {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        if self.separators.len() > u16::MAX as usize
            || self.children.is_empty()
            || self.children.len() != self.separators.len() + 1
            || self.children.iter().any(|&child| !valid_page_offset(child))
        {
            return Err(invalid_input());
        }
        validate_sorted(self.separators.iter().map(String::as_str))?;
        let mut output = Vec::new();
        output.extend_from_slice(&(self.separators.len() as u16).to_le_bytes());
        output.extend_from_slice(&self.children[0].to_le_bytes());
        for (separator, child) in self.separators.iter().zip(&self.children[1..]) {
            if separator.to_lowercase() != *separator {
                return Err(invalid_input());
            }
            put_string(&mut output, separator.as_bytes())?;
            output.extend_from_slice(&child.to_le_bytes());
        }
        check_size(&output)?;
        Ok(output)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        check_input_size(bytes)?;
        let mut input = Input::new(bytes);
        let count = input.u16()? as usize;
        let first = input.u64()?;
        if !valid_page_offset(first) {
            return Err(invalid_node());
        }
        let mut separators = Vec::with_capacity(count.min(bytes.len() / (U16_LEN + U64_LEN)));
        let mut children = Vec::with_capacity(separators.capacity() + 1);
        children.push(first);
        for _ in 0..count {
            let separator = input.string()?;
            if separator.to_lowercase() != separator {
                return Err(invalid_node());
            }
            separators.push(separator);
            let child = input.u64()?;
            if !valid_page_offset(child) {
                return Err(invalid_node());
            }
            children.push(child);
        }
        input.finish()?;
        validate_sorted(separators.iter().map(String::as_str)).map_err(|_| invalid_node())?;
        Ok(Self {
            separators,
            children,
        })
    }
}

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
const MAX_TREE_DEPTH: usize = 64;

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

fn put_string(output: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    let len = u16::try_from(value.len()).map_err(|_| invalid_input())?;
    output.extend_from_slice(&len.to_le_bytes());
    output.extend_from_slice(value);
    Ok(())
}

fn check_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_PLAINTEXT {
        Err(invalid_input())
    } else {
        Ok(())
    }
}

fn check_input_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_PLAINTEXT || bytes.len() > PAGE_SIZE {
        Err(invalid_node())
    } else {
        Ok(())
    }
}

fn valid_page_offset(offset: u64) -> bool {
    offset >= crate::DATA_START
}

fn valid_entry_offset(offset: u64, length: u64) -> bool {
    if length == 0 {
        offset == 0
    } else {
        offset >= crate::DATA_START
    }
}

fn validate_sorted<'a>(keys: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut previous = None;
    for key in keys {
        if previous.is_some_and(|previous| previous >= key) {
            return Err(invalid_input());
        }
        previous = Some(key);
    }
    Ok(())
}

struct Input<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Input<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(len).ok_or_else(invalid_node)?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(invalid_node)?;
        self.position = end;
        Ok(bytes)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().map_err(|_| invalid_node())?,
        ))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| invalid_node())?,
        ))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| invalid_node())?,
        ))
    }

    fn string(&mut self) -> Result<String> {
        let len = self.u16()? as usize;
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| invalid_node())
    }

    fn finish(self) -> Result<()> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(invalid_node())
        }
    }
}

fn invalid_input() -> Error {
    Error::new(ErrorKind::InvalidInput, "Invalid B+tree node")
}

fn invalid_node() -> Error {
    Error::new(ErrorKind::InvalidData, "Invalid or corrupted B+tree node")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const KEY: [u8; 32] = [42; 32];
    const GENERATION: u64 = 7;

    fn entry(name: &str, modified_at: u32) -> TreeEntry {
        TreeEntry {
            name: PassName::new(name),
            modified_at,
            offset: crate::DATA_START,
            length: name.len() as u64,
        }
    }

    fn store() -> (Cursor<Vec<u8>>, PageStore) {
        let mut backend = Cursor::new(vec![0; crate::DATA_START as usize]);
        let page_store = PageStore::new(&mut backend, &KEY).unwrap();
        (backend, page_store)
    }

    fn write_leaf(backend: &mut Cursor<Vec<u8>>, store: &mut PageStore, node: &LeafNode) -> u64 {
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

    #[test]
    fn leaf_and_internal_nodes_round_trip_and_reject_bad_payloads() {
        let leaf = LeafNode {
            entries: vec![entry("Alpha", 4), entry("Béta", 3)],
        };
        assert_eq!(
            LeafNode::decode(&leaf.encode().unwrap())
                .unwrap()
                .entries
                .len(),
            2
        );
        let internal = InternalNode {
            separators: vec!["beta".into()],
            children: vec![crate::DATA_START + 1, crate::DATA_START + 2],
        };
        assert_eq!(
            InternalNode::decode(&internal.encode().unwrap())
                .unwrap()
                .separators,
            internal.separators
        );
        assert_eq!(
            LeafNode::decode(&[0; MAX_PLAINTEXT + 1])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            LeafNode::decode(&[1, 0, 0]).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            InternalNode::decode(&[0, 0, 0]).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn entry_offsets_require_zero_for_empty_and_data_start_otherwise() {
        let valid = LeafNode {
            entries: vec![TreeEntry {
                name: PassName::new("A"),
                modified_at: 1,
                offset: crate::DATA_START + 1,
                length: 2,
            }],
        };
        let encoded = valid.encode().unwrap();
        assert_eq!(
            LeafNode::decode(&encoded).unwrap().entries[0].offset,
            crate::DATA_START + 1
        );

        // count(2) + one string(2 + 1) + modified_at(4).
        let offset_start = 2 + U16_LEN + "A".len() + 4;
        let length_start = offset_start + 8;

        let mut zero_offset = encoded.clone();
        zero_offset[offset_start..offset_start + 8].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            LeafNode::decode(&zero_offset).unwrap_err().kind(),
            ErrorKind::InvalidData
        );

        let mut zero_length = encoded.clone();
        zero_length[length_start..length_start + 8].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            LeafNode::decode(&zero_length).unwrap_err().kind(),
            ErrorKind::InvalidData
        );

        let empty = LeafNode {
            entries: vec![TreeEntry {
                length: 0,
                offset: 0,
                ..valid.entries[0].clone()
            }],
        };
        assert_eq!(
            LeafNode::decode(&empty.encode().unwrap()).unwrap().entries[0].length,
            0
        );

        for broken in [
            TreeEntry {
                offset: 0,
                ..valid.entries[0].clone()
            },
            TreeEntry {
                length: 0,
                ..valid.entries[0].clone()
            },
            TreeEntry {
                offset: crate::DATA_START - 1,
                ..valid.entries[0].clone()
            },
        ] {
            let node = LeafNode {
                entries: vec![broken],
            };
            assert_eq!(node.encode().unwrap_err().kind(), ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn new_leaf_encoding_stores_the_name_once() {
        let leaf = LeafNode {
            entries: vec![entry("Alpha", 1)],
        };
        let bytes = leaf.encode().unwrap();
        assert_eq!(
            bytes
                .windows("Alpha".len())
                .filter(|w| *w == b"Alpha")
                .count(),
            1
        );
        assert!(!bytes.windows("alpha".len()).any(|w| w == b"alpha"));
    }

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

    fn depth_for(backend: &mut Cursor<Vec<u8>>, store: &PageStore, root: u64, key: &str) -> usize {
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

    fn leaf_offsets(backend: &mut Cursor<Vec<u8>>, store: &PageStore, root: u64) -> Vec<u64> {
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
