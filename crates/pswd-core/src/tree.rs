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
    pub(crate) next_leaf: u64,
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
        if self.entries.len() > u16::MAX as usize
            || self.next_leaf != 0 && !valid_page_offset(self.next_leaf)
        {
            return Err(invalid_input());
        }
        validate_sorted(self.entries.iter().map(|entry| entry.name.normalized()))?;
        let mut output = Vec::new();
        output.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        output.extend_from_slice(&self.next_leaf.to_le_bytes());
        for entry in &self.entries {
            let original = entry.name.as_str().as_bytes();
            let normalized = entry.name.normalized().as_bytes();
            put_string(&mut output, original)?;
            put_string(&mut output, normalized)?;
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
        let next_leaf = input.u64()?;
        if next_leaf != 0 && !valid_page_offset(next_leaf) {
            return Err(invalid_node());
        }
        let mut entries =
            Vec::with_capacity(count.min(bytes.len() / (U16_LEN * 2 + ENTRY_META_LEN)));
        for _ in 0..count {
            let original = input.string()?;
            let normalized = input.string()?;
            let name = PassName::new(original);
            if name.normalized() != normalized {
                return Err(invalid_node());
            }
            let entry = TreeEntry {
                name,
                modified_at: input.u32()?,
                offset: input.u64()?,
                length: input.u64()?,
            };
            if !valid_page_offset(entry.offset) {
                return Err(invalid_node());
            }
            entries.push(entry);
        }
        input.finish()?;
        validate_sorted(entries.iter().map(|entry| entry.name.normalized()))
            .map_err(|_| invalid_node())?;
        Ok(Self { next_leaf, entries })
    }
}

impl InternalNode {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        if self.separators.len() > u16::MAX as usize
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

pub(crate) fn lookup<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    root: u64,
    generation: u64,
    query: &str,
) -> Result<Option<TreeEntry>> {
    let query = query.to_lowercase();
    let Some(leaf) = descend(backend, page_store, root, generation, &query)? else {
        return Ok(None);
    };
    let leaf = leaf.1;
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
    generation: u64,
    query: &str,
) -> Result<Vec<TreeEntry>> {
    let prefix = query.to_lowercase();
    let Some(mut leaf) = descend(backend, page_store, root, generation, &prefix)? else {
        return Ok(Vec::new());
    };
    let mut results = Vec::new();
    let mut seen_pages = HashSet::new();
    let mut previous: Option<String> = None;
    let mut first_leaf = true;
    loop {
        if !seen_pages.insert(leaf.0) {
            return Err(invalid_node());
        }
        let node = leaf.1;
        let start = if first_leaf {
            node.entries
                .partition_point(|entry| entry.name.normalized() < prefix.as_str())
        } else {
            0
        };
        first_leaf = false;
        for entry in &node.entries[start..] {
            let key = entry.name.normalized();
            if previous.as_deref().is_some_and(|previous| previous >= key) {
                return Err(invalid_node());
            }
            previous = Some(key.to_owned());
            if !key.starts_with(&prefix) {
                return Ok(results);
            }
            results.push(entry.clone());
        }
        if node.next_leaf == 0 {
            return Ok(results);
        }
        leaf = read_leaf(backend, page_store, node.next_leaf, generation)?;
    }
}

pub(crate) fn min<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    root: u64,
    generation: u64,
) -> Result<Option<TreeEntry>> {
    let Some(mut leaf) = descend(backend, page_store, root, generation, "")? else {
        return Ok(None);
    };
    let mut best = None;
    let mut seen_pages = HashSet::new();
    let mut previous: Option<String> = None;
    loop {
        if !seen_pages.insert(leaf.0) {
            return Err(invalid_node());
        }
        for entry in &leaf.1.entries {
            let key = entry.name.normalized();
            if previous.as_deref().is_some_and(|previous| previous >= key) {
                return Err(invalid_node());
            }
            previous = Some(key.to_owned());
            if best
                .as_ref()
                .is_none_or(|current: &TreeEntry| entry.modified_at < current.modified_at)
            {
                best = Some(entry.clone());
            }
        }
        if leaf.1.next_leaf == 0 {
            return Ok(best);
        }
        leaf = read_leaf(backend, page_store, leaf.1.next_leaf, generation)?;
    }
}

fn descend<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    mut offset: u64,
    generation: u64,
    key: &str,
) -> Result<Option<(u64, LeafNode)>> {
    if offset == 0 {
        return Ok(None);
    }
    let mut seen = HashSet::new();
    loop {
        if !seen.insert(offset) {
            return Err(invalid_node());
        }
        let plaintext = page_store.read(backend, offset, PageKind::TreeLeaf, generation, 0);
        match plaintext {
            Ok(plaintext) => return Ok(Some((offset, LeafNode::decode(&plaintext)?))),
            Err(error) if error.kind() == ErrorKind::InvalidData => {
                let plaintext =
                    page_store.read(backend, offset, PageKind::TreeInternal, generation, 0)?;
                let node = InternalNode::decode(&plaintext)?;
                let index = node
                    .separators
                    .partition_point(|separator| separator.as_str() <= key);
                offset = node.children[index];
            }
            Err(error) => return Err(error),
        }
    }
}

fn read_leaf<B: StorageBackend>(
    backend: &mut B,
    page_store: &PageStore,
    offset: u64,
    generation: u64,
) -> Result<(u64, LeafNode)> {
    let plaintext = page_store.read(backend, offset, PageKind::TreeLeaf, generation, 0)?;
    Ok((offset, LeafNode::decode(&plaintext)?))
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
    offset >= crate::DATA_START && offset.is_multiple_of(PAGE_SIZE as u64)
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
            next_leaf: crate::DATA_START + PAGE_SIZE as u64,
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
            children: vec![crate::DATA_START, crate::DATA_START + PAGE_SIZE as u64],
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
    fn lookup_and_prefix_scan_follow_internal_and_leaf_links() {
        let (mut backend, mut store) = store();
        let right = write_leaf(
            &mut backend,
            &mut store,
            &LeafNode {
                next_leaf: 0,
                entries: vec![entry("Beta", 2), entry("Betamax", 1), entry("Zulu", 0)],
            },
        );
        let left = write_leaf(
            &mut backend,
            &mut store,
            &LeafNode {
                next_leaf: right,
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
            lookup(&mut backend, &store, root, GENERATION, "bEtA")
                .unwrap()
                .unwrap()
                .name
                .as_str(),
            "Beta"
        );
        assert!(
            lookup(&mut backend, &store, root, GENERATION, "missing")
                .unwrap()
                .is_none()
        );
        let names: Vec<_> = scan_prefix(&mut backend, &store, root, GENERATION, "be")
            .unwrap()
            .into_iter()
            .map(|entry| entry.name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["Beta", "Betamax"]);
        assert_eq!(
            min(&mut backend, &store, root, GENERATION)
                .unwrap()
                .unwrap()
                .name
                .as_str(),
            "Zulu"
        );
    }

    #[test]
    fn corrupted_pages_and_leaf_cycles_are_rejected() {
        let (mut backend, mut store) = store();
        let leaf = write_leaf(
            &mut backend,
            &mut store,
            &LeafNode {
                next_leaf: 0,
                entries: vec![entry("A", 0)],
            },
        );
        let mut corrupted = backend.get_ref().clone();
        corrupted[leaf as usize + 40] ^= 1;
        assert_eq!(
            lookup(&mut Cursor::new(corrupted), &store, leaf, GENERATION, "a")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );

        let first_offset = store.next_offset();
        let second_offset = first_offset + PAGE_SIZE as u64;
        let first = LeafNode {
            next_leaf: second_offset,
            entries: vec![entry("A", 0)],
        };
        assert_eq!(write_leaf(&mut backend, &mut store, &first), first_offset);
        let second = LeafNode {
            next_leaf: first_offset,
            entries: vec![entry("B", 1)],
        };
        assert_eq!(write_leaf(&mut backend, &mut store, &second), second_offset);
        assert_eq!(
            scan_prefix(&mut backend, &store, first_offset, GENERATION, "")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }
}
