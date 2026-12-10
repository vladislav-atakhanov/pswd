use super::*;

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

pub(super) fn valid_entry_offset(offset: u64, length: u64) -> bool {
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

pub(super) fn invalid_input() -> Error {
    Error::new(ErrorKind::InvalidInput, "Invalid B+tree node")
}

pub(super) fn invalid_node() -> Error {
    Error::new(ErrorKind::InvalidData, "Invalid or corrupted B+tree node")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::test_util::*;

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
}
