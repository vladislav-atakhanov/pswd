use std::{
    hash::{Hash, Hasher},
    io::{self, Error, ErrorKind, Read, Result, Write},
};

#[derive(Debug, Clone)]
pub struct PassName {
    original: String,
    normalized: String,
}

impl PassName {
    pub fn new(value: impl Into<String>) -> Self {
        let original = value.into();
        let normalized = Self::normalize(original.as_str());
        Self {
            original,
            normalized,
        }
    }
    fn normalize(value: &str) -> String {
        value.to_lowercase()
    }

    pub fn read_from<R: Read>(reader: &mut R, len: usize) -> Result<Self> {
        let mut bytes = vec![0; len];
        reader.read_exact(&mut bytes)?;
        let value = String::from_utf8(bytes).map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
        Ok(Self::new(value))
    }

    pub fn len(&self) -> usize {
        self.original.len()
    }

    pub fn is_empty(&self) -> bool {
        self.original.is_empty()
    }

    pub fn as_str(&self) -> &str {
        &self.original
    }

    pub(crate) fn normalized(&self) -> &str {
        &self.normalized
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.original.as_bytes()
    }

    pub fn write_to<W: Write>(&self, writer: &mut W) -> io::Result<usize> {
        let bytes = self.as_bytes();
        writer.write_all(bytes)?;
        Ok(bytes.len())
    }
}

impl PartialEq for PassName {
    fn eq(&self, other: &Self) -> bool {
        self.normalized == other.normalized
    }
}

impl Eq for PassName {}

impl Hash for PassName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.normalized.hash(state);
    }
}

impl From<String> for PassName {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for PassName {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl AsRef<str> for PassName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for PassName {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}
