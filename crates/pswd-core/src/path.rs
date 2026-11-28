use std::io::{self, Read};

const ALPHABET: &[u8] = b"\0 -./0123456789@_abcdefghijklmnopqrstuvwxyz";

#[derive(Debug)]
pub enum CodecError {
    Io(io::Error),
    InvalidData,
    UnsupportedCharacter(u8),
}

impl From<io::Error> for CodecError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidData => write!(f, "invalid encoded data"),
            Self::UnsupportedCharacter(ch) => {
                write!(f, "unsupported character: {:?}", char::from(*ch))
            }
        }
    }
}

impl std::error::Error for CodecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Path(Vec<u8>);

impl Path {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn normalize(input: &str) -> String {
        crate::transliterate::transliterate(input)
            .bytes()
            .map(|b| b.to_ascii_lowercase())
            .filter(|b| ALPHABET[1..].contains(b))
            .map(char::from)
            .collect()
    }
    pub fn new(input: &str) -> Result<Self, CodecError> {
        let input = Self::normalize(input);
        let mut out = Vec::with_capacity(input.len() * 6 / 8 + 2);
        let mut bits = 0u32;
        let mut bit_len = 0u8;

        for ch in input.bytes().chain(std::iter::once(0)) {
            let index = if ch == 0 {
                0
            } else {
                ALPHABET
                    .iter()
                    .position(|&b| b == ch)
                    .ok_or(CodecError::UnsupportedCharacter(ch))? as u32
            };

            bits = (bits << 6) | index;
            bit_len += 6;

            while bit_len >= 8 {
                bit_len -= 8;
                out.push((bits >> bit_len) as u8);
                bits &= (1 << bit_len) - 1;
            }
        }

        if bit_len > 0 {
            out.push((bits << (8 - bit_len)) as u8);
        }

        Ok(Self(out))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn from_reader<R: Read>(mut reader: R) -> Result<Self, CodecError> {
        let mut out = Vec::new();
        let mut bits = 0u32;
        let mut bit_len = 0u8;
        let mut byte = [0u8; 1];

        loop {
            if reader.read(&mut byte)? == 0 {
                return Err(CodecError::InvalidData);
            }

            let value = byte[0];
            out.push(value);

            bits = (bits << 8) | u32::from(value);
            bit_len += 8;

            while bit_len >= 6 {
                bit_len -= 6;

                let index = ((bits >> bit_len) & 0x3F) as usize;
                bits &= (1 << bit_len) - 1;

                if index == 0 {
                    return Ok(Self(out));
                }

                if index >= ALPHABET.len() {
                    return Err(CodecError::InvalidData);
                }
            }
        }
    }

    pub fn as_string(&self) -> Result<String, CodecError> {
        let mut out = Vec::new();
        let mut bits = 0u32;
        let mut bit_len = 0u8;

        for &byte in &self.0 {
            bits = (bits << 8) | u32::from(byte);
            bit_len += 8;

            while bit_len >= 6 {
                bit_len -= 6;

                let index = ((bits >> bit_len) & 0x3F) as usize;
                bits &= (1 << bit_len) - 1;

                if index == 0 {
                    return String::from_utf8(out).map_err(|_| CodecError::InvalidData);
                }

                let Some(&ch) = ALPHABET.get(index) else {
                    return Err(CodecError::InvalidData);
                };

                out.push(ch);
            }
        }

        Err(CodecError::InvalidData)
    }
}
