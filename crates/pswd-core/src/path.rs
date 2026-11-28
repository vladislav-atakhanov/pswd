use std::io::{self, Read};

// Symbols are packed into 6-bit indices. Keep the existing symbols at their
// current positions so paths encoded with the ASCII-only alphabet stay valid;
// the Cyrillic symbols produced by transliteration are appended after 'Z'.
const ALPHABET: &[char] = &[
    ' ', '-', '.', '/', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '@', '_', 'A', 'B', 'C',
    'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V',
    'W', 'X', 'Y', 'Z', 'Ж', 'Г', 'Λ', 'П', 'Ь', 'Ф', 'Ц', 'Э',
];

#[derive(Debug)]
pub enum CodecError {
    Io(io::Error),
    InvalidData,
    UnsupportedCharacter(char),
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
            Self::UnsupportedCharacter(ch) => write!(f, "unsupported character: {ch:?}"),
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
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn normalize(input: &str) -> String {
        let normalized: String = crate::transliterate::transliterate(input)
            .chars()
            .filter(|ch| ALPHABET.contains(ch))
            .collect();
        normalized.trim_end_matches(' ').to_owned()
    }

    pub fn new(input: &str) -> Result<Self, CodecError> {
        let input = Self::normalize(input);
        let mut out = Vec::with_capacity(input.len() * 6 / 8 + 1);
        let mut bits = 0u32;
        let mut bit_len = 0u8;

        for ch in input.chars() {
            let index = ALPHABET
                .iter()
                .position(|&symbol| symbol == ch)
                .ok_or(CodecError::UnsupportedCharacter(ch))? as u32;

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

    fn decode(bytes: &[u8]) -> Result<String, CodecError> {
        let mut out = String::with_capacity(bytes.len() * 8 / 6);
        let mut bits = 0u32;
        let mut bit_len = 0u8;

        for &byte in bytes {
            bits = (bits << 8) | u32::from(byte);
            bit_len += 8;

            while bit_len >= 6 {
                bit_len -= 6;
                let index = ((bits >> bit_len) & 0x3F) as usize;
                bits &= (1 << bit_len) - 1;

                let Some(&ch) = ALPHABET.get(index) else {
                    return Err(CodecError::InvalidData);
                };
                out.push(ch);
            }
        }

        while out.ends_with(' ') {
            out.pop();
        }

        Ok(out)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn from_reader<R: Read>(mut reader: R, len: usize) -> Result<Self, CodecError> {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                CodecError::InvalidData
            } else {
                CodecError::Io(e)
            }
        })?;
        Self::decode(&buf)?;
        Ok(Self(buf))
    }

    pub fn as_string(&self) -> Result<String, CodecError> {
        Self::decode(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let source = "ABCDEFGHIJ";
        for len in 0..=8 {
            let expected = &source[..len];
            let path = Path::new(expected).unwrap();
            assert_eq!(path.len(), path.as_bytes().len(), "len {len}");
            assert_eq!(path.as_string().unwrap(), expected, "len {len}");
        }
    }

    #[test]
    fn new_has_no_terminator() {
        let path = Path::new("abc").unwrap();
        assert_eq!(path.len(), 3);
        assert_eq!(path.as_bytes().len(), 3);
    }

    #[test]
    fn internal_space_is_preserved() {
        let path = Path::new("A B").unwrap();
        assert_eq!(path.as_string().unwrap(), "A B");
    }

    #[test]
    fn normalize_trims_trailing_spaces() {
        assert_eq!(Path::normalize("ABC  "), "ABC");
    }

    #[test]
    fn alphabet_symbols_round_trip() {
        for input in ["Ж", "Г", "Λ", "П", "Ь", "Ф", "Ц", "Э"] {
            assert_eq!(Path::normalize(input), input, "normalize {input}");
            let path = Path::new(input).unwrap();
            assert_eq!(path.as_string().unwrap(), input, "round trip {input}");
        }
    }

    #[test]
    fn mixed_paths_round_trip() {
        let source = "AЖ ГΛ ФЦ ЭQ9 123";
        assert_eq!(Path::normalize(source), source);
        let path = Path::new(source).unwrap();
        assert_eq!(path.as_string().unwrap(), source);
    }

    #[test]
    fn lowercase_input_is_uppercased() {
        assert_eq!(Path::normalize("вжлфцэюя"), "BЖΛФЦЭQ9");
        assert_eq!(Path::new("В").unwrap().as_string().unwrap(), "B");
    }

    #[test]
    fn other_cyrillic_letters_are_still_transliterated() {
        assert_eq!(Path::normalize("б"), "6");
        assert_eq!(Path::normalize("Мир"), "MUP");
        assert_eq!(Path::normalize("ЩЫ"), "LLLЬI");
    }

    #[test]
    fn punctuation_is_mapped_into_alphabet() {
        assert_eq!(Path::normalize("а—б\\в"), "A-6/B");
    }

    #[test]
    fn unsupported_unicode_is_dropped() {
        assert_eq!(Path::normalize("Ҳ€$"), "XЭS");
        assert_eq!(Path::new("Ҳ€$").unwrap().as_string().unwrap(), "XЭS");
    }

    #[test]
    fn ascii_encoding_is_unchanged() {
        assert_eq!(Path::normalize("abc"), "ABC");
        assert_eq!(Path::new("abc").unwrap().as_bytes(), &[0x41, 0x14, 0x80]);
    }

    #[test]
    fn trailing_padding_space_is_trimmed() {
        for input in ["ABC", "ABCDEFG"] {
            let path = Path::new(input).unwrap();
            assert_eq!(path.as_bytes().len(), path.len(), "input {input}");

            // The unused 6 bits form the padding symbol (index 0 = space).
            assert_eq!(
                path.as_bytes().last().copied().unwrap() & 0x3F,
                0,
                "input {input}"
            );
            assert_eq!(path.as_string().unwrap(), input, "input {input}");
        }
    }

    #[test]
    fn from_reader_reads_exactly_len_bytes() {
        let path = Path::new("abc").unwrap();
        let mut data = path.as_bytes().to_vec();
        data.extend_from_slice(b"tail");

        let mut reader = &data[..];
        let decoded = Path::from_reader(&mut reader, path.len()).unwrap();

        assert_eq!(decoded, path);
        assert_eq!(reader, &b"tail"[..]);
    }

    #[test]
    fn truncated_stream_is_invalid() {
        let path = Path::new("abc").unwrap();
        let bytes = &path.as_bytes()[..path.len() - 1];
        assert!(matches!(
            Path::from_reader(&mut &bytes[..], path.len()),
            Err(CodecError::InvalidData)
        ));
    }

    #[test]
    fn invalid_index_is_rejected() {
        assert!(matches!(
            Path::from_reader(&mut &[0xFF][..], 1),
            Err(CodecError::InvalidData)
        ));
        assert!(matches!(
            Path(vec![0xFF]).as_string(),
            Err(CodecError::InvalidData)
        ));
    }
}
