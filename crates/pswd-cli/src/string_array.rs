use std::io::{BufReader, Error, ErrorKind, Read, Result, Take, copy, sink};

/// Streaming decoder for `length:content` items.
///
/// Items are handed to a callback as a reader limited to the item's length, so
/// their content never has to be buffered in full.
pub struct Decoder<R> {
    reader: BufReader<R>,
    done: bool,
}

pub fn decode<R: Read>(reader: R) -> Decoder<R> {
    Decoder {
        reader: BufReader::new(reader),
        done: false,
    }
}

impl<R: Read> Decoder<R> {
    /// Calls `consume` with the next item and returns `None` at end of input.
    ///
    /// Anything the callback leaves unread is discarded, so the decoder stays
    /// aligned for the next call.
    pub fn next_with<F>(&mut self, consume: F) -> Result<Option<()>>
    where
        F: FnOnce(&mut Take<&mut BufReader<R>>) -> Result<()>,
    {
        if self.done {
            return Ok(None);
        }
        match self.read_item(consume) {
            Ok(Some(())) => Ok(Some(())),
            Ok(None) => {
                self.done = true;
                Ok(None)
            }
            Err(e) => {
                self.done = true;
                Err(e)
            }
        }
    }

    fn read_item<F>(&mut self, consume: F) -> Result<Option<()>>
    where
        F: FnOnce(&mut Take<&mut BufReader<R>>) -> Result<()>,
    {
        let Some(length) = read_length(&mut self.reader)? else {
            return Ok(None);
        };

        let mut content = self.reader.by_ref().take(length as u64);
        let consumed = consume(&mut content);
        let drained = copy(&mut content, &mut sink());
        consumed?;
        drained?;
        if content.limit() != 0 {
            return Err(Error::new(ErrorKind::UnexpectedEof, "item is incomplete"));
        }

        match read_byte(&mut self.reader)? {
            None | Some(b':') => Ok(Some(())),
            Some(_) => Err(Error::new(
                ErrorKind::InvalidData,
                "expected ':' after item",
            )),
        }
    }
}

fn read_byte(reader: &mut impl Read) -> Result<Option<u8>> {
    let mut byte = [0];
    match reader.read(&mut byte)? {
        0 => Ok(None),
        _ => Ok(Some(byte[0])),
    }
}

fn read_length(reader: &mut impl Read) -> Result<Option<usize>> {
    let mut length = 0usize;
    let mut digits = 0;

    loop {
        let byte = match read_byte(reader)? {
            Some(byte) => byte,
            None if digits == 0 => return Ok(None),
            None => return Err(Error::new(ErrorKind::UnexpectedEof, "length is incomplete")),
        };
        match byte {
            b':' if digits > 0 => return Ok(Some(length)),
            b'0'..=b'9' => {
                length = length
                    .checked_mul(10)
                    .and_then(|length| length.checked_add((byte - b'0') as usize))
                    .ok_or_else(|| Error::new(ErrorKind::InvalidData, "length overflows usize"))?;
                digits += 1;
            }
            b'\r' | b'\n' if digits == 0 => {}
            _ => return Err(Error::new(ErrorKind::InvalidData, "expected a length")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(input: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut decoder = decode(input);
        let mut items = Vec::new();
        while decoder
            .next_with(|item| {
                let mut bytes = Vec::new();
                item.read_to_end(&mut bytes)?;
                items.push(bytes);
                Ok(())
            })?
            .is_some()
        {}
        Ok(items)
    }

    #[test]
    fn decodes_items() {
        assert_eq!(
            collect(b"10:rawcontent:23:length_prefixed_strings").unwrap(),
            vec![b"rawcontent".to_vec(), b"length_prefixed_strings".to_vec()]
        );
    }

    #[test]
    fn allows_trailing_colon_and_empty_items() {
        assert_eq!(collect(b"0:").unwrap(), vec![Vec::new()]);
        assert_eq!(collect(b"0::").unwrap(), vec![Vec::new()]);
        assert_eq!(collect(b"").unwrap(), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn reports_bad_input() {
        let cases = [
            (&b"x:"[..], ErrorKind::InvalidData),
            (&b"5:abc"[..], ErrorKind::UnexpectedEof),
            (&b"1:a2:b"[..], ErrorKind::InvalidData),
        ];
        for (input, kind) in cases {
            let error = decode(input).next_with(|_| Ok(())).unwrap_err();
            assert_eq!(error.kind(), kind, "{input:?}");
        }
    }

    #[test]
    fn stops_after_error() {
        let mut decoder = decode(&b"x:"[..]);
        assert!(decoder.next_with(|_| Ok(())).is_err());
        assert!(decoder.next_with(|_| Ok(())).unwrap().is_none());
    }

    #[test]
    fn drains_partially_read_items() {
        let mut decoder = decode(&b"3:abc:1:z"[..]);
        let mut first = [0];
        decoder
            .next_with(|item| item.read_exact(&mut first))
            .unwrap();
        assert_eq!(&first, b"a");

        let mut rest = Vec::new();
        decoder
            .next_with(|item| item.read_to_end(&mut rest).map(|_| ()))
            .unwrap();
        assert_eq!(rest, b"z");
    }
}
