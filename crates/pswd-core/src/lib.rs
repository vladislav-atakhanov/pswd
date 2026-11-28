mod path;
mod transliterate;
pub use path::Path;

use std::io::Read;

pub enum StorageError {
    WrongPassword,
    UnknownFileFormat,
    IO(std::io::Error),
}
impl StorageError {
    pub fn to_string(&self) -> String {
        match self {
            StorageError::WrongPassword => "Wrong password".into(),
            StorageError::IO(error) => error.to_string(),
            StorageError::UnknownFileFormat => "Unknown file format".into(),
        }
    }
}

pub const PSWD_MAGIC: [u8; 8] = *b"\x89PSWD\r\n\x1a";
pub fn verify_magic<R: Read>(reader: &mut R) -> Result<(), StorageError> {
    let mut header = [0u8; 8];
    reader.read_exact(&mut header).map_err(StorageError::IO)?;
    if header != PSWD_MAGIC {
        return Err(StorageError::UnknownFileFormat);
    }
    Ok(())
}
