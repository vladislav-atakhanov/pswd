mod path;
mod transliterate;
pub use path::Path;

use std::{
    fs::File,
    io::{Read, Write},
    path::Path as Path_,
};

pub struct Storage {}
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

impl Storage {
    pub fn new(path: &Path_, master_password: &str) -> Result<Self, StorageError> {
        let mut file = std::fs::File::create_new(path).map_err(StorageError::IO)?;
        file.write_all(&PSWD_MAGIC).map_err(StorageError::IO)?;
        Ok(Self {})
    }
    pub fn open(path: &Path_, master_password: &str) -> Result<Self, StorageError> {
        let mut file = File::open(path).map_err(StorageError::IO)?;
        verify_magic(&mut file)?;
        Ok(Self {})
    }
    pub fn change_password(&mut self, new_password: &str) -> Result<(), ()> {
        Ok(())
    }
}

impl Storage {
    pub fn insert<R: Read>(path: &Path, reader: &mut R) -> Result<(), ()> {
        Ok(())
    }
}
