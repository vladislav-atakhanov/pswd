use std::{fs::File, io::Read, path::Path};

mod header;
mod pass_name;
use crate::header::Header;
pub use pass_name::PassName;

pub struct Storage {
    header: Header,
}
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

impl Storage {
    pub fn new(path: &Path, master_password: &str) -> Result<Self, StorageError> {
        let mut file = std::fs::File::create_new(path).map_err(StorageError::IO)?;
        let header = Header::new().map_err(StorageError::IO)?;
        header
            .write_to(&mut file, master_password)
            .map_err(StorageError::IO)?;
        Ok(Self { header })
    }
    pub fn open(path: &Path, master_password: &str) -> Result<Self, StorageError> {
        let mut file = File::open(path).map_err(StorageError::IO)?;
        let header = Header::read_from(&mut file, master_password).map_err(StorageError::IO)?;
        Ok(Self { header })
    }
    pub fn change_password(&mut self, new_password: &str) -> Result<(), ()> {
        Ok(())
    }
}

impl Storage {
    pub fn insert<R: Read>(name: &PassName, reader: &mut R) -> Result<(), ()> {
        Ok(())
    }
}
