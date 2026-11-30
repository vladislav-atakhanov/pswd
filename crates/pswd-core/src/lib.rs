use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

mod header;
mod pass_name;
use crate::header::Header;
pub use pass_name::PassName;

use zeroize::Zeroizing;
pub type MasterPassword = Zeroizing<String>;

pub struct Storage {
    header: Header,
}

impl Storage {
    pub fn new(path: &Path, master_password: &str) -> io::Result<Self> {
        let mut file = std::fs::File::create_new(path)?;
        let header = Header::new()?;
        header.write_to(&mut file, master_password)?;
        Ok(Self { header })
    }
    pub fn open(path: &Path, master_password: &str) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let header = Header::read_from(&mut file, master_password)?;
        Ok(Self { header })
    }
}

#[derive(Debug)]
pub enum StorageError {
    NotFound,
    Io(std::io::Error),
}

impl Storage {
    pub fn change_password(&mut self, new_password: &str) -> io::Result<()> {
        todo!()
    }
    pub fn exists(&self, name: &PassName) -> io::Result<bool> {
        todo!()
    }
    pub fn insert(&mut self, name: &PassName, reader: &mut impl Read) -> io::Result<()> {
        todo!()
    }
    pub fn search<'a>(&'a self, query: &'a str) -> io::Result<impl Iterator<Item = &'a PassName>> {
        Ok(std::iter::empty())
    }
    pub fn read_string(&self, name: &PassName) -> Result<String, StorageError> {
        if !self.exists(name).map_err(StorageError::Io)? {
            return Err(StorageError::NotFound);
        }
        todo!()
    }
}
