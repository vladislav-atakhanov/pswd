use std::{
    fs::File,
    io::{Error, ErrorKind, Read, Result},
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
    pub fn new(path: &Path, master_password: &str) -> Result<Self> {
        let mut file = std::fs::File::create_new(path)?;
        let header = Header::new()?;
        header.write_to(&mut file, master_password)?;
        Ok(Self { header })
    }
    pub fn open(path: &Path, master_password: &str) -> Result<Self> {
        let mut file = File::open(path)?;
        let header = Header::read_from(&mut file, master_password)?;
        Ok(Self { header })
    }
}

impl Storage {
    pub fn change_password(&mut self, new_password: &str) -> Result<()> {
        todo!()
    }
    pub fn exists(&self, name: &str) -> Result<bool> {
        todo!()
    }
    pub fn insert(&mut self, name: &str, reader: &mut impl Read) -> Result<()> {
        todo!()
    }
    pub fn search<'a>(&'a self, query: &'a str) -> Result<impl Iterator<Item = &'a PassName>> {
        Ok(std::iter::empty())
    }
    pub fn read(&self, name: &str) -> Result<impl Read> {
        if !self.exists(name)? {
            return Err(Error::new(ErrorKind::NotFound, "Not found"));
        }
        Ok(std::io::empty())
    }
}
