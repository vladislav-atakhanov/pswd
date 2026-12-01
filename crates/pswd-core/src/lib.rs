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
pub type Password = Zeroizing<String>;

pub struct Storage {
    header: Header,
}

impl Storage {
    pub fn new(path: &Path, master_password: &str) -> Result<Self> {
        let mut file = std::fs::File::create_new(path)?;
        let header = Header::new()?;
        header.write_all(&mut file, master_password)?;
        Ok(Self { header })
    }
    pub fn open(path: &Path, master_password: &str) -> Result<Self> {
        let mut file = File::open(path)?;
        let header = Header::read_from(&mut file, master_password)?;
        Ok(Self { header })
    }
}

impl Storage {
    pub fn exists(&self, name: &str) -> Result<bool> {
        println!("[exists] {}", name);
        Ok(true)
    }
    pub fn insert(&mut self, name: &str, reader: &mut impl Read) -> Result<()> {
        if self.exists(name)? {
            self.remove(name)?;
        }
        let content: Password = std::io::read_to_string(reader)?.into();
        println!("[insert] {} {:?}", name, content.as_str());
        Ok(())
    }
    pub fn search<'a>(&'a self, query: &'a str) -> Result<impl Iterator<Item = &'a PassName>> {
        Ok(std::iter::empty())
    }
    pub fn read(&self, name: &str) -> Result<impl Read + use<>> {
        if !self.exists(name)? {
            return Err(Error::new(ErrorKind::NotFound, "Not found"));
        }

        println!("[read] {}", name);
        Ok("a\nb\nc".as_bytes())
    }
    pub fn remove(&mut self, name: &str) -> Result<()> {
        if !self.exists(name)? {
            return Err(Error::new(ErrorKind::NotFound, "Not found"));
        }
        println!("[remove] {}", name);
        Ok(())
    }
    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        let mut content = self.read(old)?;
        self.insert(new, &mut content)?;
        self.remove(old)?;
        Ok(())
    }
}
