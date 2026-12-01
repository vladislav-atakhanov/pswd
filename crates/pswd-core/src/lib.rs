use std::{
    fs::{File, OpenOptions},
    io::{Error, ErrorKind, Read, Result, Seek, SeekFrom},
    path::Path,
    time::Duration,
};

mod commit;
mod header;
mod pass_name;

use crate::{
    commit::{COMMIT_A_OFFSET, COMMIT_B_OFFSET, CommitRecord},
    header::Header,
};
pub use pass_name::PassName;

use zeroize::Zeroizing;
pub type Password = Zeroizing<String>;

pub struct Storage {
    file: File,
    header: Header,
    active_commit: CommitRecord,
    active_slot: u8,
}

impl Storage {
    pub fn new(path: &Path, master_password: &str) -> Result<Self> {
        let mut file = File::create_new(path)?;
        let header = Header::new()?;
        header.write_all(&mut file, master_password)?;

        let first = CommitRecord::new(0, 0, header.vault_key.as_slice(), 0)?;
        let second = CommitRecord::new(0, 0, header.vault_key.as_slice(), 1)?;
        first.write_to(&mut file, COMMIT_A_OFFSET)?;
        second.write_to(&mut file, COMMIT_B_OFFSET)?;
        file.sync_all()?;

        Ok(Self {
            file,
            header,
            active_commit: first,
            active_slot: 0,
        })
    }

    pub fn open(path: &Path, master_password: &str) -> Result<Self> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let header = Header::read_from(&mut file, master_password)?;

        file.seek(SeekFrom::Start(COMMIT_A_OFFSET))?;
        let first = CommitRecord::read_from(&mut file, header.vault_key.as_slice(), 0).ok();
        file.seek(SeekFrom::Start(COMMIT_B_OFFSET))?;
        let second = CommitRecord::read_from(&mut file, header.vault_key.as_slice(), 1).ok();

        let (active_slot, active_commit) = [(0u8, first), (1, second)]
            .into_iter()
            .filter_map(|(slot, record)| record.map(|record| (slot, record)))
            .max_by_key(|(_, record)| record.generation())
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "No valid commit record"))?;

        Ok(Self {
            file,
            header,
            active_commit,
            active_slot,
        })
    }

    pub fn commit_root(&mut self, new_root: u64) -> Result<()> {
        let generation = self
            .active_commit
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let slot = 1 - self.active_slot;
        let record =
            CommitRecord::new(new_root, generation, self.header.vault_key.as_slice(), slot)?;

        record.write_to(&mut self.file, commit_offset(slot))?;
        self.file.sync_all()?;

        self.active_commit = record;
        self.active_slot = slot;
        Ok(())
    }

    pub fn root(&self) -> u64 {
        self.active_commit.root()
    }

    pub fn generation(&self) -> u64 {
        self.active_commit.generation()
    }
}

fn commit_offset(slot: u8) -> u64 {
    if slot == 0 {
        COMMIT_A_OFFSET
    } else {
        COMMIT_B_OFFSET
    }
}

impl Storage {
    pub fn exists(&self, name: &str) -> Result<bool> {
        println!("[exists] {}", name);
        Ok(true)
    }
    pub fn insert(
        &mut self,
        name: &str,
        reader: &mut impl Read,
        since_epoch: Duration,
    ) -> Result<()> {
        let modified_at = u32::try_from(since_epoch.as_secs() / 60)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "timestamp overflow"))?;
        if self.exists(name)? {
            self.remove(name)?;
        }
        let content: Password = std::io::read_to_string(reader)?.into();
        println!("[insert] {} {:?} {:?}", name, content.as_str(), modified_at);
        Ok(())
    }
    pub fn min(&self) -> Result<(&PassName, Duration)> {
        self.search("")?
            .min_by_key(|(_, d)| *d)
            .ok_or(Error::new(ErrorKind::NotFound, "Storage is empty"))
    }
    pub fn search<'a>(
        &'a self,
        _query: &'a str,
    ) -> Result<impl Iterator<Item = (&'a PassName, Duration)>> {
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
    pub fn modified_at(&self, name: &str) -> Result<Duration> {
        if !self.exists(name)? {
            return Err(Error::new(ErrorKind::NotFound, "Not found"));
        }
        Ok(Duration::ZERO)
    }
    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        let modified_at = self.modified_at(old)?;
        let mut content = self.read(old)?;
        self.insert(new, &mut content, modified_at)?;
        self.remove(old)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::COMMIT_LEN;
    use std::{
        io::Write as _,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
    const PASSWORD: &str = "master";

    struct TempVault(PathBuf);

    impl TempVault {
        fn new() -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            Self(std::env::temp_dir().join(format!("pswd-core-{}-{id}.pswd", std::process::id())))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempVault {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn corrupt_slot(path: &Path, slot: u8) {
        let mut file = OpenOptions::new().write(true).open(path).unwrap();
        file.seek(SeekFrom::Start(commit_offset(slot))).unwrap();
        file.write_all(&[0u8; COMMIT_LEN]).unwrap();
        file.sync_all().unwrap();
    }

    #[test]
    fn new_starts_with_empty_root() {
        let vault = TempVault::new();
        let storage = Storage::new(vault.path(), PASSWORD).unwrap();
        assert_eq!(storage.root(), 0);
        assert_eq!(storage.generation(), 0);

        let len = std::fs::metadata(vault.path()).unwrap().len();
        assert!(len >= COMMIT_B_OFFSET + COMMIT_LEN as u64);

        let mut header_bytes = [0u8; 128];
        let mut file = File::open(vault.path()).unwrap();
        file.read_exact(&mut header_bytes).unwrap();
        assert!(header_bytes[9..28].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn commits_survive_reopen() {
        let vault = TempVault::new();
        {
            let mut storage = Storage::new(vault.path(), PASSWORD).unwrap();
            storage.commit_root(42).unwrap();
        }
        {
            let storage = Storage::open(vault.path(), PASSWORD).unwrap();
            assert_eq!(storage.root(), 42);
            assert_eq!(storage.generation(), 1);
        }
        {
            let mut storage = Storage::open(vault.path(), PASSWORD).unwrap();
            storage.commit_root(43).unwrap();
        }
        let storage = Storage::open(vault.path(), PASSWORD).unwrap();
        assert_eq!(storage.root(), 43);
        assert_eq!(storage.generation(), 2);
    }

    #[test]
    fn corrupt_inactive_slot_is_ignored() {
        let vault = TempVault::new();
        Storage::new(vault.path(), PASSWORD).unwrap();
        corrupt_slot(vault.path(), 1);

        let storage = Storage::open(vault.path(), PASSWORD).unwrap();
        assert_eq!(storage.root(), 0);
        assert_eq!(storage.generation(), 0);
    }

    #[test]
    fn both_corrupted_commits_are_rejected() {
        let vault = TempVault::new();
        Storage::new(vault.path(), PASSWORD).unwrap();
        corrupt_slot(vault.path(), 0);
        corrupt_slot(vault.path(), 1);

        let error = Storage::open(vault.path(), PASSWORD).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }
}
