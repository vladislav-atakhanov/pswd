use std::{
    io::{Error, ErrorKind, Read, Result, SeekFrom},
    time::Duration,
};

use crate::{
    backend::StorageBackend,
    data::{self, DataReader},
    page::PageStore,
    pass_name::PassName,
    tree,
};

use super::Storage;

impl<B: StorageBackend> Storage<B> {
    pub(super) fn entry(&mut self, name: &str) -> Result<Option<tree::TreeEntry>> {
        let root = self.root();
        let page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        tree::lookup(&mut self.backend, &page_store, root, name)
    }

    fn read_entry(&mut self, entry: &tree::TreeEntry) -> Result<DataReader<'_, B>> {
        data::read(
            &mut self.backend,
            &self.header.vault_key,
            entry.offset,
            entry.length,
        )
    }

    pub fn exists(&mut self, name: &str) -> Result<bool> {
        Ok(self.entry(name)?.is_some())
    }

    pub fn insert(
        &mut self,
        name: &str,
        reader: &mut impl Read,
        since_epoch: Duration,
    ) -> Result<()> {
        self.ensure_commit_healthy()?;
        let modified_at = u32::try_from(since_epoch.as_secs() / 60)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "timestamp overflow"))?;
        self.insert_reader(name, reader, modified_at)
    }

    /// Replaces the first line of an entry and stores the updated content.
    pub fn replace_first_line(
        &mut self,
        name: &str,
        first_line: &str,
        since_epoch: Duration,
    ) -> Result<()> {
        self.ensure_commit_healthy()?;
        let modified_at = u32::try_from(since_epoch.as_secs() / 60)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "timestamp overflow"))?;
        let entry = self
            .entry(name)?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "Not found"))?;
        let rollback = self.backend.len()?;
        let (data, content_hash) = data::write_replacing_first_line(
            &mut self.backend,
            &self.header.vault_key,
            data::DataRef {
                offset: entry.offset,
                length: entry.length,
            },
            first_line.as_bytes(),
        )?;
        self.finish_insert(name, data, content_hash, modified_at, rollback)
    }

    fn insert_reader(
        &mut self,
        name: &str,
        reader: &mut impl Read,
        modified_at: u32,
    ) -> Result<()> {
        let rollback = self.backend.len()?;
        let (data, content_hash) =
            data::write_from_reader(&mut self.backend, &self.header.vault_key, reader)?;
        self.finish_insert(name, data, content_hash, modified_at, rollback)
    }

    fn finish_insert(
        &mut self,
        name: &str,
        data: data::DataRef,
        content_hash: [u8; 32],
        modified_at: u32,
        rollback: u64,
    ) -> Result<()> {
        let existing = self.entry(name)?;
        if let Some(entry) = &existing
            && entry.name.as_str() == name
            && entry.modified_at == modified_at
            && entry.length == data.length
        {
            let (existing_length, existing_hash) = data::hash_reader(&mut self.read_entry(entry)?)?;
            if existing_length == data.length && existing_hash == content_hash {
                self.backend.truncate(rollback)?;
                self.backend.seek(SeekFrom::Start(rollback))?;
                return Ok(());
            }
        }

        let generation = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let root = self.root();
        self.backend.sync()?;
        let mut page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        let new_root = tree::upsert_at(
            &mut self.backend,
            &mut page_store,
            root,
            generation,
            tree::TreeEntry {
                name: PassName::new(name),
                modified_at,
                offset: data.offset,
                length: data.length,
            },
        )?;
        self.backend.sync()?;
        self.commit_root(new_root)
    }

    pub fn oldest(&mut self) -> Result<(PassName, Duration)> {
        let root = self.root();
        let page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        tree::oldest(&mut self.backend, &page_store, root)?
            .map(|entry| {
                (
                    entry.name,
                    Duration::from_secs(u64::from(entry.modified_at) * 60),
                )
            })
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "Storage is empty"))
    }

    pub fn search(&mut self, query: &str) -> Result<Vec<(PassName, Duration)>> {
        self.search_iter(query)?.collect()
    }

    /// Lazily yields matching entries in key order, one tree leaf at a time.
    pub fn search_iter(
        &mut self,
        query: &str,
    ) -> Result<impl Iterator<Item = Result<(PassName, Duration)>> + '_> {
        let root = self.root();
        let page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        Ok(
            tree::scan_prefix_iter(&mut self.backend, page_store, root, query)?.map(|entry| {
                entry.map(|entry| {
                    (
                        entry.name,
                        Duration::from_secs(u64::from(entry.modified_at) * 60),
                    )
                })
            }),
        )
    }

    pub fn read(&mut self, name: &str) -> Result<DataReader<'_, B>> {
        let entry = self
            .entry(name)?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "Not found"))?;
        self.read_entry(&entry)
    }

    pub fn remove(&mut self, name: &str) -> Result<()> {
        self.ensure_commit_healthy()?;
        if self.entry(name)?.is_none() {
            return Err(Error::new(ErrorKind::NotFound, "Not found"));
        }
        let generation = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let root = self.root();
        let mut page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        let new_root = tree::remove_at(&mut self.backend, &mut page_store, root, generation, name)?;
        self.backend.sync()?;
        self.commit_root(new_root)
    }

    pub fn modified_at(&mut self, name: &str) -> Result<Duration> {
        self.entry(name)?
            .map(|entry| Duration::from_secs(u64::from(entry.modified_at) * 60))
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "Not found"))
    }

    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        self.ensure_commit_healthy()?;
        let entry = self
            .entry(old)?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "Not found"))?;
        let new_name = PassName::new(new);
        if entry.name.as_str() == new {
            return Ok(());
        }
        let generation = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let mut page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        let mut root = self.root();
        if entry.name.normalized() != new_name.normalized() {
            root = tree::remove_at(&mut self.backend, &mut page_store, root, generation, old)?;
        }
        root = tree::upsert_at(
            &mut self.backend,
            &mut page_store,
            root,
            generation,
            tree::TreeEntry {
                name: new_name,
                ..entry
            },
        )?;
        self.backend.sync()?;
        self.commit_root(root)
    }

    /// Removes `prefix` itself (if present) and every entry under `prefix/`.
    /// Returns the number of removed entries.
    pub fn remove_prefix(&mut self, prefix: &str) -> Result<usize> {
        if prefix.is_empty() {
            return Err(Error::new(ErrorKind::InvalidInput, "prefix is empty"));
        }
        self.ensure_commit_healthy()?;
        let prefix_norm = prefix.to_lowercase();
        let matches = {
            let root = self.root();
            let page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
            tree::scan_prefix(&mut self.backend, &page_store, root, prefix)?
                .into_iter()
                .filter(|entry| is_in_prefix(entry.name.normalized(), &prefix_norm))
                .collect::<Vec<_>>()
        };
        if matches.is_empty() {
            return Ok(0);
        }
        let generation = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let mut root = self.root();
        let mut page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        for entry in &matches {
            root = tree::remove_at(
                &mut self.backend,
                &mut page_store,
                root,
                generation,
                entry.name.as_str(),
            )?;
        }
        self.backend.sync()?;
        self.commit_root(root)?;
        Ok(matches.len())
    }

    /// Renames `prefix` and every entry under `prefix/` to `new` / `new/...`,
    /// preserving content and modified_at. Returns the number of moved entries.
    pub fn rename_prefix(&mut self, old: &str, new: &str) -> Result<usize> {
        if old.is_empty() || new.is_empty() {
            return Err(Error::new(ErrorKind::InvalidInput, "prefix is empty"));
        }
        let old_norm = old.to_lowercase();
        let new_norm = new.to_lowercase();
        if new_norm.starts_with(&format!("{old_norm}/")) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "cannot move a directory into itself",
            ));
        }
        self.ensure_commit_healthy()?;
        let matches = {
            let root = self.root();
            let page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
            tree::scan_prefix(&mut self.backend, &page_store, root, old)?
                .into_iter()
                .filter(|entry| is_in_prefix(entry.name.normalized(), &old_norm))
                .collect::<Vec<_>>()
        };
        if matches.is_empty() {
            return Err(Error::new(ErrorKind::NotFound, "Not found"));
        }
        if old == new {
            return Ok(0);
        }
        let targets = matches
            .iter()
            .map(|entry| {
                (
                    format!(
                        "{new}{}",
                        suffix_after_prefix(entry.name.as_str(), &old_norm)
                    ),
                    entry,
                )
            })
            .collect::<Vec<_>>();
        // Check every target before writing so the batch is all-or-nothing.
        for (target, _) in &targets {
            let target_norm = target.to_lowercase();
            let is_moved_entry = matches
                .iter()
                .any(|entry| entry.name.normalized() == target_norm);
            if !is_moved_entry && self.entry(target)?.is_some() {
                return Err(Error::new(ErrorKind::AlreadyExists, "Already exists"));
            }
        }
        let generation = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let mut root = self.root();
        let mut page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        for (target, entry) in targets {
            if old_norm != new_norm {
                root = tree::remove_at(
                    &mut self.backend,
                    &mut page_store,
                    root,
                    generation,
                    entry.name.as_str(),
                )?;
            }
            root = tree::upsert_at(
                &mut self.backend,
                &mut page_store,
                root,
                generation,
                tree::TreeEntry {
                    name: PassName::new(target),
                    ..entry.clone()
                },
            )?;
        }
        self.backend.sync()?;
        self.commit_root(root)?;
        Ok(matches.len())
    }
}

fn is_in_prefix(name: &str, prefix_norm: &str) -> bool {
    name == prefix_norm
        || (name.starts_with(prefix_norm) && name[prefix_norm.len()..].starts_with('/'))
}

/// Returns `name` with the (case-insensitive) `prefix` removed.
fn suffix_after_prefix(name: &str, prefix: &str) -> String {
    let mut lowered = String::new();
    for (index, character) in name.char_indices() {
        lowered.extend(character.to_lowercase());
        if lowered == prefix {
            return name[index + character.len_utf8()..].to_owned();
        }
        if lowered.len() >= prefix.len() && !prefix.starts_with(&lowered) {
            break;
        }
    }
    name.to_lowercase()[prefix.len()..].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{page::PAGE_SIZE, storage::test_util::*};

    #[test]
    fn storage_insert_read_exists_round_trip() {
        let mut storage = new_vault();
        assert!(!storage.exists("alpha").unwrap());
        storage
            .insert("alpha", &mut "secret".as_bytes(), Duration::from_secs(120))
            .unwrap();
        assert!(storage.exists("alpha").unwrap());
        assert_eq!(read_to_string(storage.read("alpha").unwrap()), "secret");
        assert_eq!(
            storage.modified_at("alpha").unwrap(),
            Duration::from_secs(120)
        );

        let storage = reopen(storage);
        let mut storage = storage;
        assert_eq!(read_to_string(storage.read("alpha").unwrap()), "secret");
        assert_eq!(storage.generation(), 1);
    }

    #[test]
    fn replace_first_line_preserves_tail_and_newline_behavior() {
        for (original, replacement, expected) in [
            (b"old\ntail\n".as_slice(), "new", b"new\ntail\n".as_slice()),
            (b"old\ntail".as_slice(), "new\n", b"new\ntail".as_slice()),
            (b"old".as_slice(), "new", b"new\n".as_slice()),
            (b"".as_slice(), "new", b"new\n".as_slice()),
        ] {
            let mut storage = new_vault();
            let mut original = original;
            storage
                .insert("alpha", &mut original, Duration::ZERO)
                .unwrap();
            storage
                .replace_first_line("alpha", replacement, Duration::ZERO)
                .unwrap();
            let mut actual = Vec::new();
            storage
                .read("alpha")
                .unwrap()
                .read_to_end(&mut actual)
                .unwrap();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn replace_first_line_streams_entries_across_chunk_boundaries() {
        let tail = "t".repeat(PAGE_SIZE * 3 + 17);
        let cases = [
            (format!("old\n{tail}"), format!("new\n{tail}")),
            (
                format!("{}\ntail", "x".repeat(PAGE_SIZE * 2 + 5)),
                "new\ntail".to_owned(),
            ),
            // Without a newline the whole old content is the first line.
            ("x".repeat(PAGE_SIZE * 2 + 5), "new\n".to_owned()),
        ];
        for (original, expected) in cases {
            let mut storage = new_vault();
            storage
                .insert("alpha", &mut original.as_bytes(), Duration::ZERO)
                .unwrap();
            storage
                .replace_first_line("alpha", "new", Duration::ZERO)
                .unwrap();
            assert_eq!(read_to_string(storage.read("alpha").unwrap()), expected);
        }
    }

    #[test]
    fn replace_first_line_with_same_content_is_a_byte_for_byte_noop() {
        let mut storage = new_vault();
        storage
            .insert("alpha", &mut b"old\ntail".as_slice(), Duration::ZERO)
            .unwrap();
        let bytes_before = into_bytes_ref(&storage);
        let generation_before = storage.generation();
        storage
            .replace_first_line("alpha", "old", Duration::ZERO)
            .unwrap();
        assert_eq!(storage.generation(), generation_before);
        assert_eq!(into_bytes_ref(&storage), bytes_before);
        assert_eq!(read_to_string(storage.read("alpha").unwrap()), "old\ntail");
    }

    #[test]
    fn noop_insert_of_empty_entry_keeps_storage_bytes() {
        let mut storage = new_vault();
        storage
            .insert("alpha", &mut b"".as_slice(), Duration::ZERO)
            .unwrap();
        let bytes_before = into_bytes_ref(&storage);
        storage
            .insert("alpha", &mut b"".as_slice(), Duration::ZERO)
            .unwrap();
        assert_eq!(into_bytes_ref(&storage), bytes_before);
        assert_eq!(read_to_string(storage.read("alpha").unwrap()), "");
    }

    #[test]
    fn storage_remove_and_not_found() {
        let mut storage = new_vault();
        storage
            .insert("alpha", &mut "secret".as_bytes(), Duration::ZERO)
            .unwrap();
        storage.remove("alpha").unwrap();
        assert!(!storage.exists("alpha").unwrap());
        let err = storage.remove("alpha").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        let err = storage.read("alpha").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn storage_search_min_and_order() {
        let mut storage = new_vault();
        storage
            .insert("Beta", &mut b"b".as_slice(), Duration::from_secs(120))
            .unwrap();
        storage
            .insert("alpha", &mut b"a".as_slice(), Duration::from_secs(60))
            .unwrap();
        storage
            .insert("betamax", &mut b"bx".as_slice(), Duration::from_secs(180))
            .unwrap();
        let names: Vec<_> = storage
            .search("be")
            .unwrap()
            .into_iter()
            .map(|(name, _)| name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["Beta", "betamax"]);
        let (name, at) = storage.oldest().unwrap();
        assert_eq!(name.as_str(), "alpha");
        assert_eq!(at, Duration::from_secs(60));
    }

    #[test]
    fn storage_rename_replace_and_noop_generation() {
        let mut storage = new_vault();
        storage
            .insert("Alpha", &mut b"one".as_slice(), Duration::from_secs(60))
            .unwrap();
        let generation_before = storage.generation();
        let root_before = storage.root();
        let bytes_before = into_bytes_ref(&storage);
        storage
            .insert("Alpha", &mut b"one".as_slice(), Duration::from_secs(60))
            .unwrap();
        assert_eq!(storage.generation(), generation_before);
        assert_eq!(storage.root(), root_before);
        assert_eq!(into_bytes_ref(&storage), bytes_before);

        storage
            .insert("Alpha", &mut b"two".as_slice(), Duration::from_secs(60))
            .unwrap();
        assert_eq!(storage.generation(), generation_before + 1);
        assert_eq!(read_to_string(storage.read("Alpha").unwrap()), "two");

        let generation_before = storage.generation();
        storage.rename("Alpha", "Beta").unwrap();
        assert_eq!(storage.generation(), generation_before + 1);
        assert!(!storage.exists("Alpha").unwrap());
        assert_eq!(read_to_string(storage.read("Beta").unwrap()), "two");

        let generation_before = storage.generation();
        storage.rename("Beta", "beta").unwrap();
        assert_eq!(storage.generation(), generation_before + 1);
        assert_eq!(read_to_string(storage.read("beta").unwrap()), "two");

        let generation_before = storage.generation();
        let root_before = storage.root();
        let bytes_before = into_bytes_ref(&storage);
        storage.rename("beta", "beta").unwrap();
        assert_eq!(storage.generation(), generation_before);
        assert_eq!(storage.root(), root_before);
        assert_eq!(into_bytes_ref(&storage), bytes_before);

        let names: Vec<_> = storage
            .search("")
            .unwrap()
            .into_iter()
            .map(|(name, _)| name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["beta"]);
    }

    #[test]
    fn remove_prefix_removes_only_the_exact_segment() {
        let mut storage = new_vault();
        for (name, value) in [
            ("mail", "m"),
            ("mail/gmail", "g"),
            ("mailer", "er"),
            ("mailx.txt", "x"),
        ] {
            storage
                .insert(name, &mut value.as_bytes(), Duration::ZERO)
                .unwrap();
        }
        let generation_before = storage.generation();
        assert_eq!(storage.remove_prefix("mail").unwrap(), 2);
        assert_eq!(storage.generation(), generation_before + 1);
        assert!(!storage.exists("mail").unwrap());
        assert!(!storage.exists("mail/gmail").unwrap());
        assert!(storage.exists("mailer").unwrap());
        assert!(storage.exists("mailx.txt").unwrap());

        let mut storage = reopen(storage);
        assert!(!storage.exists("mail").unwrap());
        assert!(!storage.exists("mail/gmail").unwrap());
        assert!(storage.exists("mailer").unwrap());
        assert_eq!(read_to_string(storage.read("mailer").unwrap()), "er");
    }

    #[test]
    fn remove_prefix_absent_is_a_noop() {
        let mut storage = new_vault();
        storage
            .insert("alpha", &mut b"a".as_slice(), Duration::ZERO)
            .unwrap();
        let generation_before = storage.generation();
        let bytes_before = into_bytes_ref(&storage);
        assert_eq!(storage.remove_prefix("mail").unwrap(), 0);
        assert_eq!(storage.generation(), generation_before);
        assert_eq!(into_bytes_ref(&storage), bytes_before);
    }

    #[test]
    fn rename_prefix_moves_entries_and_preserves_metadata() {
        let mut storage = new_vault();
        storage
            .insert("mail", &mut b"m".as_slice(), Duration::from_secs(60))
            .unwrap();
        storage
            .insert("mail/gmail", &mut b"g".as_slice(), Duration::from_secs(120))
            .unwrap();
        storage
            .insert("other", &mut b"o".as_slice(), Duration::ZERO)
            .unwrap();
        let generation_before = storage.generation();
        assert_eq!(storage.rename_prefix("mail", "work").unwrap(), 2);
        assert_eq!(storage.generation(), generation_before + 1);
        assert!(!storage.exists("mail").unwrap());
        assert!(!storage.exists("mail/gmail").unwrap());
        assert_eq!(read_to_string(storage.read("work").unwrap()), "m");
        assert_eq!(read_to_string(storage.read("work/gmail").unwrap()), "g");
        assert_eq!(
            storage.modified_at("work").unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(
            storage.modified_at("work/gmail").unwrap(),
            Duration::from_secs(120)
        );
        assert_eq!(read_to_string(storage.read("other").unwrap()), "o");
    }

    #[test]
    fn rename_prefix_rejects_an_existing_target_without_writing() {
        let mut storage = new_vault();
        storage
            .insert("mail", &mut b"m".as_slice(), Duration::ZERO)
            .unwrap();
        storage
            .insert("mail/gmail", &mut b"g".as_slice(), Duration::ZERO)
            .unwrap();
        storage
            .insert("work", &mut b"w".as_slice(), Duration::ZERO)
            .unwrap();
        let generation_before = storage.generation();
        let bytes_before = into_bytes_ref(&storage);
        let err = storage.rename_prefix("mail", "work").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(storage.generation(), generation_before);
        assert_eq!(into_bytes_ref(&storage), bytes_before);
        assert_eq!(read_to_string(storage.read("mail").unwrap()), "m");
        assert_eq!(read_to_string(storage.read("mail/gmail").unwrap()), "g");
    }

    #[test]
    fn rename_prefix_rejects_moving_under_itself() {
        let mut storage = new_vault();
        storage
            .insert("a", &mut b"a".as_slice(), Duration::ZERO)
            .unwrap();
        storage
            .insert("a/x", &mut b"x".as_slice(), Duration::ZERO)
            .unwrap();
        let generation_before = storage.generation();
        let bytes_before = into_bytes_ref(&storage);
        let err = storage.rename_prefix("a", "a/b").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(storage.generation(), generation_before);
        assert_eq!(into_bytes_ref(&storage), bytes_before);
    }

    #[test]
    fn rename_prefix_supports_case_only_renames() {
        let mut storage = new_vault();
        storage
            .insert("mail", &mut b"m".as_slice(), Duration::ZERO)
            .unwrap();
        storage
            .insert("mail/gmail", &mut b"g".as_slice(), Duration::ZERO)
            .unwrap();
        let generation_before = storage.generation();
        assert_eq!(storage.rename_prefix("mail", "Mail").unwrap(), 2);
        assert_eq!(storage.generation(), generation_before + 1);
        assert_eq!(read_to_string(storage.read("mail").unwrap()), "m");
        assert_eq!(read_to_string(storage.read("MAIL/GMAIL").unwrap()), "g");
    }

    #[test]
    fn rename_prefix_missing_old_is_not_found() {
        let mut storage = new_vault();
        let generation_before = storage.generation();
        let err = storage.rename_prefix("mail", "work").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(storage.generation(), generation_before);
    }
}
