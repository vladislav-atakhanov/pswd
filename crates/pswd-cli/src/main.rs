mod args;
mod clipboard;
mod colors;
mod compact;
mod generate;
mod init;
mod utils;

use std::{
    io::{self, BufRead, BufReader, Cursor, Error, ErrorKind, IsTerminal, Read, Result},
    time::{SystemTime, UNIX_EPOCH},
};

use args::PswdArgs;
use clap::Parser;
use pswd_core::{PassName, Password, Storage};
use utils::{lock_storage, lock_storage_shared, open, storage_password};

fn main() {
    if let Err(e) = run() {
        println!("Error: {e}");
        std::process::exit(1)
    }
}

fn run() -> Result<()> {
    let args = PswdArgs::parse();
    use args::Commands::*;
    match args.command {
        Init { storage } => init::init(&storage.unwrap_or(args.path)),
        Compact { storage } => compact::compact(&storage.unwrap_or(args.path)),
        List { target } => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage_shared(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            let target = target.unwrap_or_default();
            let names = storage.search(&target)?;
            let count = names.len();
            for (name, _) in &names {
                println!("{}", name.as_str());
            }
            if count > 0 {
                return Ok(());
            }
            Err(Error::other(if target.is_empty() {
                "Storage is empty".into()
            } else {
                format!("{target:?} not found")
            }))
        }
        Move { old, new, force } => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            if !force
                && PassName::new(new.as_str()) != PassName::new(old.as_str())
                && storage.exists(&new)?
            {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    format!("{} already exists", new),
                ));
            }
            storage.rename(&old, &new)?;
            warn_if_compaction_recommended(&mut storage, &args.path);
            Ok(())
        }
        Remove { name, force } => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            storage.remove(&name).or_else(|e| {
                if force && e.kind() == ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(e)
                }
            })?;
            warn_if_compaction_recommended(&mut storage, &args.path);
            Ok(())
        }
        Show { name, clip } => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage_shared(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            let reader = storage.read(&name)?;

            if let Some(line) = clip {
                let mut buf_reader = BufReader::new(reader);
                let mut content = Password::default();
                for _ in 0..line.get() {
                    content.clear();
                    if buf_reader.read_line(&mut content)? == 0 {
                        return Err(Error::new(ErrorKind::UnexpectedEof, "File to small"));
                    }
                }
                trim_line_ending(&mut content);
                clipboard::copy(&name, &content, args.timeout)
            } else {
                let mut stdout = io::stdout().lock();
                let mut reader = colors::data_from(reader);
                io::copy(&mut reader, &mut stdout)?;
                Ok(())
            }
        }
        Generate {
            name,
            length,
            no_symbols,
            clip,
            force,
        } => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            let exists = storage.exists(&name)?;
            if !force && exists {
                return already_exists(&name);
            }
            let password = generate::generate_password(length, true, !no_symbols)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(Error::other)?;
            if exists {
                let mut reader = replace_first_line(storage.read(&name)?, &password)?;
                storage.insert(&name, &mut reader, now)?;
            } else {
                storage.insert(&name, &mut password.as_bytes(), now)?;
            }
            warn_if_compaction_recommended(&mut storage, &args.path);
            if clip {
                clipboard::copy(&name, &password, args.timeout)
            } else {
                println!(
                    "The generated password for {} is: {}",
                    colors::password(&name),
                    colors::data(&password)
                );
                Ok(())
            }
        }
        Insert {
            name,
            content,
            multiline,
            force,
        } => {
            let master = storage_password(&args.path)?;
            let content = match content {
                Some(content) => content,
                None => read_insert_content(&name, multiline)?,
            };
            let _lock = lock_storage(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            if !force && storage.exists(&name)? {
                return already_exists(&name);
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(Error::other)?;
            storage.insert(&name, &mut content.as_bytes(), now)?;
            warn_if_compaction_recommended(&mut storage, &args.path);
            Ok(())
        }
        Info => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage_shared(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            let file_size = std::fs::metadata(args.path.as_ref())?.len();
            let live = storage.live_bytes()?;
            let garbage = file_size.saturating_sub(live);
            let garbage_pct = if file_size == 0 {
                0
            } else {
                garbage.saturating_mul(100) / file_size
            };
            println!(
                "File: {file_size} bytes, live: {live} bytes, garbage: {garbage} bytes ({garbage_pct}%)"
            );
            Ok(())
        }
        ClearClipboard { time, hash } => clipboard::clear(time, Some(hash)),
    }
}

fn warn_if_compaction_recommended(storage: &mut Storage<std::fs::File>, path: &utils::StoragePath) {
    let Ok(file_size) = std::fs::metadata(path.as_ref()).map(|metadata| metadata.len()) else {
        return;
    };
    let Ok(live_size) = storage.live_bytes() else {
        return;
    };
    if should_recommend_compaction(file_size, live_size) {
        eprintln!("Storage has substantial obsolete data; run `pswd compact` to reclaim space.");
    }
}

fn should_recommend_compaction(file_size: u64, live_size: u64) -> bool {
    let garbage = file_size.saturating_sub(live_size);
    garbage >= 64 * 1024 && garbage >= live_size
}

#[cfg(test)]
mod tests {
    use super::should_recommend_compaction;

    #[test]
    fn recommends_only_when_garbage_is_at_least_64_kib_and_half_the_file() {
        assert!(!should_recommend_compaction(128 * 1024, 64 * 1024 + 1));
        assert!(should_recommend_compaction(128 * 1024, 64 * 1024));
        assert!(should_recommend_compaction(128 * 1024, 64 * 1024 - 1));
        assert!(!should_recommend_compaction(64 * 1024 - 1, 0));
        assert!(should_recommend_compaction(128 * 1024 + 1, 64 * 1024));
    }
}

fn already_exists<T>(name: &str) -> Result<T> {
    Err(Error::new(
        ErrorKind::AlreadyExists,
        format!("{} already exists", name),
    ))
}

fn trim_line_ending(line: &mut Password) {
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
}

fn read_insert_content(name: &str, multiline: bool) -> Result<Password> {
    let stdin = io::stdin();

    if multiline {
        if stdin.is_terminal() {
            println!("Enter contents of {name} and press Ctrl+D when finished:");
            println!();
        }
        let mut content = Password::default();
        stdin.lock().read_to_string(&mut content)?;
        return Ok(content);
    }

    if stdin.is_terminal() {
        return rpassword::prompt_password(format!("Enter password for {name}: "))
            .map(Password::from);
    }

    let mut content = Password::default();
    stdin.lock().read_line(&mut content)?;
    trim_line_ending(&mut content);
    Ok(content)
}

fn replace_first_line(reader: impl Read, new_first_line: &str) -> io::Result<impl Read> {
    let mut buf_reader = BufReader::new(reader);

    let mut discarded = Password::default();
    buf_reader.read_line(&mut discarded)?;

    let mut replacement = Password::from(new_first_line.to_string());
    if !new_first_line.ends_with('\n') {
        replacement.push('\n');
    }

    let new_reader = Cursor::new(replacement).chain(buf_reader);

    Ok(new_reader)
}
