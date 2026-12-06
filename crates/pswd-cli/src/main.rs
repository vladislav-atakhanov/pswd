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
use pswd_core::{PassName, Password};
use utils::{lock_storage, lock_storage_shared, open, open_write, storage_password};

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
            let mut storage = open_write(&args.path, &master)?;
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
            Ok(())
        }
        Remove { name, force } => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage(&args.path)?;
            let mut storage = open_write(&args.path, &master)?;
            storage.remove(&name).or_else(|e| {
                if force && e.kind() == ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(e)
                }
            })?;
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
            let mut storage = open_write(&args.path, &master)?;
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
            multiline,
            force,
        } => {
            let master = storage_password(&args.path)?;
            let content = read_insert_content(&name, multiline)?;
            let _lock = lock_storage(&args.path)?;
            let mut storage = open_write(&args.path, &master)?;
            if !force && storage.exists(&name)? {
                return already_exists(&name);
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(Error::other)?;
            storage.insert(&name, &mut content.as_bytes(), now)?;
            Ok(())
        }
        Info => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage_shared(&args.path)?;
            let _storage = open(&args.path, &master)?;
            let file_size = std::fs::metadata(args.path.as_ref())?.len();
            println!("File: {file_size} bytes");
            Ok(())
        }
        ClearClipboard { time, hash } => clipboard::clear(time, Some(hash)),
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
