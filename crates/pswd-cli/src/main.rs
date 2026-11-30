mod args;
mod colors;
mod init;

use std::io::{Error, ErrorKind, Result};

use args::PswdArgs;
use clap::Parser;
use pswd_cli::open;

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
        Init { storage, master } => init::init(&storage.unwrap_or(args.path), master),
        List { target } => {
            let storage = open(&args.path)?;
            let target = target.unwrap_or_default();
            let names = storage.search(&target)?;
            let count = names.inspect(|name| println!("{}", name.as_str())).count();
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
            let mut storage = open(&args.path)?;
            if !force && storage.exists(&new)? {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    format!("{} already exists", new),
                ));
            }
            storage.rename(&old, &new)
        }
        Remove { name, force } => {
            let mut storage = open(&args.path)?;
            storage.remove(&name).or_else(|e| {
                if force && e.kind() == ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(e)
                }
            })
        }
        Insert {
            name,
            content,
            force,
        } => {
            let mut storage = open(&args.path)?;
            if !force && storage.exists(&name)? {
                return already_exists(&name);
            }
            if let Some(content) = content {
                return storage.insert(&name, &mut content.as_bytes());
            }
            Ok(())
        }
        _ => {
            dbg!(args);
            Ok(())
        }
    }
}

fn already_exists<T>(name: &str) -> Result<T> {
    Err(Error::new(
        ErrorKind::AlreadyExists,
        format!("{} already exists", name),
    ))
}
