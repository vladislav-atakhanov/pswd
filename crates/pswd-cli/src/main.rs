mod args;
mod init;

use std::io::Result;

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
        ChangePassword { .. } => init::init(&args.path, None),
        List { target } => {
            let storage = open(&args.path)?;
            let target = target.unwrap_or_default();
            storage.search(&target)?.for_each(|name| {
                println!("{}", name.as_str());
            });
            Ok(())
        }
        _ => {
            dbg!(args);
            Ok(())
        }
    }
}
