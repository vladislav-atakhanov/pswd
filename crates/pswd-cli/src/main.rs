mod args;
mod init;

use args::PswdArgs;
use clap::Parser;
use pswd_cli::open;

fn main() {
    if let Err(e) = run() {
        println!("Error: {e}");
        std::process::exit(1)
    }
}

fn run() -> Result<(), String> {
    let args = PswdArgs::parse();
    use args::Commands::*;
    match args.command {
        Init { storage, old, new } => {
            let storage = storage.unwrap_or(args.path);
            init::init(&storage, old.as_deref(), new.as_deref())
        }
        ChangePassword { old, new } => init::init(&args.path, old.as_deref(), new.as_deref()),
        List { target } => {
            let storage = open(&args.path)?;
            let target = target.unwrap_or_default();
            storage
                .search(&target)
                .map_err(|e| e.to_string())?
                .for_each(|name| {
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
