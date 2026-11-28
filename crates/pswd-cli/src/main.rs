mod args;
mod init;

use args::PswdArgs;
use clap::Parser;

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
        _ => {
            dbg!(args);
            Ok(())
        }
    }
}
