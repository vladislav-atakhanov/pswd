mod args;
mod cli;
mod clipboard;
mod colors;
mod compact;
mod editing;
mod entry;
mod fs;
mod fzf;
mod generate;
mod init;
mod interactive;
mod string_array;
mod ui;
mod utils;

#[cfg(test)]
mod test_util;

fn main() {
    // Windows consoles only interpret ANSI color codes with virtual terminal
    // processing enabled; `colored` does not enable it on its own.
    #[cfg(windows)]
    colored::control::set_virtual_terminal(true).ok();
    if let Err(e) = cli::run() {
        eprintln!("Error: {e}");
        std::process::exit(1)
    }
}
