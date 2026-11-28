use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
pub(crate) struct PswdArgs {
    #[arg(short, long, default_value_os_t=default_storage_path(), env="PSWD_VAULT", global=true)]
    pub(crate) path: PathBuf,

    #[command(subcommand)]
    pub(crate) command: Commands,
}
fn default_storage_path() -> PathBuf {
    dirs::home_dir().unwrap().join(".vault.pswd")
}

#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Show existing password and optionally put it on the clipboard.
    Show {
        name: String,
        #[arg(
            short,
            long,
            value_name = "LINE_NUMBER",
            num_args = 0..=1,
            default_missing_value = "1",
            require_equals = true
        )]
        clip: Option<usize>,
    },

    /// Initialize new password storage with master password, also reencrypt exists.
    Init {
        storage: Option<PathBuf>,
        old: Option<String>,
        new: Option<String>,
    },

    /// Generate a new password of pass-length.
    /// Replace only the first line of an existing file with a new password.
    #[command(alias = "gen")]
    Generate {
        name: String,

        #[arg(default_value_t = 24)]
        length: u8,

        #[arg(short, long)]
        no_symbols: bool,

        /// Copy to clipboard
        #[arg(short)]
        clip: bool,

        #[arg(short, long)]
        force: bool,
    },

    /// Insert new password.
    #[command(alias = "add")]
    Insert {
        name: String,
        content: Option<String>,

        #[arg(short, long)]
        force: bool,
    },

    /// Remove existing password or directory, optionally forcefully.
    #[command(name = "rm", aliases=["remove", "delete"])]
    Remove {
        name: String,

        #[arg(short, long)]
        force: bool,
    },

    /// Renames or moves old-path to new-path, optionally forcefully.
    #[command(name = "mv", aliases=["move", "rename"])]
    Move {
        old: String,
        new: String,

        #[arg(short, long)]
        force: bool,
    },

    /// Change master password of storage.
    #[command(name = "passwd")]
    ChangePassword {
        old: Option<String>,
        new: Option<String>,
    },

    /// List passwords.
    #[command(name = "ls")]
    List { target: Option<String> },

    #[command(hide = true)]
    ClearClipboard {
        #[arg(long)]
        time: u64,

        #[arg(long)]
        hash: String,
    },
}
