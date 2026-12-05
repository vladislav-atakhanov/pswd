use std::num::{NonZeroU64, NonZeroUsize};

use clap::{Parser, Subcommand};

use crate::utils::StoragePath;
use pswd_core::Password;

#[derive(Debug, Parser)]
pub(crate) struct PswdArgs {
    #[arg(long, env = "PSWD_VAULT", global = true, default_value_t = StoragePath::default())]
    pub(crate) path: StoragePath,

    #[command(subcommand)]
    pub(crate) command: Commands,

    #[arg(long, env = "PSWD_CLIP_TIME", global = true, default_value_t = 45)]
    pub(crate) timeout: u64,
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
        clip: Option<NonZeroUsize>,
    },

    /// Initialize new password storage with master password, also reencrypt exists.
    Init {
        storage: Option<StoragePath>,
        master: Option<Password>,
    },

    /// Generate a new password of pass-length.
    /// Replace only the first line of an existing file with a new password.
    #[command(alias = "gen")]
    Generate {
        name: String,

        #[arg(default_value_t = 24)]
        length: usize,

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
        content: Option<Password>,

        /// Read multi-line contents until EOF.
        #[arg(short, long, alias = "multi-line")]
        multiline: bool,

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

    /// List passwords.
    #[command(name = "ls")]
    List { target: Option<String> },

    /// Repack the storage file: copy all entries into a fresh container and
    /// atomically replace the old file (compaction for append-only v1).
    #[command(name = "compact", alias = "gc")]
    Compact { storage: Option<StoragePath> },

    /// Show storage size and garbage.
    Info,

    #[command(hide = true)]
    ClearClipboard {
        #[arg(long)]
        time: NonZeroU64,

        #[arg(long)]
        hash: String,
    },
}
