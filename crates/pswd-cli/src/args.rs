use std::num::{NonZeroU64, NonZeroUsize};

use clap::{Parser, Subcommand};

use crate::utils::StoragePath;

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
    /// Show an entry, or pick one with fzf when no name is given.
    Show {
        name: Option<String>,

        #[arg(long)]
        yes: bool,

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

    /// Initialize new password storage, or re-encrypt an existing one with a new master password.
    Init { storage: Option<StoragePath> },

    /// Generate a new password of pass-length.
    /// Replace only the first line of an existing file with a new password.
    #[command(alias = "gen")]
    Generate {
        name: String,

        #[arg(default_value = "24")]
        length: NonZeroUsize,

        #[arg(short, long)]
        no_symbols: bool,

        /// Copy to clipboard
        #[arg(short)]
        clip: bool,

        /// Overwrite an existing entry.
        #[arg(short, long)]
        force: bool,

        /// Skip confirmation before displaying the generated password.
        #[arg(long)]
        yes: bool,
    },

    /// Insert a new password from a hidden prompt or stdin.
    #[command(alias = "add")]
    Insert {
        name: String,

        /// Read multi-line contents until EOF.
        #[arg(short, long, alias = "multi-line")]
        multiline: bool,

        #[arg(short, long)]
        force: bool,
    },

    /// Open an entry in $VISUAL/$EDITOR; pick with fzf or create it when nothing matches.
    Edit { name: Option<String> },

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

    /// Restore the previous snapshot if the current one is corrupted.
    Recover { storage: Option<StoragePath> },

    /// Show storage size and garbage.
    Info,

    #[command(hide = true)]
    ClearClipboard {
        #[arg(long)]
        time: NonZeroU64,
    },
}

#[cfg(test)]
mod tests {
    use super::PswdArgs;
    use clap::Parser;

    #[test]
    fn generate_rejects_zero_length() {
        assert!(PswdArgs::try_parse_from(["pswd", "gen", "name", "0"]).is_err());
    }

    #[test]
    fn show_parses_optional_name_and_clip() {
        use crate::args::Commands;
        let args = PswdArgs::try_parse_from(["pswd", "show"]).unwrap();
        assert!(matches!(
            args.command,
            Commands::Show {
                name: None,
                clip: None,
                yes: false
            }
        ));

        let args = PswdArgs::try_parse_from(["pswd", "show", "--clip"]).unwrap();
        assert!(
            matches!(args.command, Commands::Show { name: None, clip: Some(n), yes: false } if n.get() == 1)
        );

        let args = PswdArgs::try_parse_from(["pswd", "show", "mail", "--clip=2"]).unwrap();
        assert!(
            matches!(args.command, Commands::Show { name: Some(name), clip: Some(n), yes: false } if name == "mail" && n.get() == 2)
        );

        let args = PswdArgs::try_parse_from(["pswd", "show", "--yes"]).unwrap();
        assert!(matches!(args.command, Commands::Show { yes: true, .. }));
    }

    #[test]
    fn edit_parses_optional_name() {
        use crate::args::Commands;
        let args = PswdArgs::try_parse_from(["pswd", "edit"]).unwrap();
        assert!(matches!(args.command, Commands::Edit { name: None }));

        let args = PswdArgs::try_parse_from(["pswd", "edit", "mail"]).unwrap();
        assert!(matches!(
            args.command,
            Commands::Edit { name: Some(name) } if name == "mail"
        ));
    }
}
