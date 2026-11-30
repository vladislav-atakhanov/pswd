use std::path::{Path, PathBuf};

use pswd_core::Storage;

#[derive(Debug, Clone)]
pub struct StoragePath(pub PathBuf);

impl Default for StoragePath {
    fn default() -> Self {
        Self(
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".vault.pswd"),
        )
    }
}

impl std::fmt::Display for StoragePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(home) = dirs::home_dir() {
            if let Ok(relative) = self.0.strip_prefix(&home) {
                return Path::new("~").join(relative).display().fmt(f);
            }
        }
        self.0.display().fmt(f)
    }
}
impl AsRef<Path> for StoragePath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl std::str::FromStr for StoragePath {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let path = Path::new(s);
        if let Ok(rest) = path.strip_prefix("~") {
            if let Some(home) = dirs::home_dir() {
                return Ok(Self(home.join(rest)));
            }
        }
        Ok(Self(path.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tilde_is_expanded() {
        let home = dirs::home_dir().unwrap();
        let path: StoragePath = "~/vault.pswd".parse().unwrap();
        assert_eq!(path.as_ref(), home.join("vault.pswd"));
    }

    #[test]
    fn plain_tilde_is_home() {
        let home = dirs::home_dir().unwrap();
        let path: StoragePath = "~".parse().unwrap();
        assert_eq!(path.as_ref(), home);
    }

    #[test]
    fn relative_path_is_unchanged() {
        let path: StoragePath = "vault.pswd".parse().unwrap();
        assert_eq!(path.as_ref(), Path::new("vault.pswd"));
    }

    #[test]
    fn tilde_like_name_is_unchanged() {
        let path: StoragePath = "~user/vault.pswd".parse().unwrap();
        assert_eq!(path.as_ref(), Path::new("~user/vault.pswd"));
    }

    #[test]
    fn display_shortens_home() {
        let home = dirs::home_dir().unwrap();
        let path = StoragePath(home.join(".vault.pswd"));
        assert_eq!(
            path.to_string(),
            Path::new("~").join(".vault.pswd").display().to_string()
        );
    }

    #[test]
    fn default_round_trip_is_absolute() {
        let path: StoragePath = StoragePath::default().to_string().parse().unwrap();
        assert_eq!(path.as_ref(), StoragePath::default().as_ref());
        assert!(path.as_ref().is_absolute());
    }
}

pub fn open(path: &StoragePath) -> Result<Storage, String> {
    let msg = format!("Current password for {}: ", path);
    let master = rpassword::prompt_password(msg).map_err(|e| e.to_string())?;
    Storage::open(path.as_ref(), &master).map_err(|e| e.to_string())
}
