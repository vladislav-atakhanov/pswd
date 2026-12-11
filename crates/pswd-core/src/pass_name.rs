#[derive(Debug, Clone)]
pub struct PassName {
    original: String,
    normalized: String,
}

impl PassName {
    pub fn new(value: impl Into<String>) -> Self {
        let original = value.into();
        let normalized = Self::normalize(original.as_str());
        Self {
            original,
            normalized,
        }
    }
    fn normalize(value: &str) -> String {
        value.to_lowercase()
    }

    pub fn as_str(&self) -> &str {
        &self.original
    }

    pub(crate) fn normalized(&self) -> &str {
        &self.normalized
    }
}

/// Whether `name` is `prefix_norm` itself or one of its `/`-separated
/// children. `prefix_norm` must already be lowercased.
pub fn is_under_prefix(name: &str, prefix_norm: &str) -> bool {
    let name = name.to_lowercase();
    name == prefix_norm
        || name
            .strip_prefix(prefix_norm)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns the original-cased part of `name` after the case-insensitive
/// `prefix`, matching the core rename behaviour without slicing a lowercased
/// string at a byte boundary that may not exist in the original.
pub fn strip_prefix_ci(name: &str, prefix: &str) -> String {
    let mut lowered = String::new();
    for (index, character) in name.char_indices() {
        lowered.extend(character.to_lowercase());
        if lowered == prefix {
            return name[index + character.len_utf8()..].to_owned();
        }
        if lowered.len() >= prefix.len() && !prefix.starts_with(&lowered) {
            break;
        }
    }
    name.to_lowercase()
        .get(prefix.len()..)
        .unwrap_or_default()
        .to_owned()
}

impl PartialEq for PassName {
    fn eq(&self, other: &Self) -> bool {
        self.normalized == other.normalized
    }
}

impl Eq for PassName {}
