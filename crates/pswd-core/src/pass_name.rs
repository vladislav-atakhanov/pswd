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

impl PartialEq for PassName {
    fn eq(&self, other: &Self) -> bool {
        self.normalized == other.normalized
    }
}

impl Eq for PassName {}
