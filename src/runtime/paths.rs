use std::path::PathBuf;

use crate::runtime::default_prefix;

pub(crate) struct RuntimePaths {
    pub prefix: PathBuf,
    pub versions: PathBuf,
    pub current: PathBuf,
}

impl RuntimePaths {
    pub(crate) fn resolve(prefix: Option<PathBuf>) -> Self {
        let prefix = prefix.unwrap_or_else(default_prefix);
        Self {
            versions: prefix.join("versions"),
            current: prefix.join("current"),
            prefix,
        }
    }

    pub(crate) fn version_dir(&self, version: &str) -> PathBuf {
        self.versions.join(version)
    }

    pub(crate) fn version_binary(&self, version: &str) -> PathBuf {
        self.version_dir(version).join("enclave")
    }

    pub(crate) fn manifest(&self, version: &str) -> PathBuf {
        self.version_dir(version).join("manifest.json")
    }

    pub(crate) fn trust_key(&self) -> PathBuf {
        self.prefix.join("trust/release.pub")
    }
}
