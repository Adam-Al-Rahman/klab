use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};

/// Exclusive lock covering every operation that can change cluster state or
/// invoke k0sctl against the same native configuration file.
///
/// The lock is stored beside the k0sctl configuration, so independent klab
/// processes using equivalent relative/absolute paths coordinate on one file.
#[must_use = "the cluster-operation lock remains held only while this guard is alive"]
#[derive(Debug)]
pub struct ClusterOperationLock {
    // Keeping the descriptor alive keeps the advisory lock held.
    _file: File,
    config_path: PathBuf,
}

impl ClusterOperationLock {
    pub fn acquire(config_path: &Path, operation: &str) -> Result<Self> {
        let canonical_config = config_path.canonicalize().with_context(|| {
            format!(
                "resolving native k0sctl configuration {}",
                config_path.display()
            )
        })?;
        let parent = canonical_config
            .parent()
            .context("native k0sctl configuration has no parent directory")?;
        let lock_dir = parent.join(".klab").join("locks");
        fs::create_dir_all(&lock_dir).with_context(|| {
            format!(
                "creating cluster-operation lock directory {}",
                lock_dir.display()
            )
        })?;

        let lock_path = lock_dir.join("cluster-operation.lock");
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&lock_path)
            .with_context(|| format!("opening cluster-operation lock {}", lock_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!(
                        "restricting permissions on cluster-operation lock {}",
                        lock_path.display()
                    )
                })?;
        }

        file.try_lock().with_context(|| {
            format!(
                "another klab process is already performing a cluster operation; cannot {operation} (lock {})",
                lock_path.display()
            )
        })?;

        Ok(Self {
            _file: file,
            config_path: canonical_config,
        })
    }

    /// Ensure a locked operation uses the same native config as the guard.
    pub(crate) fn ensure_for(&self, config_path: &Path) -> Result<()> {
        let canonical_config = config_path.canonicalize().with_context(|| {
            format!(
                "resolving native k0sctl configuration {}",
                config_path.display()
            )
        })?;
        if canonical_config != self.config_path {
            anyhow::bail!(
                "cluster-operation lock belongs to {}, not {}",
                self.config_path.display(),
                canonical_config.display()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn serializes_operations_for_the_same_native_config() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("k0sctl.yaml");
        fs::write(&config, "kind: Cluster\n").unwrap();

        let first = ClusterOperationLock::acquire(&config, "add a node").unwrap();
        let second = ClusterOperationLock::acquire(&config, "apply k0sctl");
        assert!(second.is_err());
        assert!(second
            .unwrap_err()
            .to_string()
            .contains("cluster operation"));

        drop(first);
        assert!(ClusterOperationLock::acquire(&config, "apply k0sctl").is_ok());
    }

    #[test]
    fn a_guard_cannot_be_reused_for_a_different_config() {
        let dir = tempfile::tempdir().unwrap();
        let first_config = dir.path().join("first.yaml");
        let second_config = dir.path().join("second.yaml");
        fs::write(&first_config, "kind: Cluster\n").unwrap();
        fs::write(&second_config, "kind: Cluster\n").unwrap();

        let guard =
            ClusterOperationLock::acquire(&first_config, "operate on first cluster").unwrap();
        assert!(guard.ensure_for(&second_config).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn normalized_config_path_aliases_share_the_same_lock() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("k0sctl.yaml");
        fs::write(&config, "kind: Cluster\n").unwrap();

        let first = ClusterOperationLock::acquire(&config, "edit config").unwrap();
        let relative_alias = dir.path().join(".").join("k0sctl.yaml");
        assert!(ClusterOperationLock::acquire(&relative_alias, "apply config").is_err());
        drop(first);
    }
}
