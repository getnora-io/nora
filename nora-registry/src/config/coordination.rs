// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Coordination between processes sharing one storage directory (#796).

use serde::{Deserialize, Serialize};
use std::env;

/// How NORA coordinates with other NORA processes on the same storage.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CoordinationMode {
    /// Locks live in this process. Correct for one server; two servers on one storage each
    /// believe they hold them, which is why Kubernetes needs `Recreate` between pods.
    #[default]
    Off,
    /// Locks live on the storage volume as `flock(2)` files under `.nora-locks/`, so two
    /// servers serialize against each other and one of them runs retention and GC.
    Filesystem,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoordinationConfig {
    #[serde(default)]
    pub mode: CoordinationMode,
}

impl CoordinationConfig {
    pub(super) fn apply_env_overrides(&mut self) -> Result<(), String> {
        if let Ok(val) = env::var("NORA_COORDINATION_MODE") {
            self.mode = match val.to_lowercase().as_str() {
                "off" => CoordinationMode::Off,
                "filesystem" => CoordinationMode::Filesystem,
                other => {
                    return Err(format!(
                        "NORA_COORDINATION_MODE={other:?} is invalid — valid values: off, filesystem"
                    ));
                }
            };
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn mode_parses_and_unknown_values_fail_closed() {
        let _lock = crate::test_env::env_lock();
        let mut cfg = CoordinationConfig::default();
        assert_eq!(cfg.mode, CoordinationMode::Off);

        std::env::set_var("NORA_COORDINATION_MODE", "filesystem");
        cfg.apply_env_overrides().unwrap();
        std::env::remove_var("NORA_COORDINATION_MODE");
        assert_eq!(cfg.mode, CoordinationMode::Filesystem);

        std::env::set_var("NORA_COORDINATION_MODE", "etcd");
        let err = cfg.apply_env_overrides().unwrap_err();
        std::env::remove_var("NORA_COORDINATION_MODE");
        assert!(err.contains("off, filesystem"), "{err}");
    }
}
