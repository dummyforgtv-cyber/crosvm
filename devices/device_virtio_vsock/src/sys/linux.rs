// Copyright 2023 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::path::Path;
use std::path::PathBuf;

use anyhow::Context;
use devices::virtio::VirtioDevice;
use devices::VirtioDeviceArgs;
use devices::VirtioDeviceModule;
use serde::Deserialize;
use serde::Serialize;
use serde_keyvalue::FromKeyValues;

static VHOST_VSOCK_DEFAULT_PATH: &str = "/dev/vhost-vsock";

fn default_vsock_path() -> PathBuf {
    PathBuf::from(VHOST_VSOCK_DEFAULT_PATH)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct VsockConfigSerde {
    cid: u64,
    #[serde(default, rename = "device", skip_serializing_if = "Option::is_none")]
    vhost_device: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    socket: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_queue_sizes: Option<[u16; 3]>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, FromKeyValues)]
#[serde(try_from = "VsockConfigSerde", into = "VsockConfigSerde")]
/// Configuration for a Vsock device.
pub struct VsockConfig {
    /// CID to be used for this vsock device.
    pub cid: u64,
    /// Path to the vhost-vsock device.
    pub vhost_device: PathBuf,
    /// Path to the host Unix domain socket for userspace hybrid-vsock multiplexing.
    /// Mutually exclusive with `device`.
    pub socket: Option<PathBuf>,
    pub max_queue_sizes: Option<[u16; 3]>,
}

impl TryFrom<VsockConfigSerde> for VsockConfig {
    type Error = String;

    fn try_from(de: VsockConfigSerde) -> Result<Self, Self::Error> {
        if de.vhost_device.is_some() && de.socket.is_some() {
            return Err("`device` and `socket` cannot be specified together".to_string());
        }
        if let Some(ref sock) = de.socket {
            if sock.as_os_str().is_empty() {
                return Err("`socket` path cannot be empty".to_string());
            }
        }
        Ok(Self {
            cid: de.cid,
            vhost_device: de.vhost_device.unwrap_or_else(default_vsock_path),
            socket: de.socket,
            max_queue_sizes: de.max_queue_sizes,
        })
    }
}

impl From<VsockConfig> for VsockConfigSerde {
    fn from(cfg: VsockConfig) -> Self {
        if cfg.socket.is_some() {
            Self {
                cid: cfg.cid,
                vhost_device: None,
                socket: cfg.socket,
                max_queue_sizes: cfg.max_queue_sizes,
            }
        } else {
            Self {
                cid: cfg.cid,
                vhost_device: Some(cfg.vhost_device),
                socket: None,
                max_queue_sizes: cfg.max_queue_sizes,
            }
        }
    }
}

impl VsockConfig {
    /// Create a new vhost-vsock configuration. If `vhost_device` is `None`, the default
    /// vhost-vsock device path will be used.
    pub fn new<P: AsRef<Path>>(cid: u64, vhost_device: Option<P>) -> Self {
        Self {
            cid,
            vhost_device: vhost_device
                .map(|p| PathBuf::from(p.as_ref()))
                .unwrap_or_else(default_vsock_path),
            socket: None,
            max_queue_sizes: None,
        }
    }

    /// Create a new hybrid-vsock configuration multiplexed over a host Unix domain socket.
    pub fn new_hybrid<P: AsRef<Path>>(cid: u64, socket: P) -> Self {
        Self {
            cid,
            vhost_device: default_vsock_path(),
            socket: Some(PathBuf::from(socket.as_ref())),
            max_queue_sizes: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct VirtioVsockModule {
    config: VsockConfig,
}

impl VirtioVsockModule {
    pub fn new(config: VsockConfig) -> Self {
        Self { config }
    }
}

impl VirtioDeviceModule for VirtioVsockModule {
    fn sort_name(&self) -> &'static str {
        "vsock"
    }

    fn create(&self, args: &mut VirtioDeviceArgs<'_>) -> anyhow::Result<Box<dyn VirtioDevice>> {
        let features = devices::virtio::base_features(args.protection_type);
        if self.config.socket.is_some() {
            let dev = crate::hybrid::HybridVsock::new_with_sandbox(
                features,
                &self.config,
                args.jail_config.is_some(),
            )?;
            Ok(Box::new(dev))
        } else {
            let dev = crate::vhost::Vsock::new(features, &self.config)?;
            Ok(Box::new(dev))
        }
    }

    fn create_jail(
        &self,
        jail_config: Option<&jail::JailConfig>,
    ) -> anyhow::Result<Option<minijail::Minijail>> {
        let Some(jail_config) = jail_config else {
            return Ok(None);
        };
        if let Some(socket_path) = &self.config.socket {
            let policy =
                devices::virtio::VirtioDeviceType::Regular.seccomp_policy_file("hybrid_vsock");
            let mut config = jail::SandboxConfig::new(jail_config, &policy);
            config.bind_mounts = true;
            let mut jail = jail::create_sandbox_minijail(
                &jail_config.pivot_root,
                jail::MAX_OPEN_FILES_DEFAULT,
                &config,
            )?;
            if jail_config.pivot_root != Path::new("/") {
                let parent = crate::hybrid::resolve_socket_parent(socket_path)?;
                jail.mount_bind(&parent, &parent, true)
                    .context("failed to add bind mount for hybrid-vsock socket directory")?;
            }
            Ok(Some(jail))
        } else {
            let jail = jail::simple_jail(
                Some(jail_config),
                &devices::virtio::VirtioDeviceType::Regular.seccomp_policy_file("vhost_vsock"),
            )?;
            Ok(jail)
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_keyvalue::from_key_values;
    use serde_keyvalue::ErrorKind;
    use serde_keyvalue::ParseError;

    use super::*;

    fn from_vsock_arg(options: &str) -> Result<VsockConfig, ParseError> {
        from_key_values(options)
    }

    #[test]
    fn params_from_key_values() {
        // Default device
        assert_eq!(
            from_vsock_arg("cid=56").unwrap(),
            VsockConfig {
                vhost_device: VHOST_VSOCK_DEFAULT_PATH.into(),
                socket: None,
                cid: 56,
                max_queue_sizes: None,
            }
        );

        // No argument
        assert_eq!(
            from_vsock_arg("").unwrap_err(),
            ParseError {
                kind: ErrorKind::SerdeError("missing field `cid`".into()),
                pos: 0
            }
        );

        // CID passed without key
        assert_eq!(
            from_vsock_arg("78").unwrap(),
            VsockConfig {
                vhost_device: VHOST_VSOCK_DEFAULT_PATH.into(),
                socket: None,
                cid: 78,
                max_queue_sizes: None,
            }
        );

        // CID passed twice
        assert_eq!(
            from_vsock_arg("cid=42,cid=56").unwrap_err(),
            ParseError {
                kind: ErrorKind::SerdeError("duplicate field `cid`".into()),
                pos: 0,
            }
        );

        // Invalid argument
        assert_eq!(
            from_vsock_arg("invalid=foo").unwrap_err(),
            ParseError {
                kind: ErrorKind::SerdeError(
                    "unknown field `invalid`, expected one of `cid`, `device`, `socket`, `max-queue-sizes`"
                        .into()
                ),
                pos: 0,
            }
        );

        // Path device
        assert_eq!(
            from_vsock_arg("device=/some/path,cid=56").unwrap(),
            VsockConfig {
                vhost_device: "/some/path".into(),
                socket: None,
                cid: 56,
                max_queue_sizes: None,
            }
        );

        // CID passed without key
        assert_eq!(
            from_vsock_arg("56,device=/some/path").unwrap(),
            VsockConfig {
                vhost_device: "/some/path".into(),
                socket: None,
                cid: 56,
                max_queue_sizes: None,
            }
        );

        // Missing cid
        assert_eq!(
            from_vsock_arg("device=42").unwrap_err(),
            ParseError {
                kind: ErrorKind::SerdeError("missing field `cid`".into()),
                pos: 0,
            }
        );

        // Device passed twice
        assert_eq!(
            from_vsock_arg("cid=56,device=42,device=/some/path").unwrap_err(),
            ParseError {
                kind: ErrorKind::SerdeError("duplicate field `device`".into()),
                pos: 0,
            }
        );

        // Queue sizes
        assert_eq!(
            from_vsock_arg("cid=56,max-queue-sizes=[1,2,4]").unwrap(),
            VsockConfig {
                vhost_device: VHOST_VSOCK_DEFAULT_PATH.into(),
                socket: None,
                cid: 56,
                max_queue_sizes: Some([1, 2, 4]),
            }
        );

        // Hybrid vsock socket
        assert_eq!(
            from_vsock_arg("cid=3,socket=/tmp/vm.vsock").unwrap(),
            VsockConfig {
                cid: 3,
                vhost_device: VHOST_VSOCK_DEFAULT_PATH.into(),
                socket: Some("/tmp/vm.vsock".into()),
                max_queue_sizes: None,
            }
        );

        // Hybrid vsock socket with positional cid and queue sizes
        assert_eq!(
            from_vsock_arg("3,socket=/tmp/vm.vsock,max-queue-sizes=[64,64,16]").unwrap(),
            VsockConfig {
                cid: 3,
                vhost_device: VHOST_VSOCK_DEFAULT_PATH.into(),
                socket: Some("/tmp/vm.vsock".into()),
                max_queue_sizes: Some([64, 64, 16]),
            }
        );

        // Mutually exclusive: device and socket together (even with default vhost path)
        assert_eq!(
            from_vsock_arg("cid=3,device=/dev/vhost-vsock,socket=/tmp/vm.vsock").unwrap_err(),
            ParseError {
                kind: ErrorKind::SerdeError(
                    "`device` and `socket` cannot be specified together".into()
                ),
                pos: 0,
            }
        );
        assert_eq!(
            from_vsock_arg("cid=3,device=/some/path,socket=/tmp/vm.vsock").unwrap_err(),
            ParseError {
                kind: ErrorKind::SerdeError(
                    "`device` and `socket` cannot be specified together".into()
                ),
                pos: 0,
            }
        );

        // Empty socket path rejected (both missing value and quoted empty string)
        assert_eq!(
            from_vsock_arg("cid=3,socket=").unwrap_err(),
            ParseError {
                kind: ErrorKind::ExpectedString,
                pos: 13,
            }
        );
        assert_eq!(
            from_vsock_arg(r#"cid=3,socket="""#).unwrap_err(),
            ParseError {
                kind: ErrorKind::SerdeError("`socket` path cannot be empty".into()),
                pos: 0,
            }
        );

        // Socket passed twice
        assert_eq!(
            from_vsock_arg("cid=3,socket=/a,socket=/b").unwrap_err(),
            ParseError {
                kind: ErrorKind::SerdeError("duplicate field `socket`".into()),
                pos: 0,
            }
        );
    }

    #[test]
    fn vsock_config_serde_roundtrip() {
        let hybrid = VsockConfig::new_hybrid(3, "/tmp/vm.vsock");
        let json = serde_json::to_string(&hybrid).unwrap();
        let back: VsockConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(hybrid, back);

        let vhost = VsockConfig::new(5, Some("/dev/vhost-vsock"));
        let json = serde_json::to_string(&vhost).unwrap();
        let back: VsockConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(vhost, back);
    }
}
