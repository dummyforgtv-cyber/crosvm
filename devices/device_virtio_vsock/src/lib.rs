// Copyright 2022 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! This module implements the virtio vsock device.
//!
//! On Linux, this supports both the kernel vhost-vsock backend and a userspace
//! hybrid-vsock backend multiplexed over a host Unix domain socket.

#[cfg(any(target_os = "android", target_os = "linux"))]
pub mod hybrid;
mod sys;
#[cfg(any(target_os = "android", target_os = "linux"))]
pub mod vhost;

#[cfg(any(target_os = "android", target_os = "linux"))]
pub use hybrid::HybridVsock;
pub use sys::VirtioVsockModule;
pub use sys::Vsock;
pub use sys::VsockConfig;
