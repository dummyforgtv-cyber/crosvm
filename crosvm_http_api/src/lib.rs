// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! External Cloud Hypervisor-compatible HTTP/1.1 API server for `crosvm`.
//!
//! Runs outside the `crosvm` VMM security boundary and communicates strictly by launching
//! `crosvm run` and sending typed `vm_control::VmRequest` messages over the existing
//! `vm_control` Unix seqpacket control socket.

pub mod http;
pub mod router;
pub mod schema;
pub mod translate;
pub mod vm_manager;
