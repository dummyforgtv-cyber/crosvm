// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cloud Hypervisor `/api/v1/*` HTTP route dispatcher.

use serde::de::DeserializeOwned;

use crate::http::HttpMethod;
use crate::http::HttpRequest;
use crate::http::HttpResponse;
use crate::http::HttpStatus;
use crate::schema::DeviceConfig;
use crate::schema::NetConfig;
use crate::schema::RestoreConfig;
use crate::schema::VmConfig;
use crate::schema::VmRemoveDevice;
use crate::schema::VmResize;
use crate::schema::VmResizeDisk;
use crate::schema::VmSnapshotConfig;
use crate::vm_manager::ApiError;
use crate::vm_manager::VmManager;

fn parse_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body)
        .map_err(|e| ApiError::BadRequest(format!("invalid JSON body: {e}")))
}

fn result_no_content(res: Result<(), ApiError>) -> HttpResponse {
    match res {
        Ok(()) => HttpResponse::no_content(),
        Err(e) => HttpResponse::error(e.status(), e.to_string()),
    }
}

fn result_json<T: serde::Serialize>(res: Result<T, ApiError>) -> HttpResponse {
    match res {
        Ok(v) => HttpResponse::ok_json(&v),
        Err(e) => HttpResponse::error(e.status(), e.to_string()),
    }
}

fn require_method(
    req: &HttpRequest,
    expected: HttpMethod,
    allowed_header: &str,
) -> Option<HttpResponse> {
    if req.method != expected {
        Some(HttpResponse::method_not_allowed(allowed_header))
    } else {
        None
    }
}

fn not_implemented_endpoint(
    req: &HttpRequest,
    allowed: HttpMethod,
    allowed_header: &str,
    reason: &str,
) -> HttpResponse {
    if let Some(resp) = require_method(req, allowed, allowed_header) {
        return resp;
    }
    HttpResponse::error(HttpStatus::NotImplemented, reason)
}

/// Dispatch a single HTTP request against the Cloud Hypervisor `/api/v1/*` surface.
pub fn dispatch(manager: &VmManager, req: &HttpRequest) -> HttpResponse {
    match req.path.as_str() {
        // --- VMM lifecycle ---
        "/api/v1/vmm.ping" => {
            if let Some(resp) = require_method(req, HttpMethod::Get, "GET") {
                return resp;
            }
            HttpResponse::ok_json(&manager.vmm_ping())
        }
        "/api/v1/vmm.shutdown" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            result_no_content(manager.vmm_shutdown())
        }

        // --- VM lifecycle ---
        "/api/v1/vm.create" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            let res = parse_json::<VmConfig>(&req.body).and_then(|cfg| manager.vm_create(cfg));
            result_no_content(res)
        }
        "/api/v1/vm.boot" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            result_no_content(manager.vm_boot())
        }
        "/api/v1/vm.shutdown" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            result_no_content(manager.vm_shutdown())
        }
        "/api/v1/vm.delete" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            result_no_content(manager.vm_delete())
        }
        "/api/v1/vm.reboot" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            result_no_content(manager.vm_reboot())
        }
        "/api/v1/vm.pause" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            result_no_content(manager.vm_pause())
        }
        "/api/v1/vm.resume" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            result_no_content(manager.vm_resume())
        }
        "/api/v1/vm.power-button" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            result_no_content(manager.vm_power_button())
        }

        // --- Inspection & stats ---
        "/api/v1/vm.info" => {
            if let Some(resp) = require_method(req, HttpMethod::Get, "GET") {
                return resp;
            }
            result_json(manager.vm_info())
        }
        "/api/v1/vm.counters" => {
            if let Some(resp) = require_method(req, HttpMethod::Get, "GET") {
                return resp;
            }
            result_json(manager.vm_counters())
        }

        // --- Snapshot / Restore ---
        "/api/v1/vm.snapshot" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            let res =
                parse_json::<VmSnapshotConfig>(&req.body).and_then(|cfg| manager.vm_snapshot(cfg));
            result_no_content(res)
        }
        "/api/v1/vm.restore" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            let res =
                parse_json::<RestoreConfig>(&req.body).and_then(|cfg| manager.vm_restore(cfg));
            result_no_content(res)
        }

        // --- Runtime resource & device control ---
        "/api/v1/vm.resize" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            let res = parse_json::<VmResize>(&req.body).and_then(|cfg| manager.vm_resize(cfg));
            result_no_content(res)
        }
        "/api/v1/vm.resize-disk" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            let res =
                parse_json::<VmResizeDisk>(&req.body).and_then(|cfg| manager.vm_resize_disk(cfg));
            result_no_content(res)
        }
        "/api/v1/vm.add-net" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            let res = parse_json::<NetConfig>(&req.body).and_then(|cfg| manager.vm_add_net(cfg));
            result_json(res)
        }
        "/api/v1/vm.add-device" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            let res =
                parse_json::<DeviceConfig>(&req.body).and_then(|cfg| manager.vm_add_device(cfg));
            result_json(res)
        }
        "/api/v1/vm.remove-device" => {
            if let Some(resp) = require_method(req, HttpMethod::Put, "PUT") {
                return resp;
            }
            let res = parse_json::<VmRemoveDevice>(&req.body)
                .and_then(|cfg| manager.vm_remove_device(cfg));
            result_no_content(res)
        }

        // --- Explicitly unsupported Cloud Hypervisor endpoints (501 Not Implemented) ---
        "/api/v1/vm.add-disk" => not_implemented_endpoint(
            req,
            HttpMethod::Put,
            "PUT",
            "vm.add-disk is not supported: crosvm vm_control does not support block device hotplug",
        ),
        "/api/v1/vm.add-fs" => not_implemented_endpoint(
            req,
            HttpMethod::Put,
            "PUT",
            "vm.add-fs is not supported: crosvm vm_control does not support virtio-fs hotplug",
        ),
        "/api/v1/vm.add-pmem" => not_implemented_endpoint(
            req,
            HttpMethod::Put,
            "PUT",
            "vm.add-pmem is not supported: crosvm vm_control does not support virtio-pmem hotplug",
        ),
        "/api/v1/vm.add-vsock" => not_implemented_endpoint(
            req,
            HttpMethod::Put,
            "PUT",
            "vm.add-vsock is not supported: crosvm does not support vsock hotplug",
        ),
        "/api/v1/vm.add-vdpa" => not_implemented_endpoint(
            req,
            HttpMethod::Put,
            "PUT",
            "vm.add-vdpa is not supported: crosvm does not support vDPA devices",
        ),
        "/api/v1/vm.add-user-device" => not_implemented_endpoint(
            req,
            HttpMethod::Put,
            "PUT",
            "vm.add-user-device is not supported: crosvm does not support vfio-user hotplug",
        ),
        "/api/v1/vm.resize-zone" => not_implemented_endpoint(
            req,
            HttpMethod::Put,
            "PUT",
            "vm.resize-zone is not supported: crosvm does not support NUMA memory zones or virtio-mem",
        ),
        "/api/v1/vm.nmi" => not_implemented_endpoint(
            req,
            HttpMethod::Put,
            "PUT",
            "vm.nmi is not supported: crosvm vm_control does not support NMI injection",
        ),
        "/api/v1/vm.coredump" => not_implemented_endpoint(
            req,
            HttpMethod::Put,
            "PUT",
            "vm.coredump is not supported: crosvm vm_control does not support guest ELF coredumps",
        ),
        "/api/v1/vm.send-migration" => not_implemented_endpoint(
            req,
            HttpMethod::Put,
            "PUT",
            "vm.send-migration is not supported: crosvm does not support live migration over vm_control",
        ),
        "/api/v1/vm.receive-migration" => not_implemented_endpoint(
            req,
            HttpMethod::Put,
            "PUT",
            "vm.receive-migration is not supported: crosvm does not support live migration over vm_control",
        ),

        _ => HttpResponse::error(
            HttpStatus::NotFound,
            format!("unknown API endpoint: {}", req.path),
        ),
    }
}
