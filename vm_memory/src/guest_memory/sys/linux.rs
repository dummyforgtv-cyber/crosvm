// Copyright 2022 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::sync::atomic::Ordering;

use base::linux::FileDataIterator;
use base::linux::MemfdSeals;
use base::linux::MemoryMappingUnix;
use base::linux::SharedMemoryLinux;
use base::MappedRegion;
use base::SharedMemory;
use bitflags::bitflags;

use crate::Error;
use crate::FileBackedMappingParameters;
use crate::GuestAddress;
use crate::GuestMemory;
use crate::MemoryRegion;
use crate::Result;

bitflags! {
    #[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
    #[repr(transparent)]
    pub struct MemoryPolicy: u32 {
        const USE_HUGEPAGES = 1;
        const LOCK_GUEST_MEMORY = (1 << 1);
        const USE_PUNCHHOLE_LOCKED = (1 << 2);
    }
}

pub(crate) fn finalize_shm(shm: &mut SharedMemory) -> Result<()> {
    // Seals are only a concept on Unix systems, so we must add them in conditional
    // compilation. On Windows, SharedMemory allocation cannot be updated after creation
    // regardless, so the same operation is done implicitly.
    let mut seals = MemfdSeals::new();

    seals.set_shrink_seal();
    seals.set_grow_seal();
    seals.set_seal_seal();

    shm.add_seals(seals).map_err(Error::MemoryAddSealsFailed)
}

impl GuestMemory {
    /// Free the range of guest memory back to the host. Subsequent accesses to the range will see
    /// zero data.
    ///
    /// This feature is only available on Unix, where a MemoryMapping can remove a mapped range.
    pub fn remove_range(&self, addr: GuestAddress, count: u64) -> Result<()> {
        let region = self
            .regions
            .iter()
            .find(|region| region.contains_range(addr, count))
            .ok_or(Error::InvalidGuestRange(addr, count))?;
        let offset = addr.offset_from(region.guest_base) as usize;
        if region.is_private.load(Ordering::Acquire) {
            region
                .mapping
                .remove_private_range(offset, count as usize)
                .map_err(|e| Error::MemoryAccess(addr, e))?;
            if self.locked {
                let _ = region.mapping.lock_on_fault(offset, count as usize);
            }
            if region.dontfork.load(Ordering::Acquire) {
                let _ = region.mapping.use_dontfork();
            }
            return Ok(());
        }
        // TODO: It is likely we could use fallocate for everything because, in the kernel,
        // MADV_REMOVE mostly just delegates to FALLOC_FL_PUNCH_HOLE internally.
        if self.use_punchhole_locked() {
            base::sys::linux::fallocate(
                &region.shared_obj,
                base::sys::linux::FallocateMode::PunchHole,
                region.obj_offset + addr.offset_from(region.guest_base),
                count,
            )
            .map_err(Error::PunchHole)
        } else {
            region
                .mapping
                .remove_range(offset, count as usize)
                .map_err(|e| Error::MemoryAccess(addr, e))
        }
    }

    /// Handles guest memory policy hints/advices.
    pub fn set_memory_policy(&mut self, mem_policy: MemoryPolicy) {
        if mem_policy.is_empty() {
            return;
        }

        for region in self.regions.iter() {
            if mem_policy.contains(MemoryPolicy::USE_HUGEPAGES) {
                self.hugepages = true;
                let ret = region.mapping.use_hugepages();

                if let Err(err) = ret {
                    println!("Failed to enable HUGEPAGE for mapping {err}");
                }
            }

            if mem_policy.contains(MemoryPolicy::LOCK_GUEST_MEMORY) {
                self.locked = true;

                // This is done in coordination with remove_range() calls, which are
                // performed by the virtio-balloon process (they must be performed by
                // a different process from the one that issues the locks).
                // We also prevent this from happening in single-process configurations,
                // when we compute configuration flags.
                let ret = region.mapping.lock_all();

                if let Err(err) = ret {
                    println!("Failed to lock memory for mapping {err}");
                }
            }

            if mem_policy.contains(MemoryPolicy::USE_PUNCHHOLE_LOCKED) {
                self.use_punchhole_locked = true;
            }
        }
    }

    pub fn use_dontfork(&self) -> anyhow::Result<()> {
        for region in self.regions.iter() {
            region.dontfork.store(true, Ordering::Release);
            region.mapping.use_dontfork()?;
        }
        Ok(())
    }
}

impl FileBackedMappingParameters {
    pub fn open(&self) -> std::io::Result<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;
        Ok(base::open_file_or_duplicate(
            &self.path,
            std::fs::OpenOptions::new()
                .read(true)
                .write(self.writable)
                .custom_flags(if self.sync { libc::O_SYNC } else { 0 }),
        )?)
    }
}

impl MemoryRegion {
    /// Finds ranges of memory that might have non-zero data (i.e. not unallocated memory). The
    /// ranges are offsets into the region's mmap, not offsets into the backing file.
    ///
    /// For example, if there were three bytes and the second byte was a hole, the return would be
    /// `[1..2]` (in practice these are probably always at least page sized).
    ///
    /// # Safety
    /// Caller must have exclusive access to guest memory (all vCPUs and devices stopped).
    #[deny(unsafe_op_in_unsafe_fn)]
    pub(crate) unsafe fn find_data_ranges(&self) -> anyhow::Result<Vec<std::ops::Range<usize>>> {
        if self.is_private.load(Ordering::Acquire) {
            // For MAP_PRIVATE mappings, dirty anonymous pages are not reflected by SEEK_DATA on
            // the backing file descriptor, so scan pages directly to find all non-zero ranges.
            // SAFETY: Caller guarantees exclusive access to guest memory.
            return Ok(unsafe { self.scan_nonzero_pages() });
        }
        FileDataIterator::new(
            &self.shared_obj,
            self.obj_offset,
            u64::try_from(self.mapping.size()).unwrap(),
        )
        .map(|range| {
            let range = range?;
            // Convert from file offsets to mmap offsets.
            Ok(usize::try_from(range.start - self.obj_offset).unwrap()
                ..usize::try_from(range.end - self.obj_offset).unwrap())
        })
        .collect()
    }

    #[deny(unsafe_op_in_unsafe_fn)]
    unsafe fn scan_nonzero_pages(&self) -> Vec<std::ops::Range<usize>> {
        let page_size = base::pagesize();
        let size = self.mapping.size();
        let base_ptr = self.mapping.as_ptr();
        let mut ranges: Vec<std::ops::Range<usize>> = Vec::new();
        let mut offset = 0;

        while offset < size {
            let chunk_len = std::cmp::min(page_size, size - offset);
            // SAFETY:
            // `offset + chunk_len <= size`, `base_ptr` is valid for `size` bytes, and caller
            // guarantees exclusive access to guest memory.
            let page = unsafe { std::slice::from_raw_parts(base_ptr.add(offset), chunk_len) };
            // SAFETY: Reinterpreting aligned byte slices as u64 for fast zero-checking is safe.
            let (prefix, words, suffix) = unsafe { page.align_to::<u64>() };
            let has_nonzero = prefix.iter().any(|&b| b != 0)
                || words.iter().any(|&w| w != 0)
                || suffix.iter().any(|&b| b != 0);
            if has_nonzero {
                if let Some(last) = ranges.last_mut() {
                    if last.end == offset {
                        last.end = offset + chunk_len;
                    } else {
                        ranges.push(offset..offset + chunk_len);
                    }
                } else {
                    ranges.push(offset..offset + chunk_len);
                }
            }
            offset += chunk_len;
        }
        ranges
    }

    pub(crate) fn zero_range(&self, offset: usize, size: usize) -> anyhow::Result<()> {
        if self.is_private.load(Ordering::Acquire) {
            self.mapping.remove_private_range(offset, size)?;
        } else {
            self.mapping.remove_range(offset, size)?;
        }
        Ok(())
    }
}
