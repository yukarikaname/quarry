//! Read-only file mapping for parse inputs.
//!
//! `std::fs::read` allocates a buffer, copies the whole file into it and
//! pays a first-touch page fault for every page of the copy. Analysis code
//! only ever reads the bytes, so mapping the file removes the copy and
//! turns the faults into cheap page-cache hits — worth milliseconds on the
//! multi-megabyte inputs the benchmarks use.

use crate::error::{QuarryError, Result};
use std::ffi::c_void;
use std::fs::File;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::slice;

const PROT_READ: i32 = 1;
const MAP_SHARED: i32 = 1;
const MAP_FAILED: *mut c_void = -1isize as *mut c_void;

// SAFETY: the declared symbols are the system mmap/munmap entry points.
unsafe extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
}

/// A read-only mapping of a whole file. The kernel keeps the inode alive
/// for the mapping's duration; `munmap` runs on drop.
pub struct MappedFile {
    ptr: *mut c_void,
    len: usize,
}

impl MappedFile {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        let len = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
        if len == 0 {
            return Err(QuarryError(format!(
                "cannot map empty file: {}",
                path.display()
            )));
        }
        // SAFETY: a readable file descriptor, PROT_READ/MAP_SHARED, zero
        // offset. The returned pointer is only dereferenced through
        // `bytes` for as long as this struct lives.
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == MAP_FAILED {
            let error = std::io::Error::last_os_error();
            return Err(QuarryError(format!(
                "cannot map {}: {error}",
                path.display()
            )));
        }
        Ok(Self { ptr, len })
    }

    pub fn bytes(&self) -> &[u8] {
        // SAFETY: the mapping covers `len` bytes and nothing writes to it.
        unsafe { slice::from_raw_parts(self.ptr as *const u8, self.len) }
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        // SAFETY: unmapping the live mapping exactly once.
        unsafe {
            munmap(self.ptr, self.len);
        }
    }
}
