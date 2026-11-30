use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering},
    sync::{Arc, Mutex},
};

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_open_handles: usize,
    pub max_file_size: u64,
    pub max_bytes_written: u64,
    pub max_operations: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_open_handles: 256,
            max_file_size: 16 * 1024 * 1024,
            max_bytes_written: 64 * 1024 * 1024,
            max_operations: 1_000_000,
        }
    }
}

#[derive(Clone, Default)]
pub struct Quota(Arc<QuotaInner>);
#[derive(Default)]
struct QuotaInner {
    open: AtomicUsize,
    operations: AtomicUsize,
    written: Mutex<u64>,
}

impl Quota {
    pub fn check_operation(&self, limits: &Limits) -> io::Result<()> {
        let n = self.0.operations.fetch_add(1, Ordering::Relaxed) as u64;
        if n >= limits.max_operations {
            Err(io::Error::other("operation quota exceeded"))
        } else {
            Ok(())
        }
    }
    pub fn acquire_handle(&self, limits: &Limits) -> io::Result<HandlePermit> {
        let old = self.0.open.fetch_add(1, Ordering::AcqRel);
        if old >= limits.max_open_handles {
            self.0.open.fetch_sub(1, Ordering::AcqRel);
            return Err(io::Error::other("open handle quota exceeded"));
        }
        Ok(HandlePermit(self.0.clone()))
    }
    pub fn check_file_size(size: u64, limits: &Limits) -> io::Result<()> {
        if size > limits.max_file_size {
            Err(io::Error::other("file size quota exceeded"))
        } else {
            Ok(())
        }
    }
    pub fn charge_written(&self, bytes: u64, limits: &Limits) -> io::Result<()> {
        let mut written = self.0.written.lock().unwrap_or_else(|e| e.into_inner());
        let next = written
            .checked_add(bytes)
            .ok_or_else(|| io::Error::other("write quota exceeded"))?;
        if next > limits.max_bytes_written {
            return Err(io::Error::other("write quota exceeded"));
        }
        *written = next;
        Ok(())
    }
}

pub struct HandlePermit(Arc<QuotaInner>);
impl Drop for HandlePermit {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::AcqRel);
    }
}
