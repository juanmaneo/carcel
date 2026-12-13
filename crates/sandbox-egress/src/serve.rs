use std::io::{self, Read};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

/// How long the accept loop waits after a failure before it tries again. A failure is usually
/// resource exhaustion, which clears only once other connections finish, so retrying at once would
/// spin.
const RETRY_DELAY: Duration = Duration::from_millis(100);

/// The most handlers that run at once. Each one holds a thread and up to two sockets, so this bounds
/// what one guest can hold open on the host.
const MAX_CONCURRENT_CONNECTIONS: usize = 64;

/// Reads `input` until it reaches EOF, discarding bytes along the way.
///
/// This is used by long-running helper processes to notice when their parent closes the control
/// pipe and shut down cleanly.
///
/// # Errors
///
/// Returns the first read error from `input`.
pub fn wait_for_eof(mut input: impl Read) -> io::Result<()> {
    let mut buffer = [0_u8; 4096];
    loop {
        match input.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) => return Err(error),
        }
    }
}

/// Runs `handle` for each connection in `accepted` on its own thread, and reports each failure to
/// `report`. A failed accept or thread start is reported and skipped, so one failure does not stop
/// the others. A connection that arrives while `MAX_CONCURRENT_CONNECTIONS` handlers are busy is
/// dropped at once and reported, and the loop does not wait for a slot. Returns when `accepted` ends
/// and every handler has returned.
///
/// # Panics
///
/// Panics if a handler panics, because the scoped threads propagate their panics.
pub fn serve<C, I, H, R>(accepted: I, handle: H, report: R)
where
    C: Send,
    I: IntoIterator<Item = io::Result<C>>,
    H: Fn(C) + Sync,
    R: Fn(&io::Error),
{
    let active = AtomicUsize::new(0);
    thread::scope(|scope| {
        for connection in accepted {
            let started = connection.and_then(|client| {
                let Some(slot) = Slot::acquire(&active) else {
                    // The loop does not sleep after a refusal. The client closes as soon as this
                    // closure returns, and the next accept should not wait behind it.
                    report(&io::Error::new(
                        io::ErrorKind::ResourceBusy,
                        format!("connection limit of {MAX_CONCURRENT_CONNECTIONS} was reached"),
                    ));
                    return Ok(());
                };
                thread::Builder::new()
                    .spawn_scoped(scope, || {
                        let _slot = slot;
                        handle(client)
                    })
                    .map(drop)
            });
            if let Err(error) = started {
                report(&error);
                thread::sleep(RETRY_DELAY);
            }
        }
    });
}

/// A place under `MAX_CONCURRENT_CONNECTIONS`. It is released when its handler returns, or when the
/// thread fails to start and the closure holding it is dropped.
struct Slot<'a> {
    active: &'a AtomicUsize,
}

impl<'a> Slot<'a> {
    /// Takes a slot, or returns `None` when every slot is busy. Only the accept loop takes slots, so
    /// the check cannot race with another taker, and handlers only release theirs.
    fn acquire(active: &'a AtomicUsize) -> Option<Self> {
        if active.load(Ordering::Acquire) >= MAX_CONCURRENT_CONNECTIONS {
            return None;
        }
        active.fetch_add(1, Ordering::AcqRel);
        Some(Self { active })
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}
