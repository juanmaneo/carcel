use sandbox_pal::Pal;
use sandbox_types::{
    NodeKind, ObjectId, OpenOptions, PalSeekFrom, Stat, lock_unpoisoned, validate_component,
};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Largest file size the fake stores. Capping at 1 GiB keeps every file offset representable as
/// `usize` on all supported targets, so the fake needs no fallible conversions on its I/O paths.
const MAX_FILE_BYTES: u64 = 1 << 30;

// The fake only builds on 64-bit targets, so every `usize` length fits in `u64` and every file
// offset at most `MAX_FILE_BYTES` fits in `usize`; neither conversion can truncate.
const _: () = assert!(usize::BITS == 64);

fn len_as_u64(len: usize) -> u64 {
    len as u64
}

fn offset_as_usize(offset: u64) -> usize {
    offset as usize
}

/// Deterministic in-memory PAL used to test the layers above the host boundary.
#[derive(Clone)]
pub struct FakePal {
    root: Arc<Mutex<Node>>,
    next_id: Arc<Mutex<u128>>,
    calls: Arc<Mutex<u64>>,
    random_state: Arc<Mutex<u64>>,
    listeners: Arc<Mutex<BTreeMap<SocketAddr, Listener>>>,
}

/// Directory handle issued by [`FakePal`].
#[derive(Clone)]
pub struct FakeDir(Arc<Mutex<Node>>);

/// File handle issued by [`FakePal`].
#[derive(Clone)]
pub struct FakeFile(Arc<Mutex<Node>>);

/// Socket issued by [`FakePal::connect`]. Its bytes come from the listener's script, and bytes it
/// sends are kept by the listener.
#[derive(Debug)]
pub struct FakeSocket {
    inbound: Mutex<VecDeque<u8>>,
    sent: Arc<Mutex<Vec<u8>>>,
}

#[derive(Default)]
struct Listener {
    inbound: Vec<u8>,
    sent: Arc<Mutex<Vec<u8>>>,
}

struct Node {
    id: ObjectId,
    kind: NodeKind,
    data: Vec<u8>,
    children: BTreeMap<String, Arc<Mutex<Node>>>,
    cursor: u64,
}

impl Node {
    fn new(id: ObjectId, kind: NodeKind) -> Self {
        Self {
            id,
            kind,
            data: Vec::new(),
            children: BTreeMap::new(),
            cursor: 0,
        }
    }
}

impl FakePal {
    /// Creates an empty in-memory tree whose root directory has object id `1`.
    pub fn new() -> Self {
        Self {
            root: Arc::new(Mutex::new(Node::new(ObjectId(1), NodeKind::Directory))),
            next_id: Arc::new(Mutex::new(2)),
            calls: Arc::new(Mutex::new(0)),
            random_state: Arc::new(Mutex::new(0x5eed_cafe_d00d_f00d)),
            listeners: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Returns how many PAL operations this fake has executed, for "PAL was never called" checks.
    pub fn call_count(&self) -> u64 {
        *lock_unpoisoned(&self.calls)
    }

    /// Makes `addr` accept connections. Each later connection to `addr` reads `inbound` in order,
    /// then reports end of stream. Calling this again replaces `inbound` for connections made
    /// afterwards, but the bytes already sent to `addr` are kept.
    pub fn listen(&self, addr: SocketAddr, inbound: &[u8]) {
        lock_unpoisoned(&self.listeners)
            .entry(addr)
            .or_default()
            .inbound = inbound.to_vec();
    }

    /// Returns every byte sent to `addr` through a socket, in order. Returns an empty vector when
    /// nothing was sent to `addr`.
    pub fn sent_to(&self, addr: SocketAddr) -> Vec<u8> {
        lock_unpoisoned(&self.listeners)
            .get(&addr)
            .map_or_else(Vec::new, |listener| lock_unpoisoned(&listener.sent).clone())
    }

    /// Creates a regular file with `data` at a slash-separated path whose parents already exist.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an empty path, or `NotFound` / `NotADirectory` when a parent
    /// component is missing or is not a directory.
    pub fn insert_file(&self, path: &str, data: &[u8]) -> io::Result<()> {
        let parts: Vec<_> = path.split('/').filter(|part| !part.is_empty()).collect();
        let Some((file_name, parents)) = parts.split_last() else {
            return Err(invalid());
        };
        let mut dir = self.root.clone();
        for part in parents {
            dir = self.lookup_dir(&dir, part)?;
        }
        let object_id = self.allocate_id();
        let mut node = Node::new(object_id, NodeKind::File);
        node.data = data.to_vec();
        lock_unpoisoned(&dir)
            .children
            .insert((*file_name).to_string(), Arc::new(Mutex::new(node)));
        Ok(())
    }

    fn lookup_dir(&self, dir: &Arc<Mutex<Node>>, component: &str) -> io::Result<Arc<Mutex<Node>>> {
        let child = lock_unpoisoned(dir)
            .children
            .get(component)
            .cloned()
            .ok_or_else(not_found)?;
        if lock_unpoisoned(&child).kind != NodeKind::Directory {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "not a directory",
            ));
        }
        Ok(child)
    }

    fn allocate_id(&self) -> ObjectId {
        let mut next = lock_unpoisoned(&self.next_id);
        let id = ObjectId(*next);
        *next += 1;
        id
    }

    fn count(&self) {
        *lock_unpoisoned(&self.calls) += 1;
    }
}

impl Default for FakePal {
    fn default() -> Self {
        Self::new()
    }
}

impl Pal for FakePal {
    type File = FakeFile;
    type Dir = FakeDir;
    type Socket = FakeSocket;

    fn root_dir(&self) -> io::Result<Self::Dir> {
        self.count();
        Ok(FakeDir(self.root.clone()))
    }

    fn open_at(
        &self,
        dir: &Self::Dir,
        component: &str,
        options: OpenOptions,
    ) -> io::Result<Self::File> {
        self.count();
        validate_component(component)?;
        let mut parent = lock_unpoisoned(&dir.0);
        let existing = parent.children.get(component).cloned();
        let node = match existing {
            Some(existing_node) => existing_node,
            None if options.create => {
                let created = Arc::new(Mutex::new(Node::new(self.allocate_id(), NodeKind::File)));
                parent
                    .children
                    .insert(component.to_string(), created.clone());
                created
            }
            None => return Err(not_found()),
        };
        drop(parent);
        if options.truncate && options.write {
            lock_unpoisoned(&node).data.clear();
        }
        Ok(FakeFile(node))
    }

    fn open_dir_at(&self, dir: &Self::Dir, component: &str) -> io::Result<Self::Dir> {
        self.count();
        validate_component(component)?;
        Ok(FakeDir(self.lookup_dir(&dir.0, component)?))
    }

    fn read(&self, file: &Self::File, buf: &mut [u8]) -> io::Result<usize> {
        self.count();
        let mut node = lock_unpoisoned(&file.0);
        if node.kind != NodeKind::File {
            return Err(invalid());
        }
        let size = len_as_u64(node.data.len());
        if node.cursor >= size {
            return Ok(0);
        }
        let start = offset_as_usize(node.cursor);
        let len = buf.len().min(node.data.len() - start);
        buf[..len].copy_from_slice(&node.data[start..start + len]);
        node.cursor += len_as_u64(len);
        Ok(len)
    }

    fn seek(&self, file: &Self::File, position: PalSeekFrom) -> io::Result<u64> {
        self.count();
        let mut node = lock_unpoisoned(&file.0);
        let base = match position {
            PalSeekFrom::Start(offset) => i128::from(offset),
            PalSeekFrom::Current(offset) => i128::from(node.cursor) + i128::from(offset),
            PalSeekFrom::End(offset) => {
                i128::from(len_as_u64(node.data.len())) + i128::from(offset)
            }
        };
        node.cursor = u64::try_from(base).map_err(|_| invalid())?;
        Ok(node.cursor)
    }

    fn write(&self, file: &Self::File, buf: &[u8]) -> io::Result<usize> {
        self.count();
        let mut node = lock_unpoisoned(&file.0);
        if node.kind != NodeKind::File {
            return Err(invalid());
        }
        let end = node
            .cursor
            .checked_add(len_as_u64(buf.len()))
            .filter(|end| *end <= MAX_FILE_BYTES)
            .ok_or_else(file_too_large)?;
        let start = offset_as_usize(node.cursor);
        let end_index = offset_as_usize(end);
        if node.data.len() < end_index {
            node.data.resize(end_index, 0);
        }
        node.data[start..end_index].copy_from_slice(buf);
        node.cursor = end;
        Ok(buf.len())
    }

    fn stat(&self, file: &Self::File) -> io::Result<Stat> {
        self.count();
        let node = lock_unpoisoned(&file.0);
        Ok(Stat {
            object_id: node.id,
            kind: node.kind,
            size: len_as_u64(node.data.len()),
        })
    }

    fn stat_at(&self, dir: &Self::Dir, component: &str, _: bool) -> io::Result<Stat> {
        self.count();
        validate_component(component)?;
        let child = lock_unpoisoned(&dir.0)
            .children
            .get(component)
            .cloned()
            .ok_or_else(not_found)?;
        let node = lock_unpoisoned(&child);
        Ok(Stat {
            object_id: node.id,
            kind: node.kind,
            size: len_as_u64(node.data.len()),
        })
    }

    fn mkdir_at(&self, dir: &Self::Dir, component: &str) -> io::Result<()> {
        self.count();
        validate_component(component)?;
        let mut parent = lock_unpoisoned(&dir.0);
        if parent.children.contains_key(component) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "already exists",
            ));
        }
        let created = Node::new(self.allocate_id(), NodeKind::Directory);
        parent
            .children
            .insert(component.to_string(), Arc::new(Mutex::new(created)));
        Ok(())
    }

    fn unlink_at(&self, dir: &Self::Dir, component: &str, directory: bool) -> io::Result<()> {
        self.count();
        validate_component(component)?;
        let mut parent = lock_unpoisoned(&dir.0);
        let child = parent
            .children
            .get(component)
            .cloned()
            .ok_or_else(not_found)?;
        let node = lock_unpoisoned(&child);
        if (node.kind == NodeKind::Directory) != directory {
            return Err(invalid());
        }
        if directory && !node.children.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::DirectoryNotEmpty,
                "directory not empty",
            ));
        }
        drop(node);
        parent.children.remove(component);
        Ok(())
    }

    fn rename_at(
        &self,
        old_dir: &Self::Dir,
        old: &str,
        new_dir: &Self::Dir,
        new: &str,
    ) -> io::Result<()> {
        self.count();
        validate_component(old)?;
        validate_component(new)?;
        let node = lock_unpoisoned(&old_dir.0)
            .children
            .remove(old)
            .ok_or_else(not_found)?;
        lock_unpoisoned(&new_dir.0)
            .children
            .insert(new.to_string(), node);
        Ok(())
    }

    fn read_dir(&self, dir: &Self::Dir) -> io::Result<Vec<String>> {
        self.count();
        Ok(lock_unpoisoned(&dir.0).children.keys().cloned().collect())
    }

    fn sleep(&self, _duration: Duration) -> io::Result<()> {
        self.count();
        Ok(())
    }

    fn monotonic_time(&self) -> io::Result<Duration> {
        Ok(Duration::ZERO)
    }

    fn wall_time(&self) -> io::Result<SystemTime> {
        Ok(UNIX_EPOCH)
    }

    fn random(&self, out: &mut [u8]) -> io::Result<()> {
        let mut state = lock_unpoisoned(&self.random_state);
        for byte in out {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *byte = state.to_le_bytes()[0];
        }
        Ok(())
    }

    fn connect(&self, addr: SocketAddr) -> io::Result<Self::Socket> {
        self.count();
        let listeners = lock_unpoisoned(&self.listeners);
        let listener = listeners.get(&addr).ok_or_else(refused)?;
        Ok(FakeSocket {
            inbound: Mutex::new(listener.inbound.iter().copied().collect()),
            sent: Arc::clone(&listener.sent),
        })
    }

    fn send(&self, socket: &Self::Socket, buf: &[u8]) -> io::Result<usize> {
        self.count();
        lock_unpoisoned(&socket.sent).extend_from_slice(buf);
        Ok(buf.len())
    }

    fn recv(&self, socket: &Self::Socket, buf: &mut [u8]) -> io::Result<usize> {
        self.count();
        let mut inbound = lock_unpoisoned(&socket.inbound);
        let len = buf.len().min(inbound.len());
        for (slot, byte) in buf.iter_mut().zip(inbound.drain(..len)) {
            *slot = byte;
        }
        Ok(len)
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid operation")
}

fn not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "not found")
}

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused")
}

fn file_too_large() -> io::Error {
    io::Error::new(
        io::ErrorKind::FileTooLarge,
        "fake file exceeds its size cap",
    )
}
