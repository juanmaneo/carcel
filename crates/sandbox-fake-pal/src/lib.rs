use sandbox_pal::Pal;
use sandbox_types::{NodeKind, ObjectId, OpenOptions, PalSeekFrom, Stat, validate_component};
use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
pub struct FakePal {
    root: Arc<Mutex<Node>>,
    next_id: Arc<Mutex<u128>>,
    calls: Arc<Mutex<u64>>,
    random_state: Arc<Mutex<u64>>,
}
#[derive(Clone)]
pub struct FakeDir(Arc<Mutex<Node>>);
#[derive(Clone)]
pub struct FakeFile(Arc<Mutex<Node>>);
struct Node {
    id: ObjectId,
    kind: NodeKind,
    data: Vec<u8>,
    children: BTreeMap<String, Arc<Mutex<Node>>>,
    cursor: usize,
}

impl FakePal {
    pub fn new() -> Self {
        Self {
            root: Arc::new(Mutex::new(Node {
                id: ObjectId(1),
                kind: NodeKind::Directory,
                data: vec![],
                children: BTreeMap::new(),
                cursor: 0,
            })),
            next_id: Arc::new(Mutex::new(2)),
            calls: Arc::new(Mutex::new(0)),
            random_state: Arc::new(Mutex::new(0x5eed_cafe_d00d_f00d)),
        }
    }
    pub fn call_count(&self) -> u64 {
        *self.calls.lock().unwrap()
    }
    pub fn insert_file(&self, path: &str, data: &[u8]) -> io::Result<()> {
        let mut dir = self.root.clone();
        let parts: Vec<_> = path.split('/').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            return Err(invalid());
        }
        for part in &parts[..parts.len() - 1] {
            dir = self.lookup_dir(&dir, part)?;
        }
        let mut id = self.next_id.lock().unwrap();
        let object_id = ObjectId(*id);
        *id += 1;
        let node = Arc::new(Mutex::new(Node {
            id: object_id,
            kind: NodeKind::File,
            data: data.to_vec(),
            children: BTreeMap::new(),
            cursor: 0,
        }));
        dir.lock()
            .unwrap()
            .children
            .insert(parts[parts.len() - 1].to_string(), node);
        Ok(())
    }
    fn lookup_dir(&self, dir: &Arc<Mutex<Node>>, component: &str) -> io::Result<Arc<Mutex<Node>>> {
        let child = dir
            .lock()
            .unwrap()
            .children
            .get(component)
            .cloned()
            .ok_or_else(not_found)?;
        if child.lock().unwrap().kind != NodeKind::Directory {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "not a directory",
            ));
        }
        Ok(child)
    }
    fn count(&self) {
        *self.calls.lock().unwrap() += 1;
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
        let mut parent = dir.0.lock().unwrap();
        let node = if let Some(node) = parent.children.get(component) {
            node.clone()
        } else if options.create {
            let mut id = self.next_id.lock().unwrap();
            let n = Arc::new(Mutex::new(Node {
                id: ObjectId(*id),
                kind: NodeKind::File,
                data: vec![],
                children: BTreeMap::new(),
                cursor: 0,
            }));
            *id += 1;
            parent.children.insert(component.to_string(), n.clone());
            n
        } else {
            return Err(not_found());
        };
        drop(parent);
        if options.truncate && options.write {
            node.lock().unwrap().data.clear();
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
        let mut n = file.0.lock().unwrap();
        if n.kind != NodeKind::File {
            return Err(invalid());
        }
        let end = (n.cursor + buf.len()).min(n.data.len());
        let len = end - n.cursor;
        buf[..len].copy_from_slice(&n.data[n.cursor..end]);
        n.cursor = end;
        Ok(len)
    }
    fn seek(&self, file: &Self::File, position: PalSeekFrom) -> io::Result<u64> {
        self.count();
        let mut node = file.0.lock().unwrap();
        let base: i128 = match position {
            PalSeekFrom::Start(offset) => {
                node.cursor = usize::try_from(offset).map_err(|_| invalid())?;
                return Ok(offset);
            }
            PalSeekFrom::Current(offset) => node.cursor as i128 + offset as i128,
            PalSeekFrom::End(offset) => node.data.len() as i128 + offset as i128,
        };
        if base < 0 {
            return Err(invalid());
        }
        node.cursor = usize::try_from(base).map_err(|_| invalid())?;
        Ok(node.cursor as u64)
    }
    fn write(&self, file: &Self::File, buf: &[u8]) -> io::Result<usize> {
        self.count();
        let mut n = file.0.lock().unwrap();
        if n.kind != NodeKind::File {
            return Err(invalid());
        }
        let at = n.cursor;
        if n.data.len() < at + buf.len() {
            n.data.resize(at + buf.len(), 0);
        }
        n.data[at..at + buf.len()].copy_from_slice(buf);
        n.cursor += buf.len();
        Ok(buf.len())
    }
    fn stat(&self, file: &Self::File) -> io::Result<Stat> {
        self.count();
        let n = file.0.lock().unwrap();
        Ok(Stat {
            object_id: n.id,
            kind: n.kind,
            size: n.data.len() as u64,
        })
    }
    fn stat_at(&self, dir: &Self::Dir, component: &str, _: bool) -> io::Result<Stat> {
        self.count();
        validate_component(component)?;
        let n = dir
            .0
            .lock()
            .unwrap()
            .children
            .get(component)
            .cloned()
            .ok_or_else(not_found)?;
        let n = n.lock().unwrap();
        Ok(Stat {
            object_id: n.id,
            kind: n.kind,
            size: n.data.len() as u64,
        })
    }
    fn mkdir_at(&self, dir: &Self::Dir, component: &str) -> io::Result<()> {
        self.count();
        validate_component(component)?;
        let mut parent = dir.0.lock().unwrap();
        if parent.children.contains_key(component) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "already exists",
            ));
        }
        let mut id = self.next_id.lock().unwrap();
        parent.children.insert(
            component.to_string(),
            Arc::new(Mutex::new(Node {
                id: ObjectId(*id),
                kind: NodeKind::Directory,
                data: vec![],
                children: BTreeMap::new(),
                cursor: 0,
            })),
        );
        *id += 1;
        Ok(())
    }
    fn unlink_at(&self, dir: &Self::Dir, component: &str, directory: bool) -> io::Result<()> {
        self.count();
        validate_component(component)?;
        let mut parent = dir.0.lock().unwrap();
        let node = parent
            .children
            .get(component)
            .cloned()
            .ok_or_else(not_found)?;
        let n = node.lock().unwrap();
        if (n.kind == NodeKind::Directory) != directory {
            return Err(invalid());
        }
        if directory && !n.children.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::DirectoryNotEmpty,
                "directory not empty",
            ));
        }
        drop(n);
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
        let node = old_dir
            .0
            .lock()
            .unwrap()
            .children
            .remove(old)
            .ok_or_else(not_found)?;
        new_dir
            .0
            .lock()
            .unwrap()
            .children
            .insert(new.to_string(), node);
        Ok(())
    }
    fn read_dir(&self, dir: &Self::Dir) -> io::Result<Vec<String>> {
        self.count();
        Ok(dir.0.lock().unwrap().children.keys().cloned().collect())
    }
    fn monotonic_time(&self) -> io::Result<Duration> {
        Ok(Duration::ZERO)
    }
    fn wall_time(&self) -> io::Result<SystemTime> {
        Ok(UNIX_EPOCH)
    }
    fn random(&self, out: &mut [u8]) -> io::Result<()> {
        let mut state = self.random_state.lock().unwrap();
        for byte in out {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *byte = *state as u8;
        }
        Ok(())
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid operation")
}
fn not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "not found")
}
