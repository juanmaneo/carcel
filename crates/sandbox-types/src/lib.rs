use std::{
    fmt, io,
    sync::{Mutex, MutexGuard, PoisonError},
};

/// Locks `mutex`, recovering the guard when an earlier holder panicked.
///
/// Poisoning only records that a panic happened while the lock was held. Every value guarded
/// in this workspace is plain data that stays structurally valid after such a panic, so the
/// guard is returned instead of turning one panic into a cascade of panics. The function item
/// form keeps coverage free of an unexecuted closure region.
pub fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ObjectId(pub u128);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VirtualUid(pub u32);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VirtualGid(pub u32);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VirtualMode(pub u16);

impl VirtualMode {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(0b100);
    pub const WRITE: Self = Self(0b010);
    pub const EXECUTE: Self = Self(0b001);

    pub const fn from_bits(bits: u16) -> Self {
        Self(bits & 0o7777)
    }
    pub const fn bits(self) -> u16 {
        self.0
    }
}

impl std::ops::BitOr for VirtualMode {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AclSubject {
    User(VirtualUid),
    Group(VirtualGid),
    Everyone,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AclEntry {
    pub subject: AclSubject,
    pub permissions: VirtualMode,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Acl {
    pub entries: Vec<AclEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Metadata {
    pub object_id: ObjectId,
    pub uid: VirtualUid,
    pub gid: VirtualGid,
    pub mode: VirtualMode,
    pub acl: Option<Acl>,
    pub kind: NodeKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Credentials {
    pub uid: VirtualUid,
    pub gid: VirtualGid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stat {
    pub object_id: ObjectId,
    pub kind: NodeKind,
    pub size: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PalSeekFrom {
    Start(u64),
    Current(i64),
    End(i64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Read,
    Write,
    Execute,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenOptions {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub truncate: bool,
}

impl OpenOptions {
    pub const fn read_only() -> Self {
        Self {
            read: true,
            ..Self::EMPTY
        }
    }
    pub const EMPTY: Self = Self {
        read: false,
        write: false,
        create: false,
        truncate: false,
    };
}

/// A validated, normalized guest path. Paths are virtual-root-relative, even when
/// their textual form starts with `/`; host absolute paths are never represented.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct VirtualPath(Vec<String>);

impl VirtualPath {
    pub fn parse(path: &str) -> io::Result<Self> {
        if path.as_bytes().contains(&0) {
            return Err(invalid_path("NUL byte in path"));
        }
        let mut components = Vec::new();
        for component in path.split('/') {
            match component {
                "" | "." => {}
                ".." => return Err(invalid_path("parent traversal is not permitted")),
                part if part.len() > 255 => return Err(invalid_path("path component is too long")),
                part => components.push(part.to_owned()),
            }
        }
        Ok(Self(components))
    }

    pub fn root() -> Self {
        Self(Vec::new())
    }
    pub fn components(&self) -> &[String] {
        &self.0
    }
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }
    pub fn starts_with(&self, prefix: &Self) -> bool {
        self.0.starts_with(&prefix.0)
    }
    pub fn strip_prefix(&self, prefix: &Self) -> Option<&[String]> {
        self.0.as_slice().strip_prefix(prefix.0.as_slice())
    }
    pub fn parent(&self) -> Option<Self> {
        (!self.0.is_empty()).then(|| Self(self.0[..self.0.len() - 1].to_vec()))
    }
    pub fn prefix(&self, components: usize) -> Option<Self> {
        (components <= self.0.len()).then(|| Self(self.0[..components].to_vec()))
    }
    pub fn file_name(&self) -> Option<&str> {
        self.0.last().map(String::as_str)
    }
}

impl fmt::Display for VirtualPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("/")?;
        f.write_str(&self.0.join("/"))
    }
}

fn invalid_path(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// PAL methods accept exactly one validated path component, never a host path.
pub fn validate_component(component: &str) -> io::Result<()> {
    if component.is_empty()
        || component == "."
        || component == ".."
        || component.contains('/')
        || component.contains('\\')
        || component.as_bytes().contains(&0)
    {
        Err(invalid_path(
            "PAL operation requires one safe path component",
        ))
    } else {
        Ok(())
    }
}
