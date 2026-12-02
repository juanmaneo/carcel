#[cfg(unix)]
use sandbox_jail::Limits;
#[cfg(unix)]
use sandbox_pal::Pal;
#[cfg(unix)]
use sandbox_pal_unix::UnixPal;
#[cfg(unix)]
use sandbox_types::{
    Credentials, Metadata, NodeKind, OpenOptions, VirtualGid, VirtualMode, VirtualPath, VirtualUid,
};
#[cfg(unix)]
use sandbox_view::{Sandbox, ViewConfig, metadata_for};
#[cfg(unix)]
use std::{
    env,
    error::Error,
    io::{self, Write},
    path::PathBuf,
};

#[cfg(unix)]
fn main() {
    if let Err(error) = run() {
        eprintln!("carcel: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("carcel: the Unix PAL is not available on this platform");
    std::process::exit(1);
}

#[cfg(unix)]
fn run() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args_os().skip(1);
    let root = arguments
        .next()
        .map(PathBuf::from)
        .ok_or_else(usage_error)?;
    let action = arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or_else(usage_error)?;
    let guest_path = arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or_else(usage_error)?;
    let mode_spec = arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .unwrap_or_else(|| "0644".to_owned());
    if arguments.next().is_some() || !matches!(action.as_str(), "--read" | "--write") {
        return Err(usage_error().into());
    }

    let virtual_path = VirtualPath::parse(&guest_path)?;
    let pal = UnixPal::new(root)?;
    let root_dir = pal.root_dir()?;
    let data_stat = pal.stat_at(&root_dir, "data", false)?;
    if data_stat.kind != NodeKind::Directory {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "host root must contain a data directory",
        )
        .into());
    }

    let uid = VirtualUid(1000);
    let gid = VirtualGid(1000);
    let credentials = Credentials { uid, gid };
    let mode = sandbox_perm::apply_chmod_spec(
        VirtualMode::from_bits(0o644),
        &mode_spec,
        VirtualMode::NONE,
        false,
    )?;
    let mut metadata = vec![(
        VirtualPath::parse("/data")?,
        metadata_for(data_stat, uid, gid, VirtualMode::from_bits(0o755)),
    )];
    if virtual_path.components().first().map(String::as_str) == Some("data") {
        collect_guest_metadata(
            &pal,
            &root_dir,
            &virtual_path,
            uid,
            gid,
            mode,
            &mut metadata,
        )?;
    }

    let mut config = ViewConfig::default();
    config
        .read_only_bind(VirtualPath::parse("data")?, VirtualPath::parse("/data")?)
        .hide(VirtualPath::parse("/secret")?);
    let mut sandbox = Sandbox::with_config(pal, credentials, Limits::default(), config)?;
    for (path, entry) in metadata {
        sandbox.set_metadata(path, entry);
    }

    match action.as_str() {
        "--read" => {
            let file = sandbox.open(&virtual_path, OpenOptions::read_only())?;
            let mut buffer = [0_u8; 8192];
            loop {
                let read = sandbox.read(&file, &mut buffer)?;
                if read == 0 {
                    break;
                }
                io::stdout().write_all(&buffer[..read])?;
            }
        }
        "--write" => {
            let file = sandbox.open(
                &virtual_path,
                OpenOptions {
                    write: true,
                    ..OpenOptions::EMPTY
                },
            )?;
            sandbox.write(&file, b"sandbox write\n")?;
        }
        _ => return Err(usage_error().into()),
    }
    Ok(())
}

#[cfg(unix)]
fn collect_guest_metadata(
    pal: &UnixPal,
    root_dir: &<UnixPal as Pal>::Dir,
    virtual_path: &VirtualPath,
    uid: VirtualUid,
    gid: VirtualGid,
    file_mode: VirtualMode,
    metadata: &mut Vec<(VirtualPath, Metadata)>,
) -> io::Result<()> {
    let components = virtual_path.components();
    if components.len() < 2 {
        return Ok(());
    }
    let mut host_dir = pal.open_dir_at(root_dir, "data")?;
    let mut guest_components = vec!["data"];
    for (index, component) in components.iter().enumerate().skip(1) {
        let stat = pal.stat_at(&host_dir, component, false)?;
        guest_components.push(component);
        let guest_path = VirtualPath::parse(&format!("/{}", guest_components.join("/")))?;
        let mode = if stat.kind == NodeKind::Directory {
            VirtualMode::from_bits(0o755)
        } else {
            file_mode
        };
        metadata.push((guest_path, metadata_for(stat, uid, gid, mode)));
        if index + 1 < components.len() {
            host_dir = pal.open_dir_at(&host_dir, component)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn usage_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: carcel ROOT --read|--write VIRTUAL_PATH [MODE]; ROOT must contain data/",
    )
}
