//! Whole-target retention is restricted to directories created empty by this launcher.
//! Ownership records bind the canonical source, device and directory inode in private state.
use crate::{
    artifacts::Identity,
    config::Config,
    inventory::{Entry, Inventory},
    platform,
};
#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const OWNER_FILE: &str = ".buildfit-owner";

#[derive(Debug, Serialize, Deserialize)]
pub struct Ownership {
    version: u32,
    target: PathBuf,
    source: PathBuf,
    device: u64,
    inode: u128,
    marker: Identity,
    token: String,
    pub last_used: u64,
    pub last_used_ns: u128,
    pub use_generation: u64,
}
fn record_path(cfg: &Config, target: &Path) -> Result<PathBuf> {
    Ok(cfg.state_dir.join("owned-targets").join(format!(
        "{:x}.json",
        Sha256::digest(serde_json::to_vec(target)?)
    )))
}
fn save(cfg: &Config, record: &Ownership) -> Result<()> {
    let path = record_path(cfg, &record.target)?;
    fs::create_dir_all(path.parent().unwrap())?;
    crate::pipeline::atomic_json(&path, record)
}

pub fn ownership(cfg: &Config, target: &Path, source: &Path) -> Result<Ownership> {
    let record: Ownership = serde_json::from_slice(&fs::read(record_path(cfg, target)?)?)?;
    let info = platform::file_info(target)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fs::symlink_metadata(target)?.uid() != unsafe { libc::geteuid() } {
            bail!("target user ownership changed");
        }
    }
    if record.version != 2
        || record.target != target
        || record.source != source
        || target.canonicalize()? != target
        || !info.directory
        || info.reparse
        || info.device != record.device
        || info.inode != record.inode
    {
        bail!("target ownership changed or unavailable");
    }
    #[cfg(target_os = "linux")]
    if platform::mount_id(target)? != platform::mount_id(source)? {
        bail!("target mount identity changed");
    }
    let marker = target.join(OWNER_FILE);
    if Identity::read(&marker)? != record.marker
        || record.marker.links != 1
        || record.marker.size != 64
    {
        bail!("target ownership marker changed or unavailable");
    }
    let mut token = String::new();
    platform::open_read(&marker)?
        .take(65)
        .read_to_string(&mut token)?;
    if token != record.token {
        bail!("target ownership token changed");
    }
    Ok(record)
}

pub fn recent(owner: &Ownership, inventory: &Inventory, min_age: u64) -> bool {
    let used = owner.last_used.max(inventory.last_used());
    let now = crate::lease::now();
    used > now || now.saturating_sub(used) < min_age
}

// Caller holds the admission lock, has registered a lease and has qualified the layout.
// Existing directories, even empty ones, are never silently adopted.
pub fn prepare(cfg: &Config, target: &Path, source: &Path) -> Result<()> {
    if !cfg.permitted(target)
        || !target.starts_with(source)
        || target == source
        || [&cfg.state_dir, &cfg.receipt_dir, &cfg.maintenance_lock]
            .iter()
            .any(|p| p.starts_with(target))
    {
        bail!("target outside qualified ownership boundary");
    }
    if let Ok(mut record) = ownership(cfg, target, source) {
        return refresh(cfg, &mut record);
    }
    match fs::create_dir(target) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let info = platform::file_info(target)?;
            if info.reparse || !info.directory || target.canonicalize()? != target {
                bail!("target path replaced before build");
            }
            eprintln!(
                "buildfit: existing target has no verified whole-target ownership; retained legacy output still counts toward quota: {}",
                target.display()
            );
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    }
    if target.canonicalize()? != target {
        bail!("target path replaced during creation");
    }
    let info = platform::file_info(target)?;
    if !info.directory || info.reparse {
        bail!("target path replaced during creation");
    }
    let last_used_ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let token = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(
            last_used_ns,
            std::process::id(),
            &info
        ))?)
    );
    let marker_path = target.join(OWNER_FILE);
    let mut marker = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&marker_path)?;
    marker.write_all(token.as_bytes())?;
    marker.sync_all()?;
    let record = Ownership {
        version: 2,
        target: target.into(),
        source: source.into(),
        device: info.device,
        inode: info.inode,
        marker: Identity::read(&marker_path)?,
        token,
        last_used: crate::lease::now(),
        last_used_ns,
        use_generation: 0,
    };
    // A failed/crashed creation never adopts a directory on restart. The visible
    // unowned target remains accounted and is reported on the next invocation.
    save(cfg, &record)?;
    #[cfg(unix)]
    fs::File::open(target)?.sync_all()?;
    Ok(())
}

fn refresh(cfg: &Config, record: &mut Ownership) -> Result<()> {
    record.last_used = crate::lease::now();
    record.last_used_ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    record.use_generation = record
        .use_generation
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("target use generation exhausted"))?;
    save(cfg, record)
}

// Completion counts as use even when Cargo found every artifact fresh.
// Caller holds the admission lock; unowned targets remain unowned.
pub fn finish_use(cfg: &Config, target: &Path, source: &Path) -> Result<()> {
    if let Ok(mut record) = ownership(cfg, target, source) {
        refresh(cfg, &mut record)?;
    }
    Ok(())
}

pub fn coordination(path: &Path) -> bool {
    crate::incremental::session_lock(path)
        || path.file_name().is_some_and(|n| {
            [
                ".cargo-lock",
                ".cargo-build-lock",
                ".cargo-artifact-lock",
                "CACHEDIR.TAG",
                OWNER_FILE,
            ]
            .iter()
            .any(|name| n == *name)
        })
}

pub fn validate_manifest(inventory: &Inventory) -> Result<()> {
    if !inventory.diagnostic.complete {
        bail!("incomplete target inventory retained");
    }
    #[cfg(target_os = "linux")]
    if inventory.mount_id.is_none() {
        bail!("target mount identity unavailable");
    }
    let mut aliases = BTreeMap::new();
    let coordination_inodes: std::collections::BTreeSet<_> = inventory
        .entries
        .iter()
        .filter(|e| e.info.regular && coordination(&e.path))
        .map(|e| (e.info.device, e.info.inode))
        .collect();
    for entry in &inventory.entries {
        let info = &entry.info;
        if entry.path.file_name().is_some_and(|name| name == ".git") {
            bail!("nested Git metadata retained");
        }
        if info.reparse || !(info.directory || info.regular) {
            bail!("special or symlinked target content retained");
        }
        if info.regular
            && !coordination(&entry.path)
            && coordination_inodes.contains(&(info.device, info.inode))
        {
            bail!("hard-linked coordination file retained");
        }
        if info.regular {
            *aliases.entry((info.device, info.inode)).or_insert(0u64) += 1;
        }
    }
    for entry in &inventory.entries {
        if entry.info.regular && aliases[&(entry.info.device, entry.info.inode)] != entry.info.links
        {
            bail!("target has hard links outside its ownership boundary");
        }
    }
    Ok(())
}
#[cfg(test)]
pub fn validate(inventory: &Inventory) -> Result<()> {
    validate_manifest(inventory)?;
    for entry in &inventory.entries {
        let info = &entry.info;
        // Access times may change during inspection without changing ownership.
        let current = platform::file_info(&entry.path)?;
        if !same_entry(&current, info)
            || (info.regular && !coordination(&entry.path) && current.atime > info.atime)
        {
            bail!(
                "target content changed since inventory: {}",
                entry.path.display()
            );
        }
    }
    Ok(())
}

fn same_entry(a: &platform::FileInfo, b: &platform::FileInfo) -> bool {
    a.device == b.device
        && a.inode == b.inode
        && a.regular == b.regular
        && a.directory == b.directory
        && a.reparse == b.reparse
        && a.size == b.size
        && a.allocated == b.allocated
        && a.mtime == b.mtime
        && a.mtime_ns == b.mtime_ns
        && a.links == b.links
}

pub fn cargo_locks(inventory: &Inventory) -> Result<Vec<&Entry>> {
    let paths: Vec<_> = inventory
        .entries
        .iter()
        .filter(|e| {
            e.info.regular
                && !e.info.reparse
                && e.path.file_name().is_some_and(|name| {
                    [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"]
                        .iter()
                        .any(|lock| name == *lock)
                })
        })
        .collect();
    if paths.is_empty() {
        bail!("missing Cargo lock identity");
    }
    Ok(paths)
}

pub fn reclaimable(inventory: &Inventory) -> u64 {
    let mut seen = std::collections::BTreeSet::new();
    inventory
        .entries
        .iter()
        .filter(|e| {
            e.info.regular && !coordination(&e.path) && seen.insert((e.info.device, e.info.inode))
        })
        .fold(0u64, |n, e| n.saturating_add(e.info.allocated))
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Removal {
    pub allocated_bytes: u64,
    pub entries: usize,
    pub complete: bool,
    pub error: Option<String>,
}

// Remove manifest entries only. Never follow a link or call recursive deletion. Keep
// Cargo lock inodes and their ancestor directories so waiters still coordinate.
pub fn retire(
    inventory: &Inventory,
    source: &Path,
    deadline: Instant,
    max_bytes: u64,
    mut protected: impl FnMut() -> Result<bool>,
) -> Removal {
    let mut result = Removal::default();
    let run = (|| -> Result<()> {
        validate_manifest(inventory)?;
        let mut aliases_removed = BTreeMap::<(u64, u128), u64>::new();
        let mut admitted = BTreeMap::new();
        let mut committed_bytes = 0u64;
        let mut entries: Vec<_> = inventory
            .entries
            .iter()
            .filter(|e| e.info.regular && !coordination(&e.path))
            .collect();
        let mut profiles = BTreeMap::<PathBuf, BTreeMap<String, Vec<PathBuf>>>::new();
        for directory in inventory.directories.keys() {
            let Some(fingerprints) = directory.parent() else {
                continue;
            };
            if fingerprints
                .file_name()
                .is_none_or(|name| name != ".fingerprint")
            {
                continue;
            }
            let Some(profile) = fingerprints.parent() else {
                continue;
            };
            if profile
                .strip_prefix(&inventory.diagnostic.target)?
                .components()
                .count()
                > 4
            {
                continue;
            }
            let Some((_, hash)) = directory
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.rsplit_once('-'))
            else {
                continue;
            };
            profiles
                .entry(profile.to_owned())
                .or_default()
                .entry(hash.to_owned())
                .or_default()
                .push(directory.clone());
        }
        let mut primary = std::collections::BTreeSet::new();
        for entry in &entries {
            if Instant::now() >= deadline {
                bail!("maintenance time budget");
            }
            let Some(deps) = entry
                .path
                .parent()
                .filter(|parent| parent.file_name().is_some_and(|name| name == "deps"))
            else {
                continue;
            };
            let Some(profile) = deps.parent() else {
                continue;
            };
            let Some(hashes) = profiles.get(profile) else {
                continue;
            };
            if crate::artifacts::candidate(
                &entry.path,
                &inventory.diagnostic.target,
                source,
                profile,
                hashes,
            )
            .is_ok_and(|candidate| candidate.is_some())
            {
                primary.insert(entry.path.as_path());
            }
        }
        // Cargo rebuilds qualified primary executables when they are missing. Keep
        // every other entry in its original metadata-first order for target reuse.
        entries.sort_by_key(|entry| {
            let qualified = primary.contains(entry.path.as_path());
            (
                !qualified,
                std::cmp::Reverse(if qualified { entry.info.allocated } else { 0 }),
                entry.path.as_path(),
            )
        });
        for entry in entries {
            if Instant::now() >= deadline {
                bail!("maintenance time budget");
            }
            if protected()? {
                bail!("consumer, lease or pin appeared before target retirement");
            }
            if Instant::now() >= deadline {
                bail!("maintenance time budget");
            }
            let key = (entry.info.device, entry.info.inode);
            let removed = *aliases_removed.get(&key).unwrap_or(&0);
            let fits = *admitted.entry(key).or_insert_with(|| {
                if committed_bytes
                    .checked_add(entry.info.allocated)
                    .is_none_or(|bytes| bytes > max_bytes)
                {
                    return false;
                }
                committed_bytes = committed_bytes.saturating_add(entry.info.allocated);
                true
            });
            if !fits {
                result.error = Some("removal byte budget".into());
                if !primary.contains(entry.path.as_path()) {
                    break;
                }
                continue;
            }
            unlink(inventory, entry, entry.info.links.saturating_sub(removed))?;
            *aliases_removed.entry(key).or_default() += 1;
            if removed + 1 == entry.info.links {
                result.allocated_bytes =
                    result.allocated_bytes.saturating_add(entry.info.allocated);
            }
            result.entries += 1;
        }
        // Empty directories can be pruned; the coordination shell is intentionally retained.
        let mut dirs: Vec<_> = inventory
            .entries
            .iter()
            .filter(|e| e.info.directory && e.path != inventory.diagnostic.target)
            .collect();
        dirs.sort_by_key(|e| std::cmp::Reverse(e.path.components().count()));
        for entry in dirs {
            if Instant::now() >= deadline {
                bail!("maintenance time budget");
            }
            if protected()? {
                bail!("consumer, lease or pin appeared before directory retirement");
            }
            if Instant::now() >= deadline {
                bail!("maintenance time budget");
            }
            if result.allocated_bytes.saturating_add(entry.info.allocated) <= max_bytes
                && remove_empty_dir(inventory, entry)?
            {
                result.allocated_bytes =
                    result.allocated_bytes.saturating_add(entry.info.allocated);
            }
        }
        result.complete = result.error.is_none();
        Ok(())
    })();
    if let Err(error) = run {
        result.error = Some(format!("{error:#}"));
    }
    result
}

#[cfg(target_os = "linux")]
pub(crate) fn open_beneath(
    directory: &fs::File,
    name: &std::ffi::CStr,
    flags: i32,
) -> Result<fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = flags as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_SYMLINKS;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            directory.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { fs::File::from_raw_fd(fd as i32) })
}

#[cfg(target_os = "linux")]
fn parent_handle(inventory: &Inventory, entry: &Entry) -> Result<std::fs::File> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{ffi::OsStrExt, fs::MetadataExt},
        },
    };
    let mut dir = fs::File::open("/")?;
    let parent = entry.path.parent().context("output has no parent")?;
    let mut prefix = PathBuf::from("/");
    for component in parent.components() {
        let std::path::Component::Normal(component) = component else {
            continue;
        };
        prefix.push(component);
        let name = CString::new(component.as_bytes())?;
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        dir = if prefix.starts_with(&inventory.diagnostic.target)
            && prefix != inventory.diagnostic.target
        {
            open_beneath(&dir, &name, flags)?
        } else {
            let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            unsafe { fs::File::from_raw_fd(fd) }
        };
        if prefix.starts_with(&inventory.diagnostic.target) {
            let expected = inventory
                .directories
                .get(&prefix)
                .context("uninventoried parent")?;
            if Some(platform::mount_id_fd(&dir)?) != inventory.mount_id {
                bail!("target mount boundary changed");
            }
            let current = dir.metadata()?;
            if current.dev() != expected.device || u128::from(current.ino()) != expected.inode {
                bail!("target directory identity changed");
            }
        }
    }
    Ok(dir)
}

#[cfg(target_os = "linux")]
pub(crate) fn unlink(inventory: &Inventory, entry: &Entry, links: u64) -> Result<()> {
    use std::{
        ffi::CString,
        os::{
            fd::AsRawFd,
            unix::{ffi::OsStrExt, fs::MetadataExt},
        },
    };
    let dir = parent_handle(inventory, entry)?;
    let name = CString::new(
        entry
            .path
            .file_name()
            .context("output name missing")?
            .as_bytes(),
    )?;
    let file = open_beneath(
        &dir,
        &name,
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )?;
    let m = file.metadata()?;
    let expected = &entry.info;
    if !m.is_file()
        || m.dev() != expected.device
        || u128::from(m.ino()) != expected.inode
        || m.len() != expected.size
        || m.blocks() * 512 != expected.allocated
        || m.nlink() != links
        || m.mtime() != expected.mtime
        || m.mtime_nsec() != expected.mtime_ns
    {
        bail!("target file identity changed");
    }
    let mut current = expected.clone();
    current.links = links;
    let observed = platform::file_info(&entry.path)?;
    if !same_entry(&observed, &current) || observed.atime > entry.info.atime {
        bail!("target file path replaced");
    }
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn remove_empty_dir(inventory: &Inventory, entry: &Entry) -> Result<bool> {
    use std::{
        ffi::CString,
        os::{fd::AsRawFd, unix::ffi::OsStrExt},
    };
    let dir = parent_handle(inventory, entry)?;
    let current = platform::file_info(&entry.path)?;
    if !current.directory
        || current.reparse
        || current.device != entry.info.device
        || current.inode != entry.info.inode
    {
        bail!("target directory replaced");
    }
    let name = CString::new(
        entry
            .path
            .file_name()
            .context("directory name missing")?
            .as_bytes(),
    )?;
    let _leaf = open_beneath(
        &dir,
        &name,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )?;
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOTEMPTY) {
            return Err(error.into());
        }
        return Ok(false);
    }
    Ok(true)
}

// Whole-target deletion needs the same native identity/ancestor protection as the
// executable path. Until qualified on Windows, retain those targets explicitly.
#[cfg(not(target_os = "linux"))]
fn unlink(_: &Inventory, _: &Entry, _: u64) -> Result<()> {
    bail!("whole-target retirement is not qualified on this platform");
}
#[cfg(not(target_os = "linux"))]
fn remove_empty_dir(_: &Inventory, _: &Entry) -> Result<bool> {
    bail!("whole-target retirement is not qualified on this platform");
}
