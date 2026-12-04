use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub use crate::platform::start_time;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lease {
    pub pid: u32,
    pub start: String,
    pub boot: String,
    pub roots: Vec<PathBuf>,
    pub expires: u64,
    pub reason: String,
    #[serde(default)]
    pub headroom_bytes: u64,
}
impl Lease {
    pub fn active(&self) -> bool {
        self.boot == crate::platform::boot_identity().unwrap_or_default()
            && (start_time(self.pid).as_deref() == Some(&self.start) || self.expires > now())
    }
}
pub struct OwnedLease {
    path: PathBuf,
}
impl OwnedLease {
    pub fn new(state: &Path, roots: Vec<PathBuf>) -> Result<Self> {
        fs::create_dir_all(state)?;
        let _admission = crate::locks::Lock::acquire(&state.join("admission.lock"), true)?;
        let directory = state.join("leases");
        fs::create_dir_all(&directory)?;
        let pid = std::process::id();
        let lease = Lease {
            pid,
            start: start_time(pid)
                .ok_or_else(|| anyhow::anyhow!("process identity unavailable"))?,
            boot: crate::platform::boot_identity()?,
            roots,
            expires: 0,
            reason: "active Cargo pipeline".into(),
            headroom_bytes: 0,
        };
        let path = directory.join(format!("{pid}-{}.json", lease.start));
        let temp = path.with_extension("tmp");
        fs::write(&temp, serde_json::to_vec(&lease)?)?;
        crate::platform::replace_file(&temp, &path)?;
        Ok(Self { path })
    }

    pub fn admit(&self, bytes: u64) -> Result<()> {
        let mut lease: Lease = serde_json::from_slice(&fs::read(&self.path)?)?;
        lease.headroom_bytes = bytes;
        let temp = self.path.with_extension("tmp");
        fs::write(&temp, serde_json::to_vec(&lease)?)?;
        crate::platform::replace_file(&temp, &self.path)?;
        Ok(())
    }
}
impl Drop for OwnedLease {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
pub fn protected_roots(state: &Path) -> Result<Vec<PathBuf>> {
    Ok(read_leases(state)?
        .into_iter()
        .filter(Lease::active)
        .flat_map(|lease| lease.roots)
        .collect())
}

// Before delegation, the calling launcher may retire its own idle cache. Other
// live pipelines (including a nested invocation's parent) remain protected.
pub fn maintenance_roots(state: &Path, preflight: bool) -> Result<Vec<PathBuf>> {
    Ok(read_leases(state)?
        .into_iter()
        .filter(|lease| lease.active() && !(preflight && lease.pid == std::process::id()))
        .flat_map(|lease| lease.roots)
        .collect())
}

fn read_leases(state: &Path) -> Result<Vec<Lease>> {
    let directory = state.join("leases");
    if !directory.exists() {
        return Ok(vec![]);
    }
    let mut leases = vec![];
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.extension().is_none_or(|v| v != "json") {
            continue;
        }
        if leases.len() >= 4096 {
            bail!(
                "lease inspection limit reached (4096 records); inspect stale state before retrying"
            );
        }
        let data = match (|| -> Result<Vec<u8>> {
            let mut data = Vec::new();
            crate::platform::open_read(&path)?
                .take(1024 * 1024 + 1)
                .read_to_end(&mut data)?;
            if data.len() > 1024 * 1024 {
                bail!("oversized lease {}; pruning skipped", path.display());
            }
            Ok(data)
        })() {
            Ok(data) => data,
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        leases.push(serde_json::from_slice(&data).map_err(|_| {
            anyhow::anyhow!("unreadable lease {}; pruning skipped", path.display())
        })?);
    }
    Ok(leases)
}

// Ancestor reservations belong to the same nested pipeline; independent pipelines
// sharing any qualified target reserve against the same repository-wide quota.
pub fn quota_reserved_bytes(state: &Path, targets: &[PathBuf]) -> Result<u64> {
    let mut ancestors = std::collections::BTreeSet::new();
    let mut pid = std::process::id();
    for _ in 0..128 {
        let Some(parent) = crate::platform::parent_pid(pid) else {
            break;
        };
        if parent == 0 || !ancestors.insert(parent) {
            break;
        }
        pid = parent;
    }
    Ok(read_leases(state)?
        .into_iter()
        .filter(|lease| {
            lease.pid != std::process::id()
                && !ancestors.contains(&lease.pid)
                && lease.active()
                && lease.roots.iter().any(|root| {
                    targets
                        .iter()
                        .any(|target| root.starts_with(target) || target.starts_with(root))
                })
        })
        .fold(0u64, |bytes, lease| {
            bytes.saturating_add(lease.headroom_bytes)
        }))
}

#[cfg(test)]
pub fn other_roots(state: &Path) -> Result<Vec<PathBuf>> {
    Ok(read_leases(state)?
        .into_iter()
        .filter(|lease| lease.pid != std::process::id() && lease.active())
        .flat_map(|lease| lease.roots)
        .collect())
}

pub fn reserved_bytes(state: &Path) -> Result<u64> {
    Ok(read_leases(state)?
        .into_iter()
        .filter(|lease| lease.pid != std::process::id() && lease.active())
        .fold(0u64, |bytes, lease| {
            bytes.saturating_add(lease.headroom_bytes)
        }))
}

pub fn ancestor_reserved_bytes(state: &Path) -> Result<u64> {
    let mut ancestors = std::collections::BTreeSet::new();
    let mut pid = std::process::id();
    for _ in 0..128 {
        let Some(parent) = crate::platform::parent_pid(pid) else {
            break;
        };
        if parent == 0 || !ancestors.insert(parent) {
            break;
        }
        pid = parent;
    }
    Ok(read_leases(state)?
        .into_iter()
        .filter(|lease| ancestors.contains(&lease.pid) && lease.active())
        .fold(0u64, |bytes, lease| {
            bytes.saturating_add(lease.headroom_bytes)
        }))
}

pub fn reserve(state: &Path, root: PathBuf, seconds: u64, reason: String) -> Result<PathBuf> {
    if seconds == 0 || seconds > 86400 || reason.trim().is_empty() {
        bail!("reservation requires a reason and duration of 1..86400 seconds");
    }
    let root = fs::canonicalize(root)?;
    fs::create_dir_all(state)?;
    let _admission = crate::locks::Lock::acquire(&state.join("admission.lock"), true)?;
    let dir = state.join("leases");
    fs::create_dir_all(&dir)?;
    let value = Lease {
        pid: 0,
        start: String::new(),
        boot: crate::platform::boot_identity()?,
        roots: vec![root],
        expires: now() + seconds,
        reason,
        headroom_bytes: 0,
    };
    let path = dir.join(format!("reservation-{}-{}.json", now(), std::process::id()));
    let temp = path.with_extension("tmp");
    fs::write(&temp, serde_json::to_vec(&value)?)?;
    crate::platform::replace_file(&temp, &path)?;
    Ok(path)
}
