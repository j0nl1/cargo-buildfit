//! Bounded, independent inventories. A partial inventory never grants deletion authority.
use crate::{
    config::Config,
    platform::{self, FileInfo},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Clone, Debug)]
pub struct Entry {
    pub path: PathBuf,
    pub info: FileInfo,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Diagnostic {
    pub target: PathBuf,
    pub complete: bool,
    pub visited: usize,
    pub limit: usize,
    pub stopped_at: Option<PathBuf>,
    pub error: Option<String>,
    pub allocated_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct Inventory {
    pub diagnostic: Diagnostic,
    pub entries: Vec<Entry>,
    pub directories: BTreeMap<PathBuf, FileInfo>,
    pub mount_id: Option<u64>,
}

impl Inventory {
    pub fn scan(target: &Path, limit: usize, deadline: Instant) -> Self {
        let mut result = Self {
            diagnostic: Diagnostic {
                target: target.into(),
                complete: false,
                visited: 0,
                limit,
                stopped_at: None,
                error: None,
                allocated_bytes: 0,
            },
            entries: vec![],
            directories: BTreeMap::new(),
            mount_id: None,
        };
        let mut seen = BTreeSet::new();
        let scan = (|| -> anyhow::Result<()> {
            let mut pending = vec![target.to_owned()];
            let mut device = None;
            while let Some(path) = pending.pop() {
                result.diagnostic.stopped_at = Some(path.clone());
                if result.diagnostic.visited >= limit {
                    anyhow::bail!("root path visit limit reached");
                }
                if Instant::now() >= deadline {
                    anyhow::bail!("inventory time budget reached");
                }
                result.diagnostic.visited += 1;
                let info = match platform::file_info(&path) {
                    Ok(info) => info,
                    Err(error)
                        if path == target
                            && !target.exists()
                            && error
                                .downcast_ref::<std::io::Error>()
                                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                if path == target && (info.reparse || !info.directory) {
                    anyhow::bail!("target root replaced by a symlink or non-directory");
                }
                if info.device != *device.get_or_insert(info.device) {
                    anyhow::bail!("nested filesystem retained");
                }
                #[cfg(target_os = "linux")]
                {
                    let mount_id = platform::mount_id(&path)?;
                    if mount_id != *result.mount_id.get_or_insert(mount_id) {
                        anyhow::bail!(
                            "nested mount boundary retained (including same-device bind mounts)"
                        );
                    }
                }
                if seen.insert((info.device, info.inode)) {
                    result.diagnostic.allocated_bytes = result
                        .diagnostic
                        .allocated_bytes
                        .saturating_add(info.allocated);
                }
                result.entries.push(Entry {
                    path: path.clone(),
                    info: info.clone(),
                });
                if info.directory && !info.reparse {
                    result.directories.insert(path.clone(), info.clone());
                    // Do not collect an unbounded directory listing before checking the limit.
                    for child in fs::read_dir(&path)? {
                        if result.diagnostic.visited.saturating_add(pending.len()) >= limit {
                            anyhow::bail!(
                                "root path visit limit reached while listing {}",
                                path.display()
                            );
                        }
                        if Instant::now() >= deadline {
                            anyhow::bail!(
                                "inventory time budget reached while listing {}",
                                path.display()
                            );
                        }
                        pending.push(child?.path());
                    }
                }
            }
            Ok(())
        })();
        match scan {
            Ok(()) => {
                result.diagnostic.complete = true;
                result.diagnostic.stopped_at = None;
            }
            Err(error) => result.diagnostic.error = Some(format!("{error:#}")),
        }
        result
    }

    pub fn last_used(&self) -> u64 {
        self.entries
            .iter()
            .filter(|e| e.info.regular && !crate::retention::coordination(&e.path))
            .flat_map(|e| [e.info.atime, e.info.mtime])
            .max()
            .unwrap_or(0)
            .max(0) as u64
    }
    pub fn last_used_ns(&self) -> u128 {
        self.entries
            .iter()
            .filter(|e| e.info.regular && !crate::retention::coordination(&e.path))
            .map(|e| {
                (e.info.mtime.max(0) as u128 * 1_000_000_000 + e.info.mtime_ns.max(0) as u128)
                    .max(e.info.atime.max(0) as u128 * 1_000_000_000)
            })
            .max()
            .unwrap_or(0)
    }
}

pub fn scan(
    cfg: &Config,
    roots: &[(PathBuf, PathBuf)],
    start: usize,
    deadline: Instant,
) -> Vec<Inventory> {
    let mut remaining = cfg.max_pool_scan_files;
    (0..roots.len()).map(|offset| {
        let (target, _) = &roots[(start + offset) % roots.len()];
        let limit = cfg.max_scan_files.min(remaining);
        let mut inventory = Inventory::scan(target, limit, deadline);
        remaining = remaining.saturating_sub(inventory.diagnostic.visited);
        if !inventory.diagnostic.complete && limit < cfg.max_scan_files {
            inventory.diagnostic.error = Some(format!("shared inventory entry budget reached (pool limit {}, root allowance {limit}): {}", cfg.max_pool_scan_files, inventory.diagnostic.error.as_deref().unwrap_or("unknown")));
        }
        inventory
    }).collect()
}

pub fn allocated(inventories: &[Inventory]) -> u64 {
    let mut seen = BTreeSet::new();
    inventories
        .iter()
        .flat_map(|i| &i.entries)
        .filter(|e| seen.insert((e.info.device, e.info.inode)))
        .fold(0u64, |bytes, e| bytes.saturating_add(e.info.allocated))
}

#[derive(Debug)]
pub struct Usage {
    pub bytes: u64,
    pub complete: bool,
    pub inventory: Vec<Diagnostic>,
}

// Admission needs exact accounting, not executable/fingerprint classification.
pub fn usage(cfg: &Config, roots: &[(PathBuf, PathBuf)]) -> anyhow::Result<Usage> {
    let deadline = Instant::now()
        .checked_add(std::time::Duration::from_secs(cfg.max_cleanup_seconds))
        .ok_or_else(|| anyhow::anyhow!("inventory time budget is too large"))?;
    let inventories = scan(cfg, roots, 0, deadline);
    Ok(Usage {
        bytes: allocated(&inventories),
        complete: inventories.iter().all(|i| i.diagnostic.complete),
        inventory: inventories.into_iter().map(|i| i.diagnostic).collect(),
    })
}
