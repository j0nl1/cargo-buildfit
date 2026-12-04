use crate::{
    artifacts::{self, ArtifactKind, Candidate, Identity},
    config::{Config, GIB},
    consumers,
    git::SourceGuard,
    lease,
    locks::Lock,
    retention,
};
#[cfg(all(unix, any(test, not(target_os = "linux"))))]
use anyhow::Context;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

#[cfg(unix)]
pub fn available(path: &Path) -> Result<u64> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    #[cfg(target_os = "macos")]
    let blocks = u64::from(stat.f_bavail);
    #[cfg(target_os = "linux")]
    let blocks = stat.f_bavail;
    Ok(blocks.saturating_mul(stat.f_frsize))
}
pub fn admit(cfg: &Config, free: u64) -> Result<()> {
    if free < cfg.stop_below_gib.saturating_mul(GIB) {
        bail!(
            "only {:.2} GiB free, below the configured {} GiB admission floor; protected outputs were retained. No build started",
            free as f64 / GIB as f64,
            cfg.stop_below_gib
        );
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub time: u64,
    pub phase: String,
    pub dry_run: bool,
    pub pool_bytes_measured: u64,
    pub pool_inventory_complete: bool,
    pub inventory: Vec<crate::inventory::Diagnostic>,
    pub quota_bytes: u64,
    pub quota_met: bool,
    pub retired_targets: Vec<RetiredTarget>,
    pub retired_units: Vec<RetiredUnit>,
    pub available_before: u64,
    pub available_after: u64,
    pub removed_allocated_bytes: u64,
    pub removed: Vec<Candidate>,
    pub eligible: Vec<PathBuf>,
    pub skips: BTreeMap<String, usize>,
    pub errors: Vec<String>,
    pub source_preserved: Option<bool>,
    pub source_guards_before: Vec<SourceGuard>,
    pub source_guards_after: Vec<SourceGuard>,
    pub elapsed_ms: u128,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct RetiredTarget {
    pub target: PathBuf,
    pub removal: retention::Removal,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct RetiredUnit {
    pub target: PathBuf,
    pub path: PathBuf,
    pub removal: retention::Removal,
}

#[derive(Serialize, Deserialize)]
struct Stamp {
    measured_at: u64,
    targets: Vec<PathBuf>,
    actual_pool_bytes: u64,
    #[serde(default)]
    available_bytes: u64,
}

fn skipped(receipt: &mut Receipt, message: &str) {
    *receipt.skips.entry(message.to_owned()).or_default() += 1;
}
fn fingerprint_same(c: &Candidate) -> bool {
    artifacts::read_fingerprint(&c.fingerprint)
        .is_ok_and(|b| format!("{:x}", Sha256::digest(b)) == c.fingerprint_sha256)
}
fn old_enough(c: &Candidate, min_age: u64, now: u64) -> bool {
    c.last_used <= now && now.saturating_sub(c.last_used) >= min_age
}
fn candidate_still_old(c: &Candidate, min_age: u64) -> Result<bool> {
    let executable = crate::platform::file_info(&c.path)?;
    let fingerprint = crate::platform::file_info(&c.fingerprint)?;
    if Identity::read(&c.fingerprint)? != c.fingerprint_identity
        || c.fingerprint.canonicalize()? != c.fingerprint
        || c.retained.as_ref().is_none_or(|latest| {
            latest.path.canonicalize().ok().as_ref() != Some(&latest.path)
                || Identity::read(&latest.path).ok().as_ref() != Some(&latest.identity)
        })
    {
        return Ok(false);
    }
    #[cfg(target_os = "linux")]
    let used = [
        executable.atime,
        executable.mtime,
        fingerprint.atime,
        fingerprint.mtime,
    ]
    .into_iter()
    .max()
    .unwrap_or(i64::MAX)
    .max(0) as u64;
    // Other platforms can update atime during this launcher's fingerprint reads.
    // Keep their pre-read freshness policy; consumers and identities stay checked.
    #[cfg(not(target_os = "linux"))]
    let used = c.last_used;
    #[cfg(not(target_os = "linux"))]
    let _ = (executable, fingerprint);
    let now = lease::now();
    Ok(used <= now && now.saturating_sub(used) >= min_age)
}

fn pinned(cfg: &Config, target: &Path, leases: &[PathBuf]) -> bool {
    cfg.pins
        .iter()
        .chain(leases)
        .any(|p| p.starts_with(target) || target.starts_with(p))
}

pub fn maintain(
    cfg: &Config,
    roots: &[(PathBuf, PathBuf)],
    phase: &str,
    dry_run: bool,
    force: bool,
) -> Result<Option<Receipt>> {
    maintain_for_admission(cfg, roots, phase, dry_run, force, 0)
}

pub fn maintain_for_admission(
    cfg: &Config,
    roots: &[(PathBuf, PathBuf)],
    phase: &str,
    dry_run: bool,
    force: bool,
    growth: u64,
) -> Result<Option<Receipt>> {
    maintain_using(
        cfg,
        roots,
        phase,
        dry_run,
        force,
        growth,
        &consumers::snapshot,
    )
}

type Probe<'a> = dyn Fn(&[PathBuf], bool) -> Result<consumers::Snapshot> + 'a;

pub(crate) fn maintain_using(
    cfg: &Config,
    roots: &[(PathBuf, PathBuf)],
    phase: &str,
    dry_run: bool,
    force: bool,
    growth: u64,
    probe: &Probe<'_>,
) -> Result<Option<Receipt>> {
    if roots.is_empty() {
        return Ok(None);
    }
    fs::create_dir_all(&cfg.state_dir)?;
    if let Some(parent) = cfg.maintenance_lock.parent() {
        fs::create_dir_all(parent)?;
    }
    let _maintenance = match Lock::acquire(&cfg.maintenance_lock, true) {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("buildfit: maintenance deferred: {error}");
            return Ok(None);
        }
    };
    let started = Instant::now();
    let free = available(&artifacts::existing_ancestor(&roots[0].0)?)?;
    let targets: Vec<PathBuf> = roots.iter().map(|x| x.0.clone()).collect();
    let stamp_path = cfg.state_dir.join(format!(
        "pool-{:x}.json",
        Sha256::digest(serde_json::to_vec(&targets)?)
    ));
    if !force
        && !dry_run
        && growth == 0
        && let Ok(data) = fs::read(&stamp_path)
        && let Ok(stamp) = serde_json::from_slice::<Stamp>(&data)
        && stamp.targets == targets
        && lease::now().saturating_sub(stamp.measured_at) < cfg.check_interval_seconds
        && free >= cfg.stop_below_gib.saturating_mul(GIB)
        && stamp.available_bytes.saturating_sub(free) < 20 * GIB
    {
        return Ok(None);
    }
    let cursor_path = stamp_path.with_extension("cursor.json");
    let cursor = fs::read(&cursor_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<usize>(&b).ok())
        .unwrap_or(0)
        % roots.len();
    let pool = artifacts::measure_from(cfg, roots, cursor)?;
    if !dry_run {
        atomic_json(&cursor_path, &((cursor + 1) % roots.len()))?;
    }
    // Inventory and removal have separate bounded time windows.
    let cleaning_started = Instant::now();
    let mut receipt = Receipt {
        time: lease::now(),
        phase: phase.into(),
        dry_run,
        pool_bytes_measured: pool.bytes,
        pool_inventory_complete: pool.complete,
        inventory: pool.inventory.clone(),
        quota_bytes: cfg.quota_gib.saturating_mul(GIB),
        quota_met: false,
        retired_targets: vec![],
        retired_units: vec![],
        available_before: free,
        available_after: free,
        removed_allocated_bytes: 0,
        removed: vec![],
        eligible: vec![],
        skips: pool.skips.clone(),
        errors: pool
            .inventory
            .iter()
            .filter(|i| !i.complete)
            .map(|i| {
                format!(
                    "incomplete inventory {} at {:?}: {} ({} visits, limit {})",
                    i.target.display(),
                    i.stopped_at,
                    i.error.as_deref().unwrap_or("unknown"),
                    i.visited,
                    i.limit
                )
            })
            .collect(),
        source_preserved: None,
        source_guards_before: vec![],
        source_guards_after: vec![],
        elapsed_ms: 0,
    };
    let quota = cfg.quota_gib.saturating_mul(GIB);
    let ceiling = quota.saturating_sub(growth);
    let goal = ((u128::from(quota) * u128::from(cfg.low_water_percent) / 100) as u64).min(ceiling);
    let need = if pool.bytes > ceiling {
        pool.bytes.saturating_sub(goal)
    } else {
        0
    }
    .max(cfg.reserve_gib.saturating_mul(GIB).saturating_sub(free));
    if need == 0 && !force {
        return finish(cfg, receipt, &stamp_path, targets, started);
    }
    retire_targets(
        cfg,
        &pool,
        &mut receipt,
        need,
        cleaning_started,
        probe,
        RetentionScope::WholeTargets,
    )?;
    if receipt.source_preserved == Some(false) {
        return finish(cfg, receipt, &stamp_path, targets, started);
    }
    let live_roots = match lease::maintenance_roots(&cfg.state_dir, receipt.phase == "preflight") {
        Ok(roots) => roots,
        Err(error) => {
            receipt.errors.push(format!("lease inspection: {error:#}"));
            return finish(cfg, receipt, &stamp_path, targets, started);
        }
    };
    let mut candidates = vec![];
    for c in pool.candidates.iter().cloned() {
        if !old_enough(&c, cfg.min_age_seconds, lease::now()) {
            skipped(&mut receipt, "recent output");
            continue;
        }
        if pinned(cfg, &c.target, &live_roots) {
            skipped(&mut receipt, "pinned or reserved output");
            continue;
        }
        candidates.push(c);
    }
    if candidates.is_empty() {
        retire_targets(
            cfg,
            &pool,
            &mut receipt,
            need,
            cleaning_started,
            probe,
            RetentionScope::IncrementalUnits,
        )?;
        return finish(cfg, receipt, &stamp_path, targets, started);
    }
    let before = match probe(&targets, cfg.privileged_probe) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            receipt
                .errors
                .push(format!("consumer inspection: {error:#}"));
            return finish(cfg, receipt, &stamp_path, targets, started);
        }
    };
    let mut groups: BTreeMap<PathBuf, Vec<Candidate>> = BTreeMap::new();
    for c in candidates {
        if before.protected(&c.target)
            || c.kind == ArtifactKind::Binary && before.protects_candidate(&c.target, &c.target)
        {
            skipped(&mut receipt, "current consumer or incomplete visibility");
        } else {
            groups.entry(c.target.clone()).or_default().push(c);
        }
    }
    if !before.incomplete.is_empty() {
        receipt.errors.extend(before.incomplete);
    }
    let cleaning = (|| -> Result<()> {
        for (target, candidates) in groups {
            let Ok(_admission) = Lock::acquire(&cfg.state_dir.join("admission.lock"), true) else {
                skipped(&mut receipt, "admission checkpoint busy");
                break;
            };
            if cleaning_started.elapsed().as_secs() >= cfg.max_cleanup_seconds {
                skipped(&mut receipt, "maintenance time budget");
                break;
            }
            let source = candidates[0].source.clone();
            let guard = match SourceGuard::capture(&source, &target) {
                Ok(g) => g,
                Err(e) => {
                    skipped(&mut receipt, &format!("source reconstruction guard: {e}"));
                    continue;
                }
            };
            let inventory = pool
                .inventories
                .iter()
                .find(|inventory| {
                    inventory.diagnostic.target == target && inventory.diagnostic.complete
                })
                .ok_or_else(|| anyhow::anyhow!("complete candidate inventory unavailable"))?;
            let lock_entries = retention::cargo_locks(inventory)?;
            if candidates.iter().any(|c| {
                !lock_entries
                    .iter()
                    .any(|entry| entry.path == c.profile.join(".cargo-lock"))
            }) {
                skipped(&mut receipt, "missing Cargo lock identity");
                continue;
            }
            let locks: Result<Vec<_>> = lock_entries
                .iter()
                .map(|entry| Lock::acquire(&entry.path, false))
                .collect();
            let Ok(locks) = locks else {
                skipped(&mut receipt, "Cargo locks busy or unsupported");
                continue;
            };
            let check_coordination = || -> Result<()> {
                for (entry, lock) in lock_entries.iter().zip(&locks) {
                    let current = crate::platform::file_info(&entry.path)?;
                    if !lock.matches(&entry.info)?
                        || current.reparse
                        || !current.regular
                        || current.device != entry.info.device
                        || current.inode != entry.info.inode
                        || current.links != entry.info.links
                    {
                        bail!("Cargo lock identity changed");
                    }
                }
                if let Some(generation) = pool.owned_generations.get(&target) {
                    let owner = retention::ownership(cfg, &target, &source)?;
                    if owner.use_generation != *generation {
                        bail!("target used since inventory");
                    }
                }
                Ok(())
            };
            check_coordination()?;
            if guard != SourceGuard::capture(&source, &target)? {
                skipped(&mut receipt, "source changed while acquiring locks");
                continue;
            }
            let refreshed = probe(&targets, cfg.privileged_probe)?;
            if refreshed.protected(&target)
                || pinned(
                    cfg,
                    &target,
                    &lease::maintenance_roots(&cfg.state_dir, receipt.phase == "preflight")?,
                )
            {
                skipped(&mut receipt, "consumer appeared after locks");
                continue;
            }
            receipt.source_guards_before.push(guard.clone());
            for c in candidates {
                check_coordination()?;
                if cleaning_started.elapsed().as_secs() >= cfg.max_cleanup_seconds {
                    skipped(&mut receipt, "maintenance time budget");
                    break;
                }
                if receipt.removed_allocated_bytes >= need && !dry_run {
                    break;
                }
                if receipt
                    .removed_allocated_bytes
                    .saturating_add(c.identity.allocated)
                    > cfg.max_remove_gib.saturating_mul(GIB)
                {
                    skipped(&mut receipt, "removal byte budget");
                    continue;
                }
                let fresh = probe(std::slice::from_ref(&target), cfg.privileged_probe)?;
                if fresh.protected(&target)
                    || pinned(
                        cfg,
                        &target,
                        &lease::maintenance_roots(&cfg.state_dir, receipt.phase == "preflight")?,
                    )
                {
                    skipped(&mut receipt, "consumer appeared before deletion");
                    break;
                }
                if fresh.protects_candidate(&target, &c.path)
                    || c.kind == ArtifactKind::Binary && fresh.protects_candidate(&target, &target)
                {
                    skipped(&mut receipt, "candidate has a current consumer");
                    continue;
                }
                if !cfg.permitted(&c.path)
                    || c.path.canonicalize().ok().as_ref() != Some(&c.path)
                    || Identity::read(&c.path).ok().as_ref() != Some(&c.identity)
                    || !fingerprint_same(&c)
                {
                    skipped(&mut receipt, "output identity changed");
                    continue;
                }
                if !candidate_still_old(&c, cfg.min_age_seconds)? {
                    skipped(&mut receipt, "recent output before deletion");
                    continue;
                }
                check_coordination()?;
                receipt.eligible.push(c.path.clone());
                if !dry_run {
                    if guard != SourceGuard::capture(&source, &target)? {
                        skipped(&mut receipt, "source changed before deletion");
                        break;
                    }
                    check_coordination()?;
                    if cleaning_started.elapsed().as_secs() >= cfg.max_cleanup_seconds {
                        skipped(&mut receipt, "maintenance time budget");
                        break;
                    }
                    if !candidate_still_old(&c, cfg.min_age_seconds)? {
                        skipped(&mut receipt, "recent output before deletion");
                        continue;
                    }
                    #[cfg(target_os = "linux")]
                    let removed = inventory
                        .entries
                        .iter()
                        .find(|entry| entry.path == c.path)
                        .ok_or_else(|| anyhow::anyhow!("candidate absent from inventory"))
                        .and_then(|entry| retention::unlink(inventory, entry, 1));
                    #[cfg(not(target_os = "linux"))]
                    let removed = unlink_verified(&c);
                    match removed {
                        Ok(()) => {
                            receipt.removed_allocated_bytes += c.identity.allocated;
                            receipt.removed.push(c);
                        }
                        Err(e) if crate::platform::busy_error(&e) => {
                            skipped(&mut receipt, "Windows file consumer or access restriction")
                        }
                        Err(e) => receipt.errors.push(e.to_string()),
                    }
                }
            }
            let after = SourceGuard::capture(&source, &target)?;
            let unchanged = guard == after;
            receipt.source_guards_after.push(after);
            receipt.source_preserved = Some(receipt.source_preserved.unwrap_or(true) && unchanged);
            if !unchanged {
                receipt.errors.push(
                    "source changed during guarded maintenance; investigate concurrent edits"
                        .into(),
                );
                break;
            }
        }
        Ok(())
    })();
    if let Err(error) = cleaning {
        receipt
            .errors
            .push(format!("maintenance stopped safely: {error:#}"));
    }
    if receipt.source_preserved != Some(false) && receipt.errors.is_empty() {
        retire_targets(
            cfg,
            &pool,
            &mut receipt,
            need,
            cleaning_started,
            probe,
            RetentionScope::IncrementalUnits,
        )?;
    }
    finish(cfg, receipt, &stamp_path, targets, started)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RetentionScope {
    WholeTargets,
    IncrementalUnits,
}

fn retire_targets(
    cfg: &Config,
    pool: &artifacts::Pool,
    receipt: &mut Receipt,
    need: u64,
    started: Instant,
    probe: &Probe<'_>,
    scope: RetentionScope,
) -> Result<()> {
    let mut candidates = vec![];
    let mut units = vec![];
    if scope == RetentionScope::IncrementalUnits
        && cfg!(target_os = "linux")
        && need > 0
        && (receipt.dry_run || receipt.removed_allocated_bytes < need)
    {
        for inventory in pool.inventories.iter().filter(|inventory| {
            inventory.diagnostic.complete
                && pool
                    .owned_generations
                    .contains_key(&inventory.diagnostic.target)
        }) {
            let selection = crate::incremental::candidates(inventory, cfg.min_age_seconds);
            for (reason, count) in selection.skips {
                *receipt.skips.entry(reason).or_default() += count;
            }
            for unit in selection.units {
                units.push(unit);
            }
        }
    }
    for unit in &units {
        let target = &unit.inventory.diagnostic.target;
        let source = pool
            .sources
            .get(target)
            .ok_or_else(|| anyhow::anyhow!("unit source unavailable"))?;
        candidates.push((
            unit.last_used_ns,
            target,
            source,
            &unit.inventory,
            pool.owned_generations[target],
            Some(unit),
        ));
    }
    for inventory in pool
        .inventories
        .iter()
        .filter(|i| i.diagnostic.complete && scope == RetentionScope::WholeTargets)
    {
        let target = &inventory.diagnostic.target;
        let source = pool
            .sources
            .get(target)
            .ok_or_else(|| anyhow::anyhow!("target source unavailable"))?;
        if [&cfg.state_dir, &cfg.receipt_dir, &cfg.maintenance_lock]
            .iter()
            .any(|p| p.starts_with(target))
        {
            skipped(receipt, "target contains Buildfit coordination state");
            continue;
        }
        if pool
            .sources
            .values()
            .any(|source| source.starts_with(target))
        {
            skipped(receipt, "target contains another source workspace");
            continue;
        }
        let Ok(owner) = retention::ownership(cfg, target, source) else {
            skipped(receipt, "whole-target ownership unavailable");
            continue;
        };
        if pool.owned_generations.contains_key(target)
            || retention::recent(&owner, inventory, cfg.min_age_seconds)
        {
            skipped(receipt, "recent target");
            continue;
        }
        if !cfg!(target_os = "linux") {
            skipped(
                receipt,
                "whole-target retirement not qualified on this platform",
            );
            continue;
        }
        if retention::reclaimable(inventory) > 0 {
            candidates.push((
                owner.last_used_ns.max(inventory.last_used_ns()),
                target,
                source,
                inventory,
                owner.use_generation,
                None,
            ));
        }
    }
    candidates.sort_by_key(|(used, target, _, _, _, unit)| {
        (*used, (*target).clone(), unit.map(|unit| unit.path.clone()))
    });
    for (_, target, source, inventory, use_generation, unit) in candidates {
        if !receipt.dry_run && receipt.removed_allocated_bytes >= need {
            break;
        }
        if started.elapsed().as_secs() >= cfg.max_cleanup_seconds {
            skipped(receipt, "maintenance time budget");
            break;
        }
        let result = (|| -> Result<()> {
            let _admission = Lock::acquire(&cfg.state_dir.join("admission.lock"), true)?;
            let protected = || -> Result<bool> {
                if pinned(
                    cfg,
                    target,
                    &lease::maintenance_roots(&cfg.state_dir, receipt.phase == "preflight")?,
                ) {
                    return Ok(true);
                }
                let snapshot = probe(std::slice::from_ref(target), cfg.privileged_probe)?;
                if !snapshot.incomplete.is_empty() {
                    bail!(
                        "incomplete target consumer visibility: {}",
                        snapshot.incomplete.join("; ")
                    );
                }
                Ok(snapshot.protects_candidate(target, target))
            };
            if protected()? {
                skipped(receipt, "target consumer, pin or live lease");
                return Ok(());
            }
            let owner = retention::ownership(cfg, target, source)?;
            if owner.use_generation != use_generation {
                skipped(receipt, "target used since inventory");
                return Ok(());
            }
            retention::validate_manifest(inventory)?;
            let guard = SourceGuard::capture(source, target)?;
            let mut lock_entries = retention::cargo_locks(inventory)?;
            if let Some(unit) = unit {
                lock_entries.extend(&unit.locks);
                lock_entries.sort_by_key(|entry| entry.path.clone());
                lock_entries.dedup_by(|left, right| left.path == right.path);
            }
            let locks: Result<Vec<_>> = lock_entries
                .iter()
                .map(|entry| Lock::acquire(&entry.path, false))
                .collect();
            let locks = locks?;
            let check_locks = || -> Result<()> {
                for (entry, lock) in lock_entries.iter().zip(&locks) {
                    let current = crate::platform::file_info(&entry.path)?;
                    if !lock.matches(&entry.info)?
                        || current.reparse
                        || !current.regular
                        || current.device != entry.info.device
                        || current.inode != entry.info.inode
                        || current.links != entry.info.links
                    {
                        bail!("Cargo lock identity changed");
                    }
                }
                Ok(())
            };
            check_locks()?;
            if guard != SourceGuard::capture(source, target)? {
                bail!("source changed while acquiring target locks");
            }
            let owner = retention::ownership(cfg, target, source)?;
            if owner.use_generation != use_generation {
                skipped(receipt, "target used since inventory");
                return Ok(());
            }
            if protected()? {
                skipped(receipt, "target consumer appeared after locks");
                return Ok(());
            }
            if let Some(unit) = unit {
                crate::incremental::validate(unit, cfg.min_age_seconds)?;
            }
            receipt
                .eligible
                .push(unit.map_or_else(|| target.clone(), |unit| unit.path.clone()));
            if !receipt.dry_run {
                receipt.source_guards_before.push(guard.clone());
                let removal = retention::retire(
                    inventory,
                    source,
                    started + std::time::Duration::from_secs(cfg.max_cleanup_seconds),
                    cfg.max_remove_gib
                        .saturating_mul(GIB)
                        .saturating_sub(receipt.removed_allocated_bytes),
                    || {
                        check_locks()?;
                        let owner = retention::ownership(cfg, target, source)?;
                        if owner.use_generation != use_generation {
                            bail!("target used during retirement");
                        }
                        let busy = protected()?;
                        if guard != SourceGuard::capture(source, target)? {
                            bail!("source changed before target entry removal");
                        }
                        Ok(busy)
                    },
                );
                receipt.removed_allocated_bytes = receipt
                    .removed_allocated_bytes
                    .saturating_add(removal.allocated_bytes);
                if let Some(error) = &removal.error {
                    skipped(receipt, error);
                }
                if let Some(unit) = unit {
                    receipt.retired_units.push(RetiredUnit {
                        target: target.clone(),
                        path: unit.path.clone(),
                        removal,
                    });
                } else {
                    receipt.retired_targets.push(RetiredTarget {
                        target: target.clone(),
                        removal,
                    });
                }
                let after = match SourceGuard::capture(source, target) {
                    Ok(after) => after,
                    Err(error) => {
                        receipt.source_preserved = Some(false);
                        return Err(error.context("source verification after retirement failed"));
                    }
                };
                let unchanged = guard == after;
                receipt.source_guards_after.push(after);
                receipt.source_preserved =
                    Some(receipt.source_preserved.unwrap_or(true) && unchanged);
                if !unchanged {
                    bail!("source changed during target retirement");
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            if receipt.source_preserved == Some(false) {
                receipt.errors.push(format!(
                    "maintenance stopped after source guard failure: {error:#}"
                ));
                break;
            }
            skipped(receipt, &format!("target retained: {error:#}"));
        }
    }
    Ok(())
}

fn finish(
    cfg: &Config,
    mut receipt: Receipt,
    stamp_path: &Path,
    targets: Vec<PathBuf>,
    started: Instant,
) -> Result<Option<Receipt>> {
    receipt.available_after = available(&artifacts::existing_ancestor(&targets[0])?)?;
    receipt.quota_met = receipt.pool_inventory_complete
        && receipt.errors.is_empty()
        && receipt.source_preserved != Some(false)
        && receipt
            .pool_bytes_measured
            .saturating_sub(receipt.removed_allocated_bytes)
            <= receipt.quota_bytes;
    receipt.elapsed_ms = started.elapsed().as_millis();
    // Observation never changes the maintenance throttle. Only actual measurements/removals count.
    if !receipt.dry_run
        && receipt.errors.is_empty()
        && receipt.pool_inventory_complete
        && receipt.quota_met
        && !receipt.skips.contains_key("maintenance time budget")
        && !receipt.skips.contains_key("removal byte budget")
    {
        let stamp = Stamp {
            measured_at: lease::now(),
            targets,
            actual_pool_bytes: receipt
                .pool_bytes_measured
                .saturating_sub(receipt.removed_allocated_bytes),
            available_bytes: receipt.available_after,
        };
        atomic_json(stamp_path, &stamp)?;
    }
    fs::create_dir_all(&cfg.receipt_dir)?;
    let path = cfg.receipt_dir.join(format!(
        "{}-{}-{}-{}.json",
        receipt.time,
        std::process::id(),
        receipt.phase,
        started.elapsed().as_nanos()
    ));
    atomic_json(&path, &receipt)?;
    if receipt.removed_allocated_bytes > 0 {
        eprintln!(
            "buildfit: freed {:.2} GiB; {:.2} GiB available; receipt {}",
            receipt.removed_allocated_bytes as f64 / GIB as f64,
            receipt.available_after as f64 / GIB as f64,
            path.display()
        );
    }
    if !receipt.quota_met {
        eprintln!(
            "buildfit: output quota not met or not verifiable; protected outputs retained; receipt {}",
            path.display()
        );
    }
    if !receipt.errors.is_empty() {
        eprintln!(
            "buildfit: protected outputs retained; {} inspection issue(s); receipt {}",
            receipt.errors.len(),
            path.display()
        );
    }
    Ok(Some(receipt))
}

pub(crate) fn atomic_json(path: &Path, value: &impl Serialize) -> Result<()> {
    use std::io::Write;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let temp = path.with_extension(format!("{}-{nonce}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)?;
    let persisted = (|| -> Result<()> {
        file.write_all(&serde_json::to_vec_pretty(value)?)?;
        file.sync_all()?;
        crate::platform::replace_file(&temp, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if persisted.is_err() {
        let _ = fs::remove_file(&temp);
    }
    persisted
}

#[cfg(all(unix, any(test, not(target_os = "linux"))))]
pub fn unlink_verified(c: &Candidate) -> Result<()> {
    use std::{
        ffi::CString,
        fs::File,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
    };
    if c.identity.links != 1 {
        bail!("hard-linked output retained");
    }
    let parent = c.path.parent().context("output has no parent")?;
    // Open each component without following symlinks. Unlink only the final verified name.
    let mut dir = File::open("/")?;
    for component in parent.components() {
        let std::path::Component::Normal(name) = component else {
            continue;
        };
        let name = CString::new(name.as_bytes())?;
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        dir = unsafe { File::from_raw_fd(fd) };
    }
    let leaf = CString::new(c.path.file_name().context("output has no name")?.as_bytes())?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata()?;
    if u128::from(m.ino()) != c.identity.inode
        || m.dev() != c.identity.device
        || m.len() != c.identity.size
        || m.mtime() != c.identity.mtime
        || m.mtime_nsec() != c.identity.mtime_ns
        || m.nlink() != 1
        || Identity::read(&c.path)? != c.identity
    {
        bail!("output changed before unlink");
    }
    if unsafe { libc::unlinkat(dir.as_raw_fd(), leaf.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(windows)]
pub use crate::windows::file::{available, unlink_verified};
