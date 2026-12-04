//! Cold incremental units are evictable caches, not superseded build identities.
//! The caller supplies target ownership and holds consumer, source and lock guards.
use crate::{
    inventory::{Entry, Inventory},
    platform::FileInfo,
    retention,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

#[derive(Debug)]
pub struct Unit {
    pub path: PathBuf,
    pub last_used_ns: u128,
    pub inventory: Inventory,
    pub locks: Vec<Entry>,
}

#[derive(Debug, Default)]
pub struct Selection {
    pub units: Vec<Unit>,
    pub skips: BTreeMap<String, usize>,
}

fn radix36(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
}

fn session_id(name: &str) -> Option<(&str, &str)> {
    let mut parts = name.strip_prefix("s-")?.split('-');
    let timestamp = parts.next()?;
    let random = parts.next()?;
    (parts.next().is_none() && radix36(timestamp, 10) && radix36(random, 7))
        .then_some((timestamp, random))
}

/// Recognize the existing rustc session lock without treating arbitrary locks as cache files.
pub(crate) fn session_lock(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".lock"))
        .and_then(session_id)
        .is_some()
}

fn session(name: &str) -> Option<(String, u128)> {
    let (prefix, hash) = name.rsplit_once('-')?;
    let (timestamp, _) = session_id(prefix)?;
    if !radix36(hash, 25) {
        return None;
    }
    let micros = u64::from_str_radix(timestamp, 36).ok()?;
    Some((format!("{prefix}.lock"), u128::from(micros) * 1_000))
}

fn payload(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    [
        "dep-graph.bin",
        "query-cache.bin",
        "work-products.bin",
        "metadata.rmeta",
    ]
    .contains(&name)
        || name
            .strip_suffix(".o")
            .is_some_and(|stem| radix36(stem, 25))
}

fn unit_path(target: &Path, path: &Path) -> Option<PathBuf> {
    let parts: Vec<_> = path.strip_prefix(target).ok()?.components().collect();
    let index = parts.iter().position(|c| c.as_os_str() == "incremental")?;
    if !(index == 1 || index == 2) {
        return None;
    }
    let unit = parts.get(index + 1)?.as_os_str().to_str()?;
    let (name, stable_id) = unit.rsplit_once('-')?;
    if name.is_empty()
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        || !radix36(stable_id, 13)
    {
        return None;
    }
    let mut root = target.to_path_buf();
    for component in parts.iter().take(index + 2) {
        root.push(component.as_os_str());
    }
    Some(root)
}

fn modified_ns(info: &FileInfo) -> Option<u128> {
    let secs = u128::try_from(info.mtime).ok()?;
    let nanos = u128::try_from(info.mtime_ns).ok()?;
    if nanos >= 1_000_000_000 {
        return None;
    }
    Some(secs * 1_000_000_000 + nanos)
}

/// Select complete, cold units. The caller must recheck guards and lock every session.
/// Unknown layouts, external hard links and working sessions grant no deletion authority.
pub fn candidates(inventory: &Inventory, min_age: u64) -> Selection {
    select(
        inventory,
        min_age,
        u128::from(crate::lease::now()) * 1_000_000_000,
    )
}

/// Recheck the unit snapshot after taking every session lock and before the first unlink.
/// The caller holds those locks throughout retirement. This check precedes our own changes.
pub fn validate(unit: &Unit, min_age: u64) -> anyhow::Result<()> {
    let now_ns = u128::from(crate::lease::now()) * 1_000_000_000;
    if unit.last_used_ns > now_ns
        || now_ns - unit.last_used_ns < u128::from(min_age) * 1_000_000_000
    {
        anyhow::bail!("recent incremental unit");
    }
    for entry in unit
        .inventory
        .entries
        .iter()
        .filter(|e| e.path.starts_with(&unit.path))
    {
        let mut observed = crate::platform::file_info(&entry.path)?;
        let expected = &entry.info;
        // Directory scans can update access time; directory modification time protects the roster.
        if expected.directory {
            observed.atime = expected.atime;
        }
        if observed != *expected {
            anyhow::bail!(
                "incremental unit changed since inventory: {}",
                entry.path.display()
            );
        }
    }
    Ok(())
}

fn select(inventory: &Inventory, min_age: u64, now_ns: u128) -> Selection {
    let mut result = Selection::default();
    if !inventory.diagnostic.complete {
        result
            .skips
            .insert("incomplete incremental inventory".into(), 1);
        return result;
    }
    let cargo_locks = match retention::cargo_locks(inventory) {
        Ok(locks) => locks,
        Err(_) => {
            result.skips.insert("missing Cargo lock identity".into(), 1);
            return result;
        }
    };
    let mut groups = BTreeMap::<PathBuf, Vec<Entry>>::new();
    for entry in &inventory.entries {
        if let Some(path) = unit_path(&inventory.diagnostic.target, &entry.path) {
            groups.entry(path).or_default().push(entry.clone());
        }
    }
    for (path, entries) in groups {
        match qualify(inventory, &cargo_locks, path, entries, min_age, now_ns) {
            Ok(unit) => result.units.push(unit),
            Err(reason) => *result.skips.entry(reason.into()).or_default() += 1,
        }
    }
    result.units.sort_by(|a, b| {
        a.last_used_ns
            .cmp(&b.last_used_ns)
            .then_with(|| a.path.cmp(&b.path))
    });
    result
}

fn qualify(
    full: &Inventory,
    cargo_locks: &[&Entry],
    path: PathBuf,
    entries: Vec<Entry>,
    min_age: u64,
    now_ns: u128,
) -> Result<Unit, &'static str> {
    let root = entries
        .iter()
        .find(|e| e.path == path)
        .ok_or("missing incremental unit directory")?;
    if !root.info.directory || root.info.reparse {
        return Err("invalid incremental unit directory");
    }
    let mut sessions = BTreeMap::new();
    let mut locks = Vec::new();
    let mut last_used_ns = 0;
    for entry in &entries {
        let info = &entry.info;
        if info.reparse || !(info.regular || info.directory) {
            return Err("special incremental content");
        }
        let modified = modified_ns(info).ok_or("invalid incremental timestamp")?;
        last_used_ns = last_used_ns.max(modified);
        if info.regular {
            let accessed =
                u128::try_from(info.atime).map_err(|_| "invalid incremental timestamp")?;
            last_used_ns = last_used_ns.max(accessed * 1_000_000_000);
        }
        if entry.path == path {
            continue;
        }
        if entry.path.parent() == Some(path.as_path()) {
            let name = entry
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("unknown incremental layout")?;
            if info.directory {
                let (lock, timestamp) =
                    session(name).ok_or("working or unknown incremental session")?;
                last_used_ns = last_used_ns.max(timestamp);
                sessions.insert(entry.path.clone(), lock);
            } else if session_lock(&entry.path) && info.links == 1 {
                let stem = name
                    .strip_suffix(".lock")
                    .ok_or("invalid incremental lock")?;
                let (timestamp, _) = session_id(stem).ok_or("invalid incremental lock")?;
                let micros = u64::from_str_radix(timestamp, 36)
                    .map_err(|_| "invalid incremental timestamp")?;
                last_used_ns = last_used_ns.max(u128::from(micros) * 1_000);
                locks.push(entry.clone());
            } else {
                return Err("unknown or linked incremental lock");
            }
        }
    }
    if sessions.is_empty() {
        return Err("empty incremental coordination shell");
    }
    let unique_session_locks: BTreeSet<_> = sessions.values().collect();
    if unique_session_locks.len() != sessions.len() {
        return Err("ambiguous incremental session lock");
    }
    let lock_names: BTreeSet<_> = locks.iter().filter_map(|e| e.path.file_name()).collect();
    if sessions
        .values()
        .any(|name| !lock_names.contains(std::ffi::OsStr::new(name)))
    {
        return Err("missing incremental session lock");
    }
    for entry in &entries {
        if entry.path != path
            && entry.path.parent() != Some(path.as_path())
            && (!entry.info.regular
                || !entry
                    .path
                    .parent()
                    .is_some_and(|parent| sessions.contains_key(parent))
                || !payload(&entry.path))
        {
            return Err("unknown incremental payload");
        }
    }
    if last_used_ns > now_ns || now_ns - last_used_ns < u128::from(min_age) * 1_000_000_000 {
        return Err("recent incremental unit");
    }
    let mut scoped = Inventory {
        diagnostic: full.diagnostic.clone(),
        entries,
        directories: BTreeMap::new(),
        mount_id: full.mount_id,
    };
    // Check closure before adding the target's independent Cargo lock identities.
    retention::validate_manifest(&scoped)
        .map_err(|_| "incremental ownership closure unavailable")?;
    if !scoped
        .entries
        .iter()
        .any(|e| e.info.regular && !session_lock(&e.path))
    {
        return Err("empty incremental coordination shell");
    }
    for lock in cargo_locks {
        scoped.entries.push((*lock).clone());
    }
    for entry in &scoped.entries {
        for ancestor in entry.path.ancestors() {
            if !ancestor.starts_with(&full.diagnostic.target) {
                break;
            }
            if let Some(info) = full.directories.get(ancestor) {
                scoped
                    .directories
                    .insert(ancestor.to_path_buf(), info.clone());
            }
        }
    }
    scoped.diagnostic.allocated_bytes = retention::reclaimable(&scoped);
    Ok(Unit {
        path,
        last_used_ns,
        inventory: scoped,
        locks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Inventory {
        let root = PathBuf::from("/fixture/target");
        let unit = root.join("debug/incremental/example-0000000000001");
        let session = unit.join("s-0000000001-0000001-0000000000000000000000001");
        let paths = [
            (root.clone(), true),
            (root.join("debug"), true),
            (root.join("debug/.cargo-lock"), false),
            (root.join("debug/incremental"), true),
            (unit.clone(), true),
            (session.clone(), true),
            (session.join("work-products.bin"), false),
            (unit.join("s-0000000001-0000001.lock"), false),
        ];
        let entries: Vec<_> = paths
            .into_iter()
            .enumerate()
            .map(|(index, (path, directory))| Entry {
                path,
                info: FileInfo {
                    device: 1,
                    inode: index as u128 + 1,
                    size: 4096,
                    allocated: 4096,
                    mtime: 1,
                    mtime_ns: 0,
                    atime: 1,
                    links: 1,
                    regular: !directory,
                    directory,
                    reparse: false,
                },
            })
            .collect();
        Inventory {
            diagnostic: crate::inventory::Diagnostic {
                target: root,
                complete: true,
                visited: entries.len(),
                limit: 1000,
                stopped_at: None,
                error: None,
                allocated_bytes: 32768,
            },
            directories: entries
                .iter()
                .filter(|e| e.info.directory)
                .map(|e| (e.path.clone(), e.info.clone()))
                .collect(),
            entries,
            mount_id: Some(1),
        }
    }

    fn selected(inventory: &Inventory) -> Selection {
        select(inventory, 3600, 10_000_000_000_000)
    }

    #[test]
    fn selects_cold_unit_and_keeps_target_ancestor_identity() {
        let selection = selected(&fixture());
        assert!(selection.skips.is_empty());
        assert_eq!(selection.units.len(), 1);
        let unit = &selection.units[0];
        assert_eq!(unit.locks.len(), 1);
        assert_eq!(unit.last_used_ns, 1_000_000_000);
        assert!(
            unit.inventory
                .directories
                .contains_key(&unit.inventory.diagnostic.target)
        );
        assert!(retention::cargo_locks(&unit.inventory).is_ok());
    }

    #[test]
    fn excludes_recent_future_working_unknown_and_missing_locks() {
        for mode in 0..6 {
            let mut inventory = fixture();
            match mode {
                0 => inventory.entries[6].info.atime = 9999,
                1 => inventory.entries[5].info.mtime = 11_000,
                2 => inventory.entries[5]
                    .path
                    .set_file_name("s-0000000001-0000001-working"),
                3 => inventory.entries[7].path.set_file_name("unknown.lock"),
                4 => {
                    inventory.entries.pop();
                }
                _ => inventory.diagnostic.complete = false,
            }
            let selection = selected(&inventory);
            assert!(selection.units.is_empty(), "mode {mode}");
            assert!(!selection.skips.is_empty());
        }
    }

    #[test]
    fn keeps_session_timestamp_newer_than_file_metadata() {
        let mut inventory = fixture();
        let micros = 10_000_000_000u64;
        let mut digits = String::new();
        let mut value = micros;
        while value > 0 {
            let digit = (value % 36) as u8;
            digits.insert(
                0,
                char::from(if digit < 10 {
                    b'0' + digit
                } else {
                    b'a' + digit - 10
                }),
            );
            value /= 36;
        }
        let timestamp = format!("{digits:0>10}");
        let old = inventory.entries[5].path.clone();
        let replacement =
            old.with_file_name(format!("s-{timestamp}-0000001-0000000000000000000000001"));
        inventory.entries[5].path = replacement.clone();
        inventory.entries[6].path = replacement.join("work-products.bin");
        inventory.entries[7]
            .path
            .set_file_name(format!("s-{timestamp}-0000001.lock"));
        assert!(selected(&inventory).units.is_empty());
    }

    #[test]
    fn accepts_closed_internal_aliases_but_rejects_external_aliases() {
        let mut inventory = fixture();
        let mut alias = inventory.entries[6].clone();
        inventory.entries[6].info.links = 2;
        alias.info.links = 2;
        alias.path.set_file_name("0000000000000000000000001.o");
        inventory.entries.push(alias);
        assert_eq!(selected(&inventory).units.len(), 1);
        inventory.entries.pop();
        assert!(selected(&inventory).units.is_empty());
    }

    #[test]
    fn locks_are_exact_and_linked_lock_or_symlink_is_retained() {
        assert!(session_lock(Path::new("s-0000000001-0000001.lock")));
        for name in ["config.lock", "s-1-1.lock", "s-0000000001-0000001.lock.tmp"] {
            assert!(!session_lock(Path::new(name)));
        }
        let mut inventory = fixture();
        inventory.entries[7].info.links = 2;
        assert!(selected(&inventory).units.is_empty());
        inventory.entries[7].info.links = 1;
        inventory.entries[6].info.reparse = true;
        assert!(selected(&inventory).units.is_empty());
    }

    #[test]
    fn rejects_unknown_payload_and_ambiguous_session_roster() {
        let mut inventory = fixture();
        inventory.entries[6].path.set_file_name("user-data.sqlite");
        assert!(selected(&inventory).units.is_empty());
        let mut inventory = fixture();
        let mut duplicate = inventory.entries[5].clone();
        duplicate
            .path
            .set_file_name("s-0000000001-0000001-0000000000000000000000002");
        duplicate.info.inode += 100;
        inventory.entries.push(duplicate);
        assert!(selected(&inventory).units.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn partially_evicted_real_incremental_cache_rebuilds() {
        use std::{
            fs,
            process::Command,
            time::{Duration, Instant, SystemTime, UNIX_EPOCH},
        };
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let root = std::env::temp_dir().join(format!(
            "buildfit-partial-incremental-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let fixture = Fixture(root.canonicalize().unwrap());
        fs::create_dir(fixture.0.join("src")).unwrap();
        fs::write(
            fixture.0.join("Cargo.toml"),
            "[package]\nname='incremental-recovery'\nversion='0.1.0'\nedition='2024'\n",
        )
        .unwrap();
        fs::write(
            fixture.0.join("src/main.rs"),
            "fn main(){assert_eq!(answer(),42)} fn answer()->u32{42}\n",
        )
        .unwrap();
        let cargo = std::env::var_os("CARGO").unwrap();
        let target = fixture.0.join("target");
        let build = || {
            let output = Command::new(&cargo)
                .current_dir(&fixture.0)
                .env("CARGO_INCREMENTAL", "1")
                .env("CARGO_TARGET_DIR", &target)
                .args(["build", "--offline"])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        build();
        std::thread::sleep(Duration::from_millis(1100));
        let inventory = Inventory::scan(&target, 10_000, Instant::now() + Duration::from_secs(10));
        let selection = candidates(&inventory, 0);
        assert_eq!(selection.units.len(), 1, "{:?}", selection.skips);
        let unit = &selection.units[0];
        let locks: Vec<_> = unit
            .locks
            .iter()
            .map(|entry| {
                let lock = crate::locks::Lock::acquire(&entry.path, false).unwrap();
                assert!(lock.matches(&entry.info).unwrap());
                lock
            })
            .collect();
        validate(unit, 0).unwrap();
        let mut payload: Vec<_> = unit
            .inventory
            .entries
            .iter()
            .filter(|e| e.info.regular && !retention::coordination(&e.path))
            .collect();
        // Incremental payloads are retired in path order, and rustc chooses object names.
        payload.sort_by(|a, b| a.path.cmp(&b.path));
        let budget = payload
            .iter()
            .find(|e| e.info.allocated > 0)
            .map(|e| e.info.allocated)
            .unwrap();
        let removed = retention::retire(
            &unit.inventory,
            &fixture.0,
            Instant::now() + Duration::from_secs(10),
            budget,
            || Ok(false),
        );
        assert_eq!(removed.allocated_bytes, budget, "{removed:?}");
        assert_eq!(removed.error.as_deref(), Some("removal byte budget"));
        assert!(payload.iter().any(|e| e.path.exists()));
        assert!(unit.locks.iter().all(|e| e.path.exists()));
        drop(locks);
        fs::write(
            fixture.0.join("src/main.rs"),
            "fn main(){assert_eq!(answer(),43)} fn answer()->u32{43}\n",
        )
        .unwrap();
        build();
        assert!(
            Command::new(target.join("debug/incremental-recovery"))
                .status()
                .unwrap()
                .success()
        );
    }
}
