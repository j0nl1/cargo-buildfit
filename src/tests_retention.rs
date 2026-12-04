use super::*;
use crate::inventory::Inventory;
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}
fn scan(target: &Path) -> Inventory {
    Inventory::scan(target, 100, deadline())
}
fn quiet(_: &[PathBuf], _: bool) -> anyhow::Result<consumers::Snapshot> {
    Ok(consumers::Snapshot {
        precise_process_paths: true,
        ..Default::default()
    })
}
fn repo(path: &Path) {
    fs::create_dir_all(path.join("src")).unwrap();
    fs::write(
        path.join("Cargo.toml"),
        "[package]\nname='fixture'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::write(path.join("Cargo.lock"), "version = 4\n").unwrap();
    fs::write(path.join(".gitignore"), "/target/\n").unwrap();
    fs::write(path.join("src/lib.rs"), "pub fn answer()->u8 { 42 }\n").unwrap();
    for args in [
        vec!["init", "--quiet"],
        vec!["add", "."],
        vec![
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "user.name=fixture",
            "commit",
            "--quiet",
            "-m",
            "test: initialize fixture",
        ],
    ] {
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(path)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
}
fn target(cfg: &Config, source: &Path, used: u64) -> PathBuf {
    let path = source.join("target");
    retention::prepare(cfg, &path, source).unwrap();
    fs::create_dir_all(path.join("debug/incremental")).unwrap();
    fs::write(path.join("debug/.cargo-lock"), "").unwrap();
    fs::write(path.join("debug/libfixture.rlib"), [7u8; 4096]).unwrap();
    fs::write(path.join("debug/incremental/object.o"), [8u8; 4096]).unwrap();
    fs::write(path.join("debug/app"), [9u8; 4096]).unwrap();
    for entry in scan(&path)
        .entries
        .iter()
        .filter(|e| e.info.regular && !retention::coordination(&e.path))
    {
        fs::File::open(&entry.path)
            .unwrap()
            .set_times(
                fs::FileTimes::new()
                    .set_accessed(UNIX_EPOCH + Duration::from_secs(used))
                    .set_modified(UNIX_EPOCH + Duration::from_secs(used)),
            )
            .unwrap();
    }
    for entry in fs::read_dir(cfg.state_dir.join("owned-targets")).unwrap() {
        let record = entry.unwrap().path();
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
        if value["target"] == path.to_string_lossy().as_ref() {
            value["last_used"] = serde_json::json!(used);
            value["last_used_ns"] = serde_json::json!(u128::from(used) * 1_000_000_000);
            fs::write(record, serde_json::to_vec(&value).unwrap()).unwrap();
        }
    }
    path
}
fn fixture() -> (Temp, Config, PathBuf, PathBuf) {
    let t = Temp::new();
    let mut cfg = config(&t);
    cfg.min_age_seconds = 0;
    cfg.reserve_gib = 0;
    cfg.stop_below_gib = 0;
    cfg.check_interval_seconds = 0;
    cfg.privileged_probe = false;
    let source = t.0.join("repo");
    repo(&source);
    let path = target(&cfg, &source, 1);
    (t, cfg, source, path)
}

#[test]
fn incomplete_root_reports_attribution_and_does_not_block_small_root() {
    let (t, mut cfg, source, path) = fixture();
    cfg.max_scan_files = 2;
    let small = t.0.join("small");
    fs::create_dir(&small).unwrap();
    fs::write(small.join("file"), "small").unwrap();
    let roots = vec![(path.clone(), source), (small.clone(), t.0.clone())];
    let pool = artifacts::measure(&cfg, &roots).unwrap();
    assert!(!pool.complete);
    assert_eq!(pool.inventory[0].target, path);
    assert!(!pool.inventory[0].complete);
    assert!(pool.inventory[0].error.as_ref().unwrap().contains("limit"));
    assert!(pool.inventory[0].stopped_at.is_some());
    assert!(pool.inventory[1].complete);
    assert!(pool.candidates.is_empty());
    let receipt = pipeline::maintain_using(&cfg, &roots, "fixture", false, true, 0, &quiet)
        .unwrap()
        .unwrap();
    assert!(!receipt.pool_inventory_complete);
    assert!(!receipt.quota_met);
    assert!(!receipt.errors.is_empty());
    assert!(path.join("debug/app").exists());
    assert!(receipt.retired_targets.is_empty());
    let rotated = artifacts::measure_from(&cfg, &roots, 1).unwrap();
    assert_eq!(rotated.inventory[0].target, small);
    let cursor = fs::read_dir(&cfg.state_dir)
        .unwrap()
        .map(|p| p.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with("cursor.json"))
        .unwrap();
    assert_eq!(fs::read_to_string(cursor).unwrap(), "1");
}

#[test]
fn whole_target_retirement_includes_libraries_apps_and_incremental_and_preserves_locks() {
    let (_t, cfg, source, path) = fixture();
    let before = git::SourceGuard::capture(&source, &path).unwrap();
    let lock = artifacts::Identity::read(&path.join("debug/.cargo-lock")).unwrap();
    let receipt = pipeline::maintain_using(
        &cfg,
        &[(path.clone(), source.clone())],
        "fixture",
        false,
        true,
        cfg.quota_gib * GIB,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert_eq!(receipt.retired_targets.len(), 1, "{receipt:?}");
    assert!(receipt.retired_targets[0].removal.complete, "{receipt:?}");
    assert!(!path.join("debug/libfixture.rlib").exists());
    assert!(!path.join("debug/app").exists());
    assert!(!path.join("debug/incremental").exists());
    assert_eq!(
        artifacts::Identity::read(&path.join("debug/.cargo-lock")).unwrap(),
        lock
    );
    assert_eq!(before, git::SourceGuard::capture(&source, &path).unwrap());
    assert_eq!(receipt.source_preserved, Some(true));
}

#[test]
fn repository_recency_retires_older_worktrees_without_mandatory_latest_per_worktree() {
    let (t, cfg, source, old) = fixture();
    let other = t.0.join("worktree");
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&source)
            .args(["worktree", "add", "--quiet", "--detach"])
            .arg(&other)
            .arg("HEAD")
            .status()
            .unwrap()
            .success()
    );
    let new = target(&cfg, &other, 2);
    let roots = vec![(new.clone(), other.clone()), (old.clone(), source.clone())];
    let pool = artifacts::measure(&cfg, &roots).unwrap();
    // A tiny ceiling within a GiB-configured quota, with the remainder reserved for growth.
    let ceiling = pool.bytes - retention::reclaimable(&scan(&old));
    let receipt = pipeline::maintain_using(
        &cfg,
        &roots,
        "fixture",
        false,
        true,
        cfg.quota_gib * GIB - ceiling,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert_eq!(receipt.retired_targets.len(), 1, "{receipt:?}");
    assert_eq!(receipt.retired_targets[0].target, old);
    assert!(!old.join("debug/app").exists());
    assert!(new.join("debug/app").exists());
}

#[test]
fn unowned_existing_target_is_never_adopted_or_retired() {
    let t = Temp::new();
    let mut cfg = config(&t);
    cfg.min_age_seconds = 0;
    cfg.reserve_gib = 0;
    let source = t.0.join("repo");
    repo(&source);
    let path = source.join("target");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("user-database"), "preserve").unwrap();
    retention::prepare(&cfg, &path, &source).unwrap();
    assert!(retention::ownership(&cfg, &path, &source).is_err());
    let receipt = pipeline::maintain_using(
        &cfg,
        &[(path.clone(), source)],
        "fixture",
        false,
        true,
        cfg.quota_gib * GIB,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert!(receipt.retired_targets.is_empty());
    assert_eq!(fs::read(path.join("user-database")).unwrap(), b"preserve");
    assert!(receipt.pool_bytes_measured > 0);
}

#[test]
fn active_lease_pin_and_running_consumer_each_protect_whole_target() {
    for protection in ["lease", "pin", "consumer", "incomplete"] {
        let (_t, mut cfg, source, path) = fixture();
        let owned_lease = if protection == "lease" {
            Some(lease::OwnedLease::new(&cfg.state_dir, vec![path.clone()]).unwrap())
        } else {
            None
        };
        if protection == "pin" {
            cfg.pins.push(path.join("debug/app"));
        }
        let snapshot = if protection == "consumer" {
            consumers::Snapshot {
                precise_process_paths: true,
                referenced_paths: BTreeSet::from([path.join("debug/app")]),
                ..Default::default()
            }
        } else if protection == "incomplete" {
            consumers::Snapshot {
                incomplete: vec!["fixture inaccessible process".into()],
                ..Default::default()
            }
        } else {
            quiet(&[], false).unwrap()
        };
        let receipt = pipeline::maintain_using(
            &cfg,
            &[(path.clone(), source)],
            "fixture",
            false,
            true,
            cfg.quota_gib * GIB,
            &move |_, _| Ok(snapshot.clone()),
        )
        .unwrap()
        .unwrap();
        assert!(
            receipt.retired_targets.is_empty(),
            "{protection}: {receipt:?}"
        );
        assert!(path.join("debug/app").exists());
        drop(owned_lease);
    }
}

#[test]
fn stale_leases_do_not_protect_outputs_and_are_not_deleted() {
    let (_t, cfg, source, path) = fixture();
    let dir = cfg.state_dir.join("leases");
    fs::create_dir(&dir).unwrap();
    let stale = lease::Lease {
        pid: 0,
        start: "old".into(),
        boot: "old boot".into(),
        roots: vec![path.clone()],
        expires: lease::now() + 1000,
        reason: "fixture stale".into(),
        headroom_bytes: u64::MAX,
    };
    fs::write(dir.join("stale.json"), serde_json::to_vec(&stale).unwrap()).unwrap();
    assert!(lease::protected_roots(&cfg.state_dir).unwrap().is_empty());
    assert_eq!(
        lease::quota_reserved_bytes(&cfg.state_dir, std::slice::from_ref(&path)).unwrap(),
        0
    );
    let receipt = pipeline::maintain_using(
        &cfg,
        &[(path.clone(), source)],
        "fixture",
        false,
        true,
        cfg.quota_gib * GIB,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert_eq!(receipt.retired_targets.len(), 1);
    assert!(dir.join("stale.json").exists());
}

#[test]
fn replaced_target_parent_and_leaf_never_authorize_manifest_deletion() {
    for replacement in ["root", "parent", "leaf"] {
        let (t, _cfg, source, path) = fixture();
        let inventory = scan(&path);
        let outside = t.0.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("app"), "preserve outside").unwrap();
        match replacement {
            "root" => {
                fs::rename(&path, t.0.join("moved")).unwrap();
                symlink(&outside, &path).unwrap();
            }
            "parent" => {
                fs::rename(path.join("debug"), path.join("moved")).unwrap();
                symlink(&outside, path.join("debug")).unwrap();
            }
            _ => {
                fs::remove_file(path.join("debug/app")).unwrap();
                symlink(outside.join("app"), path.join("debug/app")).unwrap();
            }
        }
        let result = retention::retire(&inventory, &source, deadline(), u64::MAX, || Ok(false));
        assert!(!result.complete);
        assert_eq!(result.allocated_bytes, 0);
        assert_eq!(fs::read(outside.join("app")).unwrap(), b"preserve outside");
    }
}

#[test]
fn internal_hard_links_count_once_but_external_aliases_protect_target() {
    let (t, _cfg, source, path) = fixture();
    let file = path.join("debug/app");
    fs::hard_link(&file, path.join("debug/app-alias")).unwrap();
    let inventory = scan(&path);
    retention::validate(&inventory).unwrap();
    let unique: BTreeSet<_> = inventory
        .entries
        .iter()
        .map(|e| (e.info.device, e.info.inode))
        .collect();
    assert_eq!(unique.len(), inventory.entries.len() - 1);
    assert_eq!(
        crate::inventory::allocated(&[inventory.clone(), inventory.clone()]),
        crate::inventory::allocated(std::slice::from_ref(&inventory))
    );
    fs::hard_link(&file, t.0.join("external-alias")).unwrap();
    assert!(retention::validate(&scan(&path)).is_err());
    fs::remove_file(t.0.join("external-alias")).unwrap();
    let fresh = scan(&path);
    let expected = retention::reclaimable(&fresh);
    let removed = retention::retire(&fresh, &source, deadline(), u64::MAX, || Ok(false));
    assert!(removed.complete, "{removed:?}");
    assert!(removed.allocated_bytes >= expected);
    assert!(!file.exists());
}

#[test]
fn partial_retirement_resumes_after_restart_with_a_fresh_manifest() {
    let (_t, cfg, source, path) = fixture();
    let first = scan(&path);
    let file_bytes = platform::file_info(&path.join("debug/app"))
        .unwrap()
        .allocated;
    let partial = retention::retire(&first, &source, deadline(), file_bytes, || Ok(false));
    assert_eq!(partial.allocated_bytes, file_bytes);
    assert!(!partial.complete);
    assert!(retention::ownership(&cfg, &path, &source).is_ok());
    let fresh = scan(&path);
    let rest = retention::retire(&fresh, &source, deadline(), u64::MAX, || Ok(false));
    assert!(rest.complete, "{rest:?}");
    assert!(path.join("debug/.cargo-lock").exists());
    assert!(!path.join("debug/libfixture.rlib").exists());
}

#[test]
fn time_budget_and_new_consumer_stop_before_removal() {
    let (_t, _cfg, source, path) = fixture();
    let inventory = scan(&path);
    let expired = retention::retire(&inventory, &source, Instant::now(), u64::MAX, || Ok(false));
    assert_eq!(expired.entries, 0);
    assert!(expired.error.unwrap().contains("time budget"));
    let blocked = retention::retire(&inventory, &source, deadline(), u64::MAX, || Ok(true));
    assert_eq!(blocked.entries, 0);
    assert!(path.join("debug/app").exists());
}

fn large_test_executable(target: &Path, hash: &str, bytes: usize) -> PathBuf {
    let path = test_executable(target, hash, 1);
    let mut content = fs::read(&path).unwrap();
    content.resize(bytes, 17);
    fs::write(&path, content).unwrap();
    path
}

#[test]
fn bounded_guard_calls_reclaim_qualified_executables_before_small_fingerprint_files() {
    let (_t, _cfg, source, path) = fixture();
    let fingerprints = path.join("debug/.fingerprint");
    fs::create_dir_all(&fingerprints).unwrap();
    for n in 0..40 {
        fs::write(fingerprints.join(format!("small-{n:02}")), [1u8; 4096]).unwrap();
    }
    let large = large_test_executable(&path, "0000000000000021", 65536);
    let allocated = platform::file_info(&large).unwrap().allocated;
    assert!(allocated > 4096);
    let mut calls = 0;
    let result = retention::retire(&scan(&path), &source, deadline(), u64::MAX, || {
        calls += 1;
        Ok(calls > 1)
    });
    assert_eq!(result.entries, 1, "{result:?}");
    assert_eq!(result.allocated_bytes, allocated);
    assert!(!large.exists());
    assert!(fingerprints.join("small-00").exists());
    assert_eq!(calls, 2);
    assert!(result.error.unwrap().contains("consumer"));
}

#[test]
fn unqualified_or_different_binary_targets_keep_the_original_fallback_order() {
    for invalid in ["fingerprint", "target", "executable"] {
        let (_t, _cfg, source, path) = fixture();
        let large = large_test_executable(&path, "0000000000000021", 65536);
        let fingerprint =
            path.join("debug/.fingerprint/fixture-0000000000000021/test-lib-fixture.json");
        match invalid {
            "fingerprint" => fs::write(&fingerprint, "{}").unwrap(),
            "target" => {
                fs::rename(&fingerprint, fingerprint.with_file_name("bin-other.json")).unwrap()
            }
            _ => fs::write(&large, [3u8; 65536]).unwrap(),
        }
        let mut calls = 0;
        let result = retention::retire(&scan(&path), &source, deadline(), u64::MAX, || {
            calls += 1;
            Ok(calls > 1)
        });
        assert_eq!(result.entries, 1, "{invalid}: {result:?}");
        assert!(large.exists(), "{invalid}");
        assert!(path.join("debug/app").exists(), "{invalid}");
        assert!(
            fs::read_dir(fingerprint.parent().unwrap())
                .unwrap()
                .next()
                .is_none()
        );
    }
}

#[test]
fn multi_link_executables_keep_original_fallback_alias_order_and_account_once() {
    let (_t, _cfg, source, path) = fixture();
    let large = large_test_executable(&path, "0000000000000021", 65536);
    let alias = path.join("debug/a-alias");
    let between = path.join("debug/a-between");
    fs::hard_link(&large, &alias).unwrap();
    fs::write(&between, [2u8; 4096]).unwrap();
    let allocated = platform::file_info(&large).unwrap().allocated;
    let mut calls = 0;
    let partial = retention::retire(&scan(&path), &source, deadline(), u64::MAX, || {
        calls += 1;
        Ok(calls > 3)
    });
    // The fingerprint comes first, then alias, then the unrelated lexical entry.
    assert_eq!(partial.entries, 3, "{partial:?}");
    assert!(!alias.exists());
    assert!(!between.exists());
    assert!(large.exists());
    let expected = platform::file_info(&large).unwrap().allocated;
    assert_eq!(expected, allocated);
    assert!(partial.allocated_bytes < allocated);
    let resumed = retention::retire(&scan(&path), &source, deadline(), u64::MAX, || Ok(false));
    assert!(!large.exists(), "{resumed:?}");
    assert!(resumed.allocated_bytes >= allocated);
}

#[test]
fn oversized_qualified_executables_do_not_consume_bytes_or_starve_fitting_outputs() {
    let (_t, _cfg, source, path) = fixture();
    let oversized = large_test_executable(&path, "0000000000000021", 131072);
    let fitting = large_test_executable(&path, "0000000000000022", 65536);
    let budget = platform::file_info(&fitting).unwrap().allocated;
    assert!(platform::file_info(&oversized).unwrap().allocated > budget);
    let result = retention::retire(&scan(&path), &source, deadline(), budget, || Ok(false));
    assert_eq!(result.entries, 1, "{result:?}");
    assert_eq!(result.allocated_bytes, budget);
    assert!(oversized.exists());
    assert!(!fitting.exists());
    assert!(!result.complete);
}

#[test]
fn protection_between_aliases_preserves_the_last_link_and_fresh_retirement_resumes() {
    let (_t, _cfg, source, path) = fixture();
    let large = path.join("debug/a-large");
    let alias = path.join("debug/z-alias");
    fs::write(&large, [1u8; 65536]).unwrap();
    fs::hard_link(&large, &alias).unwrap();
    let allocated = platform::file_info(&large).unwrap().allocated;
    let mut calls = 0;
    let partial = retention::retire(&scan(&path), &source, deadline(), allocated, || {
        calls += 1;
        Ok(calls > 1)
    });
    assert_eq!(partial.entries, 1, "{partial:?}");
    assert_eq!(partial.allocated_bytes, 0);
    assert!(!large.exists());
    assert!(alias.exists());
    assert!(!partial.complete);
    let resumed = retention::retire(&scan(&path), &source, deadline(), u64::MAX, || Ok(false));
    assert!(resumed.entries >= 1, "{resumed:?}");
    assert!(resumed.allocated_bytes >= allocated);
    assert!(!alias.exists());
}

#[test]
fn equal_sized_groups_use_path_order_even_with_a_reversed_inventory() {
    let (_t, _cfg, source, path) = fixture();
    let first = large_test_executable(&path, "0000000000000021", 65536);
    let last = large_test_executable(&path, "0000000000000022", 65536);
    assert_eq!(
        platform::file_info(&first).unwrap().allocated,
        platform::file_info(&last).unwrap().allocated
    );
    let mut inventory = scan(&path);
    inventory.entries.reverse();
    let mut calls = 0;
    let result = retention::retire(&inventory, &source, deadline(), u64::MAX, || {
        calls += 1;
        Ok(calls > 1)
    });
    assert_eq!(result.entries, 1, "{result:?}");
    assert!(!first.exists());
    assert!(last.exists());
}

#[test]
fn source_guard_errors_still_stop_before_the_next_unlink() {
    let (_t, _cfg, source, path) = fixture();
    let large = large_test_executable(&path, "0000000000000021", 65536);
    let before = git::SourceGuard::capture(&source, &path).unwrap();
    let inventory = scan(&path);
    let mut calls = 0;
    let result = retention::retire(&inventory, &source, deadline(), u64::MAX, || {
        calls += 1;
        if calls == 2 {
            fs::write(source.join("src/lib.rs"), "pub fn changed() {}\n")?;
        }
        if before != git::SourceGuard::capture(&source, &path)? {
            anyhow::bail!("fixture source changed before unlink");
        }
        Ok(false)
    });
    assert_eq!(result.entries, 1, "{result:?}");
    assert!(!large.exists());
    assert!(path.join("debug/app").exists());
    assert!(result.error.unwrap().contains("source changed"));
}

fn partial_generated_output_rebuilds(location: &str) {
    let (t, mut cfg, source, path) = fixture();
    cfg.quota_enforcement = crate::config::QuotaEnforcement::Admission;
    let settings = t.0.join("config.toml");
    fs::write(&settings, toml::to_string(&cfg).unwrap()).unwrap();
    let (destination, include) = if location == "out-dir" {
        (
            "std::path::PathBuf::from(std::env::var_os(\"OUT_DIR\").unwrap())",
            "concat!(env!(\"OUT_DIR\"), \"/generated.rs\")",
        )
    } else {
        (
            "std::path::PathBuf::from(std::env::var_os(\"CARGO_MANIFEST_DIR\").unwrap()).join(\"target/staged\")",
            "concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/target/staged/generated.rs\")",
        )
    };
    fs::write(
        source.join("build.rs"),
        format!(r#"fn main() {{
    println!("cargo:rerun-if-changed=build.rs");
    let generated = format!("/*{{}}*/\npub const GENERATED: u32 = 42;\n", "x".repeat(16 * 1024 * 1024));
    let directory = {destination};
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("generated.rs"), generated).unwrap();
}}
"#),
    )
    .unwrap();
    fs::write(
        source.join("src/lib.rs"),
        format!("include!({include});\npub fn answer() -> u32 {{ GENERATED }}\n"),
    )
    .unwrap();
    let build = || {
        Command::new("cargo")
            .current_dir(&source)
            .env("CARGO_BUILDFIT_CONFIG", &settings)
            .args(["+1.99.0", "build", "--offline"])
            .output()
            .unwrap()
    };
    let initial = build();
    assert!(
        initial.status.success(),
        "{}",
        String::from_utf8_lossy(&initial.stderr)
    );
    let inventory = Inventory::scan(&path, 10_000, deadline());
    let generated = inventory
        .entries
        .iter()
        .find(|entry| {
            entry
                .path
                .file_name()
                .is_some_and(|name| name == "generated.rs")
        })
        .unwrap();
    let generated_path = generated.path.clone();
    let guard = git::SourceGuard::capture(&source, &path).unwrap();
    let generation = retention::ownership(&cfg, &path, &source)
        .unwrap()
        .use_generation;
    let lock_entries = retention::cargo_locks(&inventory).unwrap();
    let held: Vec<_> = lock_entries
        .iter()
        .map(|entry| locks::Lock::acquire(&entry.path, false).unwrap())
        .collect();
    let partial = retention::retire(&inventory, &source, deadline(), u64::MAX, || {
        assert_eq!(
            generation,
            retention::ownership(&cfg, &path, &source)?.use_generation
        );
        assert_eq!(guard, git::SourceGuard::capture(&source, &path)?);
        for (entry, lock) in lock_entries.iter().zip(&held) {
            assert!(lock.matches(&platform::file_info(&entry.path)?)?);
        }
        Ok(!generated_path.exists())
    });
    assert!(partial.entries > 1, "{partial:?}");
    assert!(!generated_path.exists(), "{partial:?}");
    drop(held);
    let fresh = build();
    assert!(
        fresh.status.success(),
        "{}",
        String::from_utf8_lossy(&fresh.stderr)
    );
    fs::write(
        source.join("src/lib.rs"),
        format!("include!({include});\npub fn answer() -> u32 {{ GENERATED + 1 }}\n"),
    )
    .unwrap();
    let rebuilt = build();
    assert!(
        rebuilt.status.success(),
        "{}",
        String::from_utf8_lossy(&rebuilt.stderr)
    );
    assert!(generated_path.exists());
}

#[test]
fn partial_build_script_outdir_retirement_rebuilds_with_unchanged_and_changed_source() {
    partial_generated_output_rebuilds("out-dir");
}

#[test]
fn partial_build_script_staged_retirement_rebuilds_with_unchanged_and_changed_source() {
    partial_generated_output_rebuilds("staged");
}

#[test]
fn exhausted_primary_budget_preserves_generated_includes_and_rebuilds() {
    let (t, mut cfg, source, path) = fixture();
    cfg.quota_enforcement = crate::config::QuotaEnforcement::Admission;
    let settings = t.0.join("config.toml");
    fs::write(&settings, toml::to_string(&cfg).unwrap()).unwrap();
    fs::write(
        source.join("build.rs"),
        r#"fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    std::fs::write(std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("generated.rs"), "").unwrap();
}
"#,
    )
    .unwrap();
    fs::write(
        source.join("src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\npub fn answer() -> u32 { 42 }\n#[test] fn generated_include_is_valid() { assert_eq!(answer(), 42); }\n",
    )
    .unwrap();
    let cargo = |args: &[&str]| {
        Command::new("cargo")
            .current_dir(&source)
            .env("CARGO_BUILDFIT_CONFIG", &settings)
            .arg("+1.99.0")
            .args(args)
            .output()
            .unwrap()
    };
    let initial = cargo(&["test", "--offline", "--no-run"]);
    assert!(
        initial.status.success(),
        "{}",
        String::from_utf8_lossy(&initial.stderr)
    );
    let inventory = Inventory::scan(&path, 10_000, deadline());
    let primary = inventory
        .entries
        .iter()
        .find(|entry| {
            entry
                .path
                .parent()
                .is_some_and(|parent| parent == path.join("debug/deps"))
                && entry.path.extension().is_none()
                && entry.info.regular
                && entry.info.links == 1
        })
        .unwrap();
    let budget = primary.info.allocated;
    assert!(budget > 0);
    let primary_path = primary.path.clone();
    let fingerprints: Vec<_> = inventory
        .entries
        .iter()
        .filter(|entry| {
            entry.info.regular && entry.path.starts_with(path.join("debug/.fingerprint"))
        })
        .map(|entry| {
            (
                entry.path.clone(),
                artifacts::Identity::read(&entry.path).unwrap(),
            )
        })
        .collect();
    assert!(!fingerprints.is_empty());
    let generated = inventory
        .entries
        .iter()
        .find(|entry| {
            entry
                .path
                .file_name()
                .is_some_and(|name| name == "generated.rs")
        })
        .unwrap();
    assert_eq!(generated.info.allocated, 0);
    let generated_path = generated.path.clone();
    let guard = git::SourceGuard::capture(&source, &path).unwrap();
    let generation = retention::ownership(&cfg, &path, &source)
        .unwrap()
        .use_generation;
    let lock_entries = retention::cargo_locks(&inventory).unwrap();
    let held: Vec<_> = lock_entries
        .iter()
        .map(|entry| locks::Lock::acquire(&entry.path, false).unwrap())
        .collect();
    let partial = retention::retire(&inventory, &source, deadline(), budget, || {
        assert_eq!(
            generation,
            retention::ownership(&cfg, &path, &source)?.use_generation
        );
        assert_eq!(guard, git::SourceGuard::capture(&source, &path)?);
        for (entry, lock) in lock_entries.iter().zip(&held) {
            assert!(lock.matches(&platform::file_info(&entry.path)?)?);
        }
        Ok(false)
    });
    assert!(!primary_path.exists(), "{partial:?}");
    assert_eq!(partial.allocated_bytes, budget);
    assert_eq!(partial.entries, 1);
    assert!(generated_path.exists());
    assert!(!partial.complete);
    assert_eq!(partial.error.as_deref(), Some("removal byte budget"));
    for (fingerprint, identity) in fingerprints {
        assert_eq!(artifacts::Identity::read(&fingerprint).unwrap(), identity);
    }
    drop(held);
    let rebuilt = cargo(&["build", "--offline"]);
    assert!(
        rebuilt.status.success(),
        "{}",
        String::from_utf8_lossy(&rebuilt.stderr)
    );
    assert!(generated_path.exists());
    let rebuilt_tests = cargo(&["test", "--offline", "--no-run"]);
    assert!(
        rebuilt_tests.status.success(),
        "{}",
        String::from_utf8_lossy(&rebuilt_tests.stderr)
    );
    assert!(primary_path.exists());
}

#[test]
fn busy_cargo_lock_and_git_visible_material_preserve_target() {
    for reason in ["lock", "source"] {
        let (_t, cfg, source, path) = fixture();
        let lock = if reason == "lock" {
            Some(locks::Lock::acquire(&path.join("debug/.cargo-lock"), false).unwrap())
        } else {
            None
        };
        if reason == "source" {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(&source)
                    .args(["add", "-f", "target/debug/app"])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let receipt = pipeline::maintain_using(
            &cfg,
            &[(path.clone(), source)],
            "fixture",
            false,
            true,
            cfg.quota_gib * GIB,
            &quiet,
        )
        .unwrap()
        .unwrap();
        assert!(receipt.retired_targets.is_empty(), "{receipt:?}");
        assert!(path.join("debug/app").exists());
        drop(lock);
    }
}

#[test]
fn strict_quota_is_default_and_never_treated_as_an_admission_estimate() {
    assert_eq!(
        Config::default().quota_enforcement,
        config::QuotaEnforcement::Strict
    );
    assert_eq!(
        quota::require_backend(config::QuotaEnforcement::Strict),
        Err(quota::Rejection::HardQuotaUnavailable)
    );
    assert!(quota::require_backend(config::QuotaEnforcement::Admission).is_ok());
    assert_eq!(
        quota::admit(false, 1, 0, 0, 10),
        Err(quota::Rejection::InventoryIncomplete)
    );
    assert!(matches!(
        quota::admit(true, 11, 0, 0, 10),
        Err(quota::Rejection::Capacity { .. })
    ));
    assert!(matches!(
        quota::admit(true, 5, 4, 2, 10),
        Err(quota::Rejection::Capacity { .. })
    ));
    assert!(quota::admit(true, 5, 4, 1, 10).is_ok());
    assert!(quota::admit(true, u64::MAX, u64::MAX, 1, u64::MAX).is_err());
}

#[test]
fn oversized_first_root_cannot_prevent_retirement_of_a_complete_owned_root() {
    let (t, mut cfg, source, incomplete) = fixture();
    fs::write(incomplete.join("one-too-many"), "retained").unwrap();
    let other_source = t.0.join("other-repo");
    repo(&other_source);
    let complete = target(&cfg, &other_source, 2);
    cfg.max_scan_files = scan(&complete).entries.len();
    let receipt = pipeline::maintain_using(
        &cfg,
        &[
            (incomplete.clone(), source),
            (complete.clone(), other_source),
        ],
        "fixture",
        false,
        true,
        cfg.quota_gib * GIB,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert!(!receipt.pool_inventory_complete);
    assert!(!receipt.quota_met);
    assert_eq!(receipt.retired_targets.len(), 1, "{receipt:?}");
    assert_eq!(receipt.retired_targets[0].target, complete);
    assert!(incomplete.join("debug/app").exists());
    assert!(!complete.join("debug/app").exists());
}

#[test]
fn expired_inventory_deadline_is_reported_for_every_root_in_rotated_order() {
    let t = Temp::new();
    let cfg = config(&t);
    let roots = vec![(t.0.join("a"), t.0.clone()), (t.0.join("b"), t.0.clone())];
    let inventories = crate::inventory::scan(&cfg, &roots, 1, Instant::now());
    assert_eq!(inventories[0].diagnostic.target, roots[1].0);
    for inventory in inventories {
        assert!(!inventory.diagnostic.complete);
        assert_eq!(inventory.diagnostic.visited, 0);
        assert!(inventory.diagnostic.error.unwrap().contains("time budget"));
        assert!(inventory.entries.is_empty());
    }
}

#[test]
fn ownership_requires_the_original_marker_in_addition_to_the_directory_identity() {
    let (_t, cfg, source, path) = fixture();
    assert!(retention::ownership(&cfg, &path, &source).is_ok());
    let inode = platform::file_info(&path).unwrap().inode;
    fs::remove_file(path.join(".buildfit-owner")).unwrap();
    assert_eq!(platform::file_info(&path).unwrap().inode, inode);
    assert!(retention::ownership(&cfg, &path, &source).is_err());
    retention::prepare(&cfg, &path, &source).unwrap();
    assert!(retention::ownership(&cfg, &path, &source).is_err());
    assert!(path.join("debug/app").exists());
}

#[test]
fn hardlink_aliases_survive_when_the_inode_does_not_fit_the_removal_budget() {
    let (_t, _cfg, source, path) = fixture();
    let file = path.join("debug/app");
    let alias = path.join("debug/app-alias");
    fs::hard_link(&file, &alias).unwrap();
    let result = retention::retire(&scan(&path), &source, deadline(), 0, || Ok(false));
    assert_eq!(result.entries, 0);
    assert_eq!(result.allocated_bytes, 0);
    assert!(file.exists());
    assert!(alias.exists());
    assert!(!result.complete);
}

#[test]
fn a_use_checkpoint_after_selection_preserves_the_target_under_the_admission_lock() {
    let (_t, cfg, source, path) = fixture();
    let probe_cfg = cfg.clone();
    let probe_source = source.clone();
    let probe_target = path.clone();
    let calls = std::cell::Cell::new(0);
    let receipt = pipeline::maintain_using(
        &cfg,
        &[(path.clone(), source)],
        "fixture",
        false,
        true,
        cfg.quota_gib * GIB,
        &move |_, _| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                retention::finish_use(&probe_cfg, &probe_target, &probe_source)?;
            }
            quiet(&[], false)
        },
    )
    .unwrap()
    .unwrap();
    assert!(receipt.retired_targets.is_empty(), "{receipt:?}");
    assert!(receipt.skips.contains_key("target used since inventory"));
    assert!(path.join("debug/app").exists());
}

#[test]
fn a_source_change_stops_all_retirement_and_prevents_a_quota_success_receipt() {
    let (t, cfg, source, path) = fixture();
    let other_source = t.0.join("other");
    repo(&other_source);
    let other = target(&cfg, &other_source, 2);
    let mutation = source.join("src/lib.rs");
    let changed = mutation.clone();
    let calls = std::cell::Cell::new(0);
    let receipt = pipeline::maintain_using(
        &cfg,
        &[(path.clone(), source), (other.clone(), other_source)],
        "fixture",
        false,
        true,
        cfg.quota_gib * GIB,
        &move |_, _| {
            calls.set(calls.get() + 1);
            if calls.get() == 3 {
                fs::write(&mutation, "pub fn changed()->u8 { 43 }\n")?;
            }
            quiet(&[], false)
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(receipt.source_preserved, Some(false), "{receipt:?}");
    assert!(!receipt.errors.is_empty());
    assert!(!receipt.quota_met);
    assert_eq!(receipt.removed_allocated_bytes, 0);
    assert!(path.join("debug/app").exists());
    assert!(other.join("debug/app").exists());
    assert_eq!(
        fs::read_to_string(changed).unwrap(),
        "pub fn changed()->u8 { 43 }\n"
    );
}

#[test]
fn shared_entry_exhaustion_rotates_complete_owned_roots_without_touching_partial_ones() {
    let (t, mut cfg, source, path) = fixture();
    let other_source = t.0.join("other");
    repo(&other_source);
    let other = target(&cfg, &other_source, 2);
    cfg.max_pool_scan_files = scan(&path).entries.len();
    let roots = vec![(path.clone(), source), (other.clone(), other_source)];
    let first = pipeline::maintain_using(
        &cfg,
        &roots,
        "fixture",
        false,
        true,
        cfg.quota_gib * GIB,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert!(!first.pool_inventory_complete);
    assert!(!first.quota_met);
    assert_eq!(first.retired_targets.len(), 1);
    assert_eq!(first.retired_targets[0].target, path);
    assert!(other.join("debug/app").exists());
    assert!(
        first.inventory[1]
            .error
            .as_ref()
            .unwrap()
            .contains("shared inventory")
    );
    let next = pipeline::maintain_using(
        &cfg,
        &roots,
        "fixture",
        false,
        true,
        cfg.quota_gib * GIB,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert_eq!(next.retired_targets.len(), 1, "{next:?}");
    assert_eq!(next.retired_targets[0].target, other);
    assert!(!other.join("debug/app").exists());
}

#[test]
fn an_unrecorded_creation_stays_unowned_after_restart_and_is_still_charged() {
    let (_t, cfg, source, path) = fixture();
    for record in fs::read_dir(cfg.state_dir.join("owned-targets")).unwrap() {
        fs::remove_file(record.unwrap().path()).unwrap();
    }
    retention::prepare(&cfg, &path, &source).unwrap();
    assert!(retention::ownership(&cfg, &path, &source).is_err());
    assert_eq!(
        fs::read_dir(cfg.state_dir.join("owned-targets"))
            .unwrap()
            .count(),
        0
    );
    let usage = crate::inventory::usage(&cfg, &[(path.clone(), source)]).unwrap();
    assert!(usage.complete);
    assert!(usage.bytes > 0);
    assert!(path.join("debug/app").exists());
}

#[test]
fn a_nested_git_checkout_is_not_disposable_compiler_output() {
    let (_t, cfg, source, path) = fixture();
    repo(&path.join("nested-checkout"));
    let receipt = pipeline::maintain_using(
        &cfg,
        &[(path.clone(), source)],
        "fixture",
        false,
        true,
        cfg.quota_gib * GIB,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert!(receipt.retired_targets.is_empty());
    assert!(receipt.skips.keys().any(|s| s.contains("nested Git")));
    assert!(path.join("nested-checkout/src/lib.rs").exists());
}

#[test]
fn scanner_directory_access_does_not_refresh_use_or_invalidate_ownership() {
    let (_t, _cfg, _source, path) = fixture();
    let inventory = scan(&path);
    let used = inventory.last_used();
    fs::File::open(&path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_accessed(SystemTime::now() + Duration::from_secs(10)))
        .unwrap();
    retention::validate(&inventory).unwrap();
    assert_eq!(scan(&path).last_used(), used);
}

#[test]
fn preflight_can_retire_its_own_idle_target_but_postflight_protects_live_output() {
    let (_t, cfg, source, path) = fixture();
    let _own = lease::OwnedLease::new(&cfg.state_dir, vec![path.clone()]).unwrap();
    let roots = vec![(path.clone(), source.clone())];
    let post = pipeline::maintain_using(
        &cfg,
        &roots,
        "postflight",
        false,
        true,
        cfg.quota_gib * GIB,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert!(post.retired_targets.is_empty());
    assert!(path.join("debug/app").exists());
    let pre = pipeline::maintain_using(
        &cfg,
        &roots,
        "preflight",
        false,
        true,
        cfg.quota_gib * GIB,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert_eq!(pre.retired_targets.len(), 1, "{pre:?}");
    assert!(!path.join("debug/app").exists());
    retention::prepare(&cfg, &path, &source).unwrap();
    assert!(retention::ownership(&cfg, &path, &source).is_ok());
}

#[test]
fn hardlinked_cargo_coordination_files_cannot_be_opened_as_disposable_output() {
    let (_t, _cfg, source, path) = fixture();
    fs::hard_link(
        path.join("debug/.cargo-lock"),
        path.join("debug/alias-of-lock"),
    )
    .unwrap();
    let result = retention::retire(&scan(&path), &source, deadline(), u64::MAX, || Ok(false));
    assert_eq!(result.entries, 0);
    assert!(result.error.unwrap().contains("coordination"));
    assert!(path.join("debug/app").exists());
}

#[test]
#[ignore = "requires a private user and mount namespace"]
fn same_device_bind_mounts_are_never_deletion_authority() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    const CHILD: &str = "BUILDFIT_TEST_PRIVATE_MOUNT_CHILD";
    const PARENT_NS: &str = "BUILDFIT_TEST_PARENT_MOUNT_NAMESPACE";
    if env::var_os(CHILD).is_none() {
        let namespace = fs::read_link("/proc/self/ns/mnt").unwrap();
        let out = Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "--propagation",
                "private",
            ])
            .arg(env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::retention_tests::same_device_bind_mounts_are_never_deletion_authority",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(PARENT_NS, namespace)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "private namespace fixture failed: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        print!("{}", String::from_utf8_lossy(&out.stdout));
        return;
    }
    // Never issue a mount unless the test actually entered a distinct namespace.
    assert_ne!(
        fs::read_link("/proc/self/ns/mnt").unwrap(),
        PathBuf::from(env::var_os(PARENT_NS).unwrap())
    );
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let (t, _cfg, source_root, path) = fixture();
    let outside = t.0.join("external-data");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("keep"), "unrelated fixture data").unwrap();
    let bound = path.join("debug/bound");
    fs::create_dir(&bound).unwrap();
    assert_eq!(
        platform::file_info(&outside).unwrap().device,
        platform::file_info(&path).unwrap().device
    );
    let source = CString::new(outside.as_os_str().as_bytes()).unwrap();
    let destination = CString::new(bound.as_os_str().as_bytes()).unwrap();
    struct Mounted(CString);
    impl Drop for Mounted {
        fn drop(&mut self) {
            if !self.0.as_bytes().is_empty() && unsafe { libc::umount2(self.0.as_ptr(), 0) } != 0 {
                eprintln!(
                    "private fixture unmount failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
    }
    assert_eq!(
        unsafe {
            libc::mount(
                source.as_ptr(),
                destination.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    let mut mount = Mounted(destination);
    let inventory = scan(&path);
    let removal = retention::retire(&inventory, &source_root, deadline(), u64::MAX, || Ok(false));
    let root = fs::File::open(&path).unwrap();
    let path_lookup =
        retention::open_beneath(&root, c"debug/bound/keep", libc::O_PATH | libc::O_CLOEXEC);
    let preserved = fs::read_to_string(outside.join("keep")).unwrap();
    let boundary_error = inventory.diagnostic.error.clone();
    let mount_changed = platform::mount_id(&path).unwrap() != platform::mount_id(&bound).unwrap();
    assert_eq!(
        unsafe { libc::umount2(mount.0.as_ptr(), 0) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    mount.0 = CString::new("").unwrap();
    assert!(mount_changed);
    assert!(!inventory.diagnostic.complete);
    assert!(boundary_error.unwrap().contains("mount boundary"));
    assert_eq!(removal.entries, 0);
    assert!(
        path_lookup.is_err(),
        "openat2 must reject a same-device mount crossing"
    );
    assert_eq!(preserved, "unrelated fixture data");
    println!("same-device bind mount retained; fixture unmounted; private namespace exits");
}

#[test]
fn a_fifo_replacement_cannot_block_output_or_coordination_checks() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let (_t, _cfg, source, path) = fixture();
    let inventory = scan(&path);
    let output = path.join("debug/app");
    fs::remove_file(&output).unwrap();
    let name = CString::new(output.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let result = retention::retire(&inventory, &source, deadline(), u64::MAX, || Ok(false));
    assert_eq!(result.entries, 0);
    assert!(result.error.is_some());
    let lock = path.join("debug/.cargo-lock");
    fs::remove_file(&lock).unwrap();
    let name = CString::new(lock.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(locks::Lock::acquire(&lock, false).is_err());
}

#[test]
fn cargo_record_exclusion_survives_closing_an_unrelated_descriptor_for_the_lock_inode() {
    let t = Temp::new();
    let path = t.0.join("cargo.lock");
    fs::write(&path, "").unwrap();
    let _held = locks::Lock::acquire(&path, false).unwrap();
    drop(fs::File::open(&path).unwrap());
    let child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "tests::record_lock_child_fixture", "--nocapture"])
        .env("BUILDFIT_TEST_RECORD_LOCK", &path)
        .env("BUILDFIT_TEST_EXPECT_RECORD_CONFLICT", "1")
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "Cargo's POSIX lock must remain excluded: {}",
        String::from_utf8_lossy(&child.stderr)
    );
}

fn test_executable(target: &Path, hash: &str, used: u64) -> PathBuf {
    let profile = target.join("debug");
    let fingerprint = profile.join(".fingerprint").join(format!("fixture-{hash}"));
    fs::create_dir_all(&fingerprint).unwrap();
    fs::create_dir_all(profile.join("deps")).unwrap();
    let executable = profile.join("deps").join(format!("fixture-{hash}"));
    let mut elf = [0u8; 4096];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[5] = 1;
    elf[16] = 2;
    fs::write(&executable, elf).unwrap();
    let json = fingerprint.join("test-lib-fixture.json");
    fs::write(
        &json,
        r#"{"features":"[]","target":1,"profile":2,"rustc":3}"#,
    )
    .unwrap();
    for path in [&executable, &json] {
        fs::File::open(path)
            .unwrap()
            .set_times(
                fs::FileTimes::new()
                    .set_accessed(UNIX_EPOCH + Duration::from_secs(used))
                    .set_modified(UNIX_EPOCH + Duration::from_secs(used)),
            )
            .unwrap();
    }
    executable
}

fn recent_test_fixture() -> (Temp, Config, PathBuf, PathBuf, PathBuf, PathBuf) {
    let (t, mut cfg, source, path) = fixture();
    cfg.min_age_seconds = 3600;
    let older = test_executable(&path, "0000000000000001", 1);
    let newest = test_executable(&path, "0000000000000002", 2);
    retention::finish_use(&cfg, &path, &source).unwrap();
    (t, cfg, source, path, older, newest)
}

#[test]
fn recent_owned_preflight_prunes_only_superseded_tests_and_remeasures_admission() {
    let (_t, cfg, source, path, older, newest) = recent_test_fixture();
    let roots = vec![(path.clone(), source)];
    let before = crate::inventory::usage(&cfg, &roots).unwrap();
    let bytes = platform::file_info(&older).unwrap().allocated;
    let ceiling = before.bytes - bytes;
    assert!(quota::admit(true, before.bytes, 0, 0, ceiling).is_err());
    let _own = lease::OwnedLease::new(&cfg.state_dir, vec![path.clone()]).unwrap();
    let receipt = pipeline::maintain_using(
        &cfg,
        &roots,
        "preflight",
        false,
        true,
        cfg.quota_gib * GIB,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert_eq!(receipt.removed.len(), 1, "{receipt:?}");
    assert_eq!(receipt.removed[0].path, older);
    assert_eq!(receipt.removed_allocated_bytes, bytes);
    assert!(receipt.retired_targets.is_empty());
    assert!(!older.exists());
    assert!(newest.exists());
    assert!(path.join("debug/incremental/object.o").exists());
    assert!(path.join("debug/libfixture.rlib").exists());
    let after = crate::inventory::usage(&cfg, &roots).unwrap();
    assert!(quota::admit(after.complete, after.bytes, 0, 0, ceiling).is_ok());
}

#[test]
fn recent_owned_tests_keep_pins_reservations_locks_consumers_and_recent_files() {
    for protection in [
        "pin",
        "reservation",
        "lock",
        "consumer",
        "recent",
        "postflight",
    ] {
        let (_t, mut cfg, source, path, older, newest) = recent_test_fixture();
        let lock = if protection == "lock" {
            Some(locks::Lock::acquire(&path.join("debug/.cargo-lock"), false).unwrap())
        } else {
            None
        };
        let own = if protection == "postflight" {
            Some(lease::OwnedLease::new(&cfg.state_dir, vec![path.clone()]).unwrap())
        } else {
            None
        };
        if protection == "pin" {
            cfg.pins.push(path.clone());
        }
        if protection == "reservation" {
            lease::reserve(
                &cfg.state_dir,
                path.clone(),
                300,
                "fixture verification".into(),
            )
            .unwrap();
        }
        if protection == "recent" {
            fs::File::open(&older)
                .unwrap()
                .set_times(fs::FileTimes::new().set_accessed(SystemTime::now()))
                .unwrap();
        }
        let busy = older.clone();
        let receipt = pipeline::maintain_using(
            &cfg,
            &[(path.clone(), source)],
            if protection == "postflight" {
                "postflight"
            } else {
                "preflight"
            },
            false,
            true,
            cfg.quota_gib * GIB,
            &|_, _| {
                let mut snapshot = quiet(&[], false)?;
                if protection == "consumer" {
                    snapshot.referenced_paths.insert(busy.clone());
                }
                Ok(snapshot)
            },
        )
        .unwrap()
        .unwrap();
        assert!(receipt.removed.is_empty(), "{protection}: {receipt:?}");
        assert!(older.exists(), "{protection}");
        assert!(newest.exists(), "{protection}");
        drop(own);
        drop(lock);
    }
}

#[test]
fn recent_owned_selection_rechecks_generation_fingerprint_age_source_and_latest() {
    for mutation in [
        "generation",
        "access",
        "fingerprint",
        "latest",
        "source",
        "lock",
    ] {
        let (_t, cfg, source, path, older, newest) = recent_test_fixture();
        let calls = std::cell::Cell::new(0);
        let receipt = pipeline::maintain_using(
            &cfg,
            &[(path.clone(), source.clone())],
            "preflight",
            false,
            true,
            cfg.quota_gib * GIB,
            &|_, _| {
                calls.set(calls.get() + 1);
                // First probe follows selection; second follows lock acquisition.
                if calls.get() == 2 {
                    match mutation {
                        "generation" => retention::finish_use(&cfg, &path, &source)?,
                        "access" => fs::File::open(&older)?
                            .set_times(fs::FileTimes::new().set_accessed(SystemTime::now()))?,
                        "fingerprint" => {
                            let fingerprint = path.join(
                                "debug/.fingerprint/fixture-0000000000000001/test-lib-fixture.json",
                            );
                            let data = fs::read(&fingerprint)?;
                            fs::remove_file(&fingerprint)?;
                            fs::write(fingerprint, data)?;
                        }
                        "latest" => fs::remove_file(&newest)?,
                        "source" => fs::write(source.join("src/lib.rs"), "pub fn changed() {}\n")?,
                        "lock" => {
                            fs::remove_file(path.join("debug/.cargo-lock"))?;
                            fs::write(path.join("debug/.cargo-lock"), "replaced")?;
                        }
                        _ => unreachable!(),
                    }
                }
                quiet(&[], false)
            },
        )
        .unwrap()
        .unwrap();
        assert!(older.exists(), "{mutation}: {receipt:?}");
        assert!(receipt.removed.is_empty(), "{mutation}: {receipt:?}");
    }
}

#[test]
fn recent_owned_insufficient_removal_budget_preserves_tests_and_refuses_capacity() {
    let (_t, mut cfg, source, path, older, newest) = recent_test_fixture();
    cfg.max_remove_gib = 0;
    let roots = vec![(path, source)];
    let receipt = pipeline::maintain_using(
        &cfg,
        &roots,
        "preflight",
        false,
        true,
        cfg.quota_gib * GIB,
        &quiet,
    )
    .unwrap()
    .unwrap();
    assert!(receipt.removed.is_empty());
    assert!(receipt.skips.contains_key("removal byte budget"));
    assert!(older.exists());
    assert!(newest.exists());
    let usage = crate::inventory::usage(&cfg, &roots).unwrap();
    assert!(quota::admit(usage.complete, usage.bytes, 0, 1, usage.bytes).is_err());
}

fn ordinary_binary(target: &Path, hash: &str, used: u64) -> PathBuf {
    let path = test_executable(target, hash, used);
    let dir = target
        .join("debug/.fingerprint")
        .join(format!("fixture-{hash}"));
    let json = dir.join("bin-fixture.json");
    fs::rename(dir.join("test-lib-fixture.json"), &json).unwrap();
    fs::write(
        &json,
        r#"{"features":"[]","target":1,"profile":2,"rustc":3,"path":4}"#,
    )
    .unwrap();
    fs::File::open(json)
        .unwrap()
        .set_times(
            fs::FileTimes::new()
                .set_accessed(UNIX_EPOCH + Duration::from_secs(used))
                .set_modified(UNIX_EPOCH + Duration::from_secs(used)),
        )
        .unwrap();
    path
}

#[test]
fn owned_ordinary_binaries_keep_latest_and_require_an_idle_target() {
    for protection in ["none", "consumer", "unowned", "invalid-source"] {
        let (_t, mut cfg, source, path) = fixture();
        cfg.min_age_seconds = 3600;
        let older = ordinary_binary(&path, "0000000000000011", 1);
        let newest = ordinary_binary(&path, "0000000000000012", 2);
        retention::finish_use(&cfg, &path, &source).unwrap();
        if protection == "unowned" {
            fs::remove_file(path.join(".buildfit-owner")).unwrap();
        }
        if protection == "invalid-source" {
            let fingerprint =
                path.join("debug/.fingerprint/fixture-0000000000000011/bin-fixture.json");
            fs::write(
                fingerprint,
                r#"{"features":"[]","target":1,"profile":2,"rustc":3}"#,
            )
            .unwrap();
        }
        let runtime = path.join("unrelated-live-resource");
        let receipt = pipeline::maintain_using(
            &cfg,
            &[(path.clone(), source)],
            "preflight",
            false,
            true,
            cfg.quota_gib * GIB,
            &|_, _| {
                let mut snapshot = quiet(&[], false)?;
                if protection == "consumer" {
                    snapshot.referenced_paths.insert(runtime.clone());
                }
                Ok(snapshot)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            older.exists(),
            protection != "none",
            "{protection}: {receipt:?}"
        );
        assert!(newest.exists());
        if protection == "none" {
            assert_eq!(receipt.removed[0].kind, artifacts::ArtifactKind::Binary);
        }
    }
}

#[test]
fn ordinary_binary_source_variants_and_mismatched_target_names_are_retained() {
    let (_t, mut cfg, source, path) = fixture();
    cfg.min_age_seconds = 3600;
    let older = ordinary_binary(&path, "0000000000000011", 1);
    let newest = ordinary_binary(&path, "0000000000000012", 2);
    retention::finish_use(&cfg, &path, &source).unwrap();
    let fingerprint = path.join("debug/.fingerprint/fixture-0000000000000012/bin-fixture.json");
    fs::write(
        &fingerprint,
        r#"{"features":"[]","target":1,"profile":2,"rustc":3,"path":5}"#,
    )
    .unwrap();
    let roots = [(path.clone(), source)];
    assert!(
        artifacts::measure(&cfg, &roots)
            .unwrap()
            .candidates
            .is_empty()
    );
    fs::rename(&fingerprint, fingerprint.with_file_name("bin-other.json")).unwrap();
    assert!(
        artifacts::measure(&cfg, &roots)
            .unwrap()
            .candidates
            .is_empty()
    );
    assert!(older.exists());
    assert!(newest.exists());
}

fn incremental_unit(target: &Path) -> PathBuf {
    let unit = target.join("debug/incremental/example-0000000000001");
    let session = unit.join("s-0000000001-0000001-0000000000000000000000001");
    fs::create_dir_all(&session).unwrap();
    fs::write(unit.join("s-0000000001-0000001.lock"), "").unwrap();
    fs::write(session.join("query-cache.bin"), [1u8; 4096]).unwrap();
    for entry in scan(target)
        .entries
        .iter()
        .filter(|entry| entry.path.starts_with(&unit))
    {
        fs::File::open(&entry.path)
            .unwrap()
            .set_times(
                fs::FileTimes::new()
                    .set_accessed(UNIX_EPOCH + Duration::from_secs(1))
                    .set_modified(UNIX_EPOCH + Duration::from_secs(1)),
            )
            .unwrap();
    }
    unit
}

#[test]
fn incremental_eviction_rechecks_locks_consumers_age_source_generation_and_closure() {
    for protection in [
        "none",
        "session-lock",
        "consumer",
        "pin",
        "reservation",
        "recent",
        "source",
        "generation",
        "changed",
        "external-link",
        "budget",
    ] {
        let (_t, mut cfg, source, path) = fixture();
        cfg.min_age_seconds = 3600;
        let unit = incremental_unit(&path);
        let payload = unit.join("s-0000000001-0000001-0000000000000000000000001/query-cache.bin");
        let session_lock = unit.join("s-0000000001-0000001.lock");
        retention::finish_use(&cfg, &path, &source).unwrap();
        let held = if protection == "session-lock" {
            Some(locks::Lock::acquire(&session_lock, false).unwrap())
        } else {
            None
        };
        if protection == "pin" {
            cfg.pins.push(path.clone());
        }
        if protection == "reservation" {
            lease::reserve(
                &cfg.state_dir,
                path.clone(),
                300,
                "fixture verification".into(),
            )
            .unwrap();
        }
        if protection == "recent" {
            fs::File::open(&payload)
                .unwrap()
                .set_times(fs::FileTimes::new().set_accessed(SystemTime::now()))
                .unwrap();
        }
        if protection == "external-link" {
            fs::hard_link(&payload, source.join("outside-unit")).unwrap();
        }
        if protection == "budget" {
            cfg.max_remove_gib = 0;
        }
        let calls = std::cell::Cell::new(0);
        let receipt = pipeline::maintain_using(
            &cfg,
            &[(path.clone(), source.clone())],
            "preflight",
            false,
            true,
            cfg.quota_gib * GIB,
            &|_, _| {
                calls.set(calls.get() + 1);
                if calls.get() == 2 {
                    match protection {
                        "source" => fs::write(source.join("src/lib.rs"), "pub fn changed() {}\n")?,
                        "generation" => retention::finish_use(&cfg, &path, &source)?,
                        "changed" => fs::File::open(&payload)?
                            .set_times(fs::FileTimes::new().set_accessed(SystemTime::now()))?,
                        _ => {}
                    }
                }
                let mut snapshot = quiet(&[], false)?;
                if protection == "consumer" {
                    snapshot
                        .referenced_paths
                        .insert(path.join("unrelated-live-resource"));
                }
                Ok(snapshot)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            payload.exists(),
            protection != "none",
            "{protection}: {receipt:?}"
        );
        assert!(session_lock.exists());
        assert!(path.join("debug/.cargo-lock").exists());
        assert!(path.join("debug/libfixture.rlib").exists());
        if protection == "none" {
            assert_eq!(receipt.retired_units.len(), 1, "{receipt:?}");
            assert!(receipt.retired_targets.is_empty());
        }
        drop(held);
    }
}

#[test]
fn session_fd_exemption_requires_the_verified_held_lock_identity() {
    use std::os::fd::AsRawFd;
    let (_t, _cfg, _source, target) = fixture();
    let unit = incremental_unit(&target);
    let path = unit.join("s-0000000001-0000001.lock");
    let unverified = fs::File::open(&path).unwrap();
    assert!(!locks::verified_session_fd(unverified.as_raw_fd(), &path));
    drop(unverified);
    let held = locks::Lock::acquire(&path, false).unwrap();
    let info = platform::file_info(&path).unwrap();
    assert!(held.matches(&info).unwrap());
    let fds: Vec<_> = fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let fd = entry.file_name().to_str()?.parse::<i32>().ok()?;
            locks::verified_session_fd(fd, &path).then_some(fd)
        })
        .collect();
    assert_eq!(fds.len(), 1);
    drop(held);
    assert!(!locks::verified_session_fd(fds[0], &path));
}

#[test]
fn dropped_coordination_guard_releases_record_lock_with_an_inherited_descriptor() {
    use std::os::fd::FromRawFd;
    let t = Temp::new();
    let path = t.0.join("coordination-lock");
    fs::write(&path, "").unwrap();
    let held = locks::Lock::acquire(&path, false).unwrap();
    let fd = fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            if fs::read_link(entry.path()).ok()? != path {
                return None;
            }
            entry.file_name().to_str()?.parse::<i32>().ok()
        })
        .next()
        .unwrap();
    let conflict = Command::new(env::current_exe().unwrap())
        .args(["--exact", "tests::record_lock_child_fixture", "--nocapture"])
        .env("BUILDFIT_TEST_RECORD_LOCK", &path)
        .env("BUILDFIT_TEST_EXPECT_RECORD_CONFLICT", "1")
        .output()
        .unwrap();
    assert!(conflict.status.success());
    let inherited = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    assert!(inherited >= 0);
    let inherited = unsafe { fs::File::from_raw_fd(inherited) };
    drop(held);
    let released = Command::new(env::current_exe().unwrap())
        .args(["--exact", "tests::record_lock_child_fixture", "--nocapture"])
        .env("BUILDFIT_TEST_RECORD_LOCK", &path)
        .output()
        .unwrap();
    assert!(
        released.status.success(),
        "{}",
        String::from_utf8_lossy(&released.stderr)
    );
    let next = locks::Lock::acquire(&path, false);
    assert!(
        next.is_ok(),
        "released guard retained an inherited record lock"
    );
    drop(inherited);
}
