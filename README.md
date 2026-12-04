# Buildfit

A Linux, macOS and Windows Cargo launcher with repository-wide output accounting, guarded retention and build admission. It retires old owned targets first, retaining the most recently used caches that fit the configured policy. After choosing an enforcement mode and installing the launcher, normal use remains a single command:

```sh
cargo build
cargo test
cargo xtask test
```

The launcher must be installed earlier on `PATH` than the real Cargo executable. Cargo itself does not interpret arbitrary metadata tables or provide a general pre-build hook. This tool interprets the policy and delegates to a separately configured real Cargo. Explicit calls to another Cargo executable bypass the launcher.

## Project configuration

Put the shared policy in the workspace root's `Cargo.toml`:

```toml
[workspace.metadata.buildfit]
quota-gib = 250
quota-enforcement = "strict"
low-water-percent = 80
reserve-gib = 150
stop-below-gib = 30
build-headroom-gib = 20
min-age-seconds = 3600
check-interval-seconds = 300
max-cleanup-seconds = 30
max-remove-gib = 40
worktrees = true
line-tables-only = true
```

Use `[package.metadata.buildfit]` for an independent package. Root-package settings override workspace settings; these override global defaults. Member-package metadata does not independently override the workspace-wide policy. Unknown keys and invalid thresholds fail before starting a build.

`quota-gib` is **one output budget across the invoking Cargo workspace and its qualified registered Git worktrees**, when `worktrees = true`. It is not multiplied by checkout or configuration, shared between unrelated repositories, or applied to every project under `allowed_roots`. With `worktrees = false`, only the invoking checkout participates. Discovery requires an approved, canonical in-checkout target with an existing parent on the source filesystem; ambiguous, external and separate build-directory layouts remain unqualified. A build whose own output layout cannot be qualified is refused.

All `*-gib` values use binary GiB (1 GiB = 1,073,741,824 bytes). Inventory includes allocated file and directory bytes, deduplicated by device and inode/file ID across the pool. Symlinks are accounted without following them. This is allocated-inode accounting, not logical file lengths or exclusive physical-extent accounting: shared reflink/compressed extents may be conservatively charged more than once. Existing unowned outputs, pins and live output count toward the budget even when they cannot be reclaimed.

`quota-enforcement = "strict"` is the default. **This release has no verified runtime filesystem quota backend on any platform, so strict mode refuses builds with `hard-quota-unavailable`.** It does not silently substitute an estimate. Filesystem/project quotas can provide a kernel ceiling, but this version does not provision or verify them. A manually configured external quota alone is not a supported Buildfit backend.

Users who explicitly accept cooperative limits can select `quota-enforcement = "admission"` (global spelling: `quota_enforcement = "admission"`). Before Cargo starts, Buildfit requires a complete fresh inventory plus other independent pipelines' live reservations and the requested `build-headroom-gib` to fit the quota. Maintenance attempts recovery toward `low-water-percent`, making room for that headroom. If protected, recent, unowned or oversized output, incomplete inspection, busy coordination or cleanup budgets prevent recovery, no build starts. The rejection identifies `quota-capacity-exceeded`, `quota-inventory-incomplete` or `quota-scope-unqualified`.

**Admission mode can exceed quota while Cargo runs.** Headroom is an estimate, not a kernel allocation limit; preflight and postflight cannot establish a continuous ceiling. Postflight measures again and attempts retention while protecting the just-built output. An unmet/unverifiable quota turns an otherwise successful pipeline into exit 75; a Cargo failure keeps its original exit code and diagnostics. Builds and consumers are never killed to recover quota.

`reserve-gib` is a separate physical free-space recovery target. `stop-below-gib` is the physical free-space admission floor after subtracting live reservations and requested headroom. Those checks continue to apply when maintenance cannot recover space. Reservations for quota admission are scoped to pipelines sharing qualified outputs; the free-space floor counts all live pipelines in the configured state directory conservatively. Admission, lease registration and reclamation use the same admission lock. Nested Cargo invocations recognize ancestor reservations instead of charging the same pipeline twice for their own admission. Other independent invocations conservatively count live nested reservations.

`line-tables-only` supplies `CARGO_PROFILE_DEV_DEBUG=line-tables-only` and `CARGO_PROFILE_TEST_DEBUG=line-tables-only` to subsequent Cargo invocations. Explicit environment overrides are preserved. This retains file/line backtraces and sacrifices detailed variable/type debugging. Set the project option to `false`, or explicitly set the profile debug environment value when full debug information is needed. Release settings and ongoing processes are unaffected.

## Installation

Build with an existing Cargo, then place the executable in a user-owned executable directory as `cargo-buildfit`. On Linux/macOS, create a `cargo` symlink to it in a directory earlier on `PATH` than Rustup. On Windows, copy the executable as `cargo.exe` into that user-owned launcher directory; keep `cargo-buildfit.exe` there for optional diagnostics. Set `real_cargo` to the original Cargo path; it must not point back at the launcher. Do not replace Rustup's executable.

Global configuration on Linux/macOS is read from `$XDG_CONFIG_HOME/cargo-buildfit/config.toml`, defaulting to `~/.config/cargo-buildfit/config.toml`. Windows defaults to `%APPDATA%/cargo-buildfit/config.toml`, with state under `%LOCALAPPDATA%/cargo-buildfit`; `XDG_CONFIG_HOME` can override the configuration base. `CARGO_BUILDFIT_CONFIG` selects another file. Global keys use snake_case:

```toml
real_cargo = "/path/to/original/cargo"
state_dir = "/path/to/guard-state"
maintenance_lock = "/path/to/shared-maintenance.lock"
receipt_dir = "/path/to/guard-receipts"
allowed_roots = ["/path/to/approved/checkouts"]
pins = ["/path/to/retained/target"]
privileged_probe = true
```

All roots and host paths must be absolute. Empty `allowed_roots` allows outputs inside the invoking repository's registered Git worktrees; a nonempty list restricts those roots further. Project metadata cannot change host paths, pins, probe privilege or the shared maintenance lock.

On Linux/macOS, all-user process visibility uses `sudo -n` for the executable's read-only `internal-probe` operation. No process or service is stopped. If privilege or visibility is unavailable, deletion is skipped and the free-space admission floor still applies. There is no automatic privilege setup or password prompt. State and receipts must be outside source checkouts.


## Automatic pipeline

1. Resolve global/project settings, Cargo metadata and registered worktrees. Inspect metadata with `--locked --offline`. Refuse an unqualified build layout or unsupported strict guarantee before starting Cargo.
2. Register a lease for the invoking target, not every historical worktree. Preflight may reclaim this launcher's idle target before delegation; other live pipelines, nested parents and all real consumers stay protected. The invoking target stays leased during Cargo and postflight. Validate leases by PID start time, boot identity and explicit expiry; stale lease files are retained but do not protect output or reserve capacity.
3. Acquire the shared maintenance lock without waiting. Inventory roots independently: `max-scan-files` bounds path visits **per target**, including directories and hard-link aliases before deduplication, with at most 64 qualified roots. `max-pool-scan-files` additionally bounds visits/retained entries across the whole invocation (default: 2,000,000); exhaustion retains the partial root and later roots until a rotated attempt. A separate shared inventory time window uses `max-cleanup-seconds`. Record every completed/incomplete root, limit, visits, stopping path and exact error. Incomplete roots grant no deletion authority and make the pool total a lower bound. Persist a rotating start cursor so slow roots cannot always monopolize that time window.
4. For positively owned targets, order whole-target retirement by the newest of the ownership record's pipeline-use time and regular output access/modification times. Apply the recent-use window and retire the oldest useful content first across worktrees and configurations. There is no mandatory latest copy per worktree/configuration. Recent owned targets use individual cleanup before incremental cache eviction. Unowned targets retain only the narrower superseded-test-executable policy. Individual cleanup keeps the newest executable for each checkout and full build configuration. On Linux, ordinary `bin-*.json` executables also require verified target ownership, a source identity and no consumer anywhere in the target. Other platforms retain their existing test-executable policy. Libraries and build-script output stay outside individual cleanup.
5. Protect pins, all live leases, compiler activity, installed entry points, executable/cwd/open-descriptor/mapped-file references and incomplete visibility. Recheck under admission and applicable Cargo locks. Capture Git/source reconstruction guards, repeat identity/consumer/source checks and never stop another process. Individual test cleanup also verifies the retained newest executable, fingerprint identity, Cargo lock identities and owned-target use generation. Linux rechecks executable and fingerprint access times before removal.
6. Unlink only exact manifest entries through directories opened without following symlinks. Verify target ownership and file/directory identity. Retain targets containing symlinks, special files, mount crossings (including same-device bind mounts), external hard-link aliases or Git-visible material. Internal hard-link aliases count once and can be retired together. Keep existing Cargo lock inodes and their ancestor directories so lock waiters continue coordinating.
7. On Linux, if headroom still requires recovery, evict cold incremental cache units in order of last use. Each unit is an exact `incremental/<crate-stable-id>` directory inside a verified owned target. Keep recent, working, unknown, externally hard-linked or locked units. Hold all session record locks and preserve their inodes. Recheck the unit snapshot after locking. Reuse the complete inventory, descriptor unlinks and target-wide consumer, source, generation, lease and pin guards. These are cache evictions that can require recompilation; they do not establish that a compilation is superseded. Partial eviction retains coordination files and reports its exact removed bytes.
8. Apply a separate removal time window and `max-remove-gib` byte budget. A partial retirement leaves the ownership record and coordination shell intact; the next cycle takes a fresh inventory and can resume. A single file exceeding the removal budget is retained with an explicit skip. Budgets are checked at removal checkpoints; inspection/hash operations can finish after a deadline, but another unlink is not started after it. Failed or incomplete inventories do not throttle subsequent attempts. Admission uses an accounting-only scan without executable/fingerprint parsing. Admission-lock contention fails explicitly with a retry reason rather than proceeding without coordination.
9. Under the admission lock, freshly measure the entire qualified pool, check quota reservations and physical free space, record the reservation, and prepare the invoking target. Delegate to real Cargo, preserving its output. Run postflight retention and report exact receipts, including measured quota status and partial retirements.

The recent-use window uses the newest executable/fingerprint access or modification time, plus live consumer and lease checks. Linux scanner reads use `O_NOATIME` so observation does not artificially refresh candidates. macOS uses non-symlink reads and captures freshness before reading; the filesystem may update access times during inspection, which conservatively postpones later cleanup. `relatime` and `noatime` can make access times approximate; age alone never authorizes deletion.

## Preservation scope

Whole-target ownership starts only when Buildfit creates a previously absent target directory in a qualified layout. Its private state record binds the canonical source and target paths, device and directory inode, plus a matching single-link `.buildfit-owner` marker and token; inode reuse alone cannot establish ownership. Usage is timestamped at both pipeline start and completion, including no-op builds, and its generation is rechecked under the admission lock. The marker, Cargo lock inodes and `CACHEDIR.TAG` are retained. Such a directory is dedicated compiler output: libraries, application/test executables, objects, build-script output and incremental caches may all be retired. Keep databases, fixtures, models, reports and other durable user data outside these owned targets, or pin them. State, receipts and the maintenance lock must stay outside the target.

**Existing directories, even empty ones, are never silently adopted.** A missing, corrupt or replaced ownership record/marker retains the complete target. Records are atomically persisted and synced. A crash between directory creation and durable enrollment can leave an unowned directory; subsequent invocations report it, keep counting it, and do not automatically adopt it. Old installations' unowned targets continue to permit only positively identified superseded single-link Cargo test executables, keeping the newest executable per checkout/configuration and preserving unknown files, libraries, incremental output and runtime support. Those retained bytes still count; a pool that cannot fit is refused rather than declared compliant. This release provides no automatic conversion or destructive purge of legacy targets.

Whole-target retirement is qualified on Linux with `STATX_MNT_ID`, `openat2` and OFD record-lock support. Each complete inventory and final descriptor resolution stays within the source/target mount boundary, using `RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS`; unsupported checks retain output. Mount IDs are checked in the current namespace, not persisted as cross-boot ownership identities. This uses verified manifest unlinks, including the launcher's own descriptor and mapping guards. macOS and Windows retain complete targets with an explicit unsupported-retirement reason; their existing individually verified test-executable paths remain available. Neither whole worktrees nor unrelated shared dependency caches are deleted, and `cargo clean` is never invoked by retention.

On macOS, consumer inspection uses the native process list, PID start time and boot-session UUID, plus bounded `lsof` inventories for executable mappings, mapped files, working directories and open descriptors. Installed entry checks cover system and user LaunchAgents/LaunchDaemons, application `Info.plist` and `Contents/MacOS` entry points, and standard installed command symlinks. Binary and XML property lists are decoded with the native Core Foundation property-list parser. A visible process missing from the inventory, inaccessible process, failed helper or incomplete scan blocks deletion. Verified zombies have already released file references. Darwin uses its shared flock/record-lock conflict domain; Linux acquires both lock namespaces. Unowned targets retain Mach-O objects, libraries, bundles and dSYM output. Universal test executables qualify only when every bounded, nonoverlapping slice is executable.

On Windows, native `LockFileEx` locks coordinate Cargo/maintenance and file IDs, allocation sizes and timestamps come from native handles. Read-only CIM/registry/shortcut inspection checks active compiler activity, installed services, scheduled tasks, loaded-user startup/application entries, profile startup/desktop entries and installed symlinks. Unknown compiler output scope protects the whole qualified pool. Insufficient visibility retains output. Reparse ancestors, including junctions, are rejected. The final deletion holds directory handles against rename, opens the exact executable without sharing, revalidates its identity and uses classic delete disposition. Live handles, images or mapped sections can veto deletion in the kernel. POSIX/forced deletion flags are never used. PE libraries, PDB files, objects and unknown output are retained. Native qualification covers Windows 11 x64 with the GNU Rust target; MSVC execution is not independently qualified.

Protected or unowned content can leave the measured pool over quota. Receipts expose `pool_inventory_complete`, per-root `inventory`, `quota_bytes`, `quota_met`, skips, `retired_targets` and `retired_units`. `quota_met` describes a complete measured snapshot adjusted for observed removals, not a continuous runtime guarantee. An incomplete pool never reports quota success. Installed-wrapper scripts and symlinks in the standard scanned locations are checked; arbitrary application-specific deployment paths should also be pinned explicitly. Consumer visibility is a point-in-time check under cooperative Cargo/maintenance locks, not a kernel-level exclusion against unrelated future file opens.

Builds that invoke an absolute real Cargo path bypass the launcher. Cargo `--config` invocations are delegated but their output layout is not qualified for deletion in this version. Different output volumes and externally configured build-directory layouts require qualification before extending cleanup scope.

## Diagnostics

These are optional; normal builds require no separate maintenance command:

```sh
cargo buildfit status
cargo buildfit clean
cargo buildfit reserve /path/to/target 3600 "pending regression verification"
```

`status` measures and records a nondeleting receipt; it does not update the maintenance throttle with hypothetical removal. `clean` uses the same quota and reserve policy. A reservation lasts at most one day and includes a reason. Pins provide indefinite explicit retention. Reservations are useful for external consumers between build invocations; ordinary active pipelines create their own leases automatically.

## Verification

```sh
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
```

The Unix ignored consumer-lifecycle tests require passwordless sudo and can be included with `cargo test --all-targets -- --include-ignored`. They use owned temporary fixtures to verify open descriptors and mappings protect output, then check legacy executable cleanup and whole-owned-target retirement after release while source and Cargo lock identity survive. Other regressions cover tiny inventory/retirement budgets, incomplete-root attribution and independent progress, multi-worktree recency, pins, active/stale leases, symlink/path replacement, internal/external hard links, partial-retirement recovery, concurrent quota reservations, strict refusal, ownership marker loss, use-generation races, source-guard failures, nested Git repositories, shared inventory exhaustion, policy precedence and Cargo failure propagation. No destructive retention test uses a real project target.

Windows unit tests run with `cargo test --all-targets`. They qualify native file identity/deletion, open and mapped consumers, junctions, hard links, byte-range locks, lease replacement, process/boot identity, PE validation and admission. A Windows installation needs the same project policy and a working original Cargo/toolchain; installing metadata alone never installs the launcher. Each worktree keeps its own output directory; this release does not configure a shared target or compiler cache.
