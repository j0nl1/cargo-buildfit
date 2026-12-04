#[cfg(unix)]
mod unix {
    use anyhow::{Result, bail};
    use std::{
        fs::{File, OpenOptions},
        os::fd::AsRawFd,
        path::Path,
    };

    pub struct Lock {
        file: File,
        #[cfg(target_os = "linux")]
        session: Option<std::path::PathBuf>,
    }

    #[cfg(target_os = "linux")]
    type SessionHandles = std::collections::BTreeMap<i32, (u64, u128, std::path::PathBuf)>;

    #[cfg(target_os = "linux")]
    fn session_handles() -> &'static std::sync::Mutex<SessionHandles> {
        static HANDLES: std::sync::OnceLock<std::sync::Mutex<SessionHandles>> =
            std::sync::OnceLock::new();
        HANDLES.get_or_init(Default::default)
    }

    #[cfg(target_os = "linux")]
    pub fn verified_session_fd(fd: i32, path: &Path) -> bool {
        let Ok(guard) = session_handles().lock() else {
            return false;
        };
        let Some((device, inode, expected_path)) = guard.get(&fd) else {
            return false;
        };
        path == expected_path
            && crate::platform::file_info(path).is_ok_and(|info| {
                info.regular && !info.reparse && info.device == *device && info.inode == *inode
            })
    }

    impl Lock {
        pub fn matches(&self, expected: &crate::platform::FileInfo) -> Result<bool> {
            use std::os::unix::fs::MetadataExt;
            let info = self.file.metadata()?;
            let matches = info.is_file()
                && info.dev() == expected.device
                && u128::from(info.ino()) == expected.inode
                && info.nlink() == expected.links;
            #[cfg(target_os = "linux")]
            if let (true, Some(path)) = (matches, &self.session) {
                session_handles()
                    .lock()
                    .map_err(|_| anyhow::anyhow!("session handle registry unavailable"))?
                    .insert(
                        self.file.as_raw_fd(),
                        (expected.device, expected.inode, path.clone()),
                    );
            }
            Ok(matches)
        }
        pub fn acquire(path: &Path, create: bool) -> Result<Self> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(create)
                .truncate(false)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(path)?;
            if !file.metadata()?.is_file() {
                bail!("non-regular coordination file retained");
            }
            #[cfg(target_os = "linux")]
            let session = if crate::incremental::session_lock(path) {
                Some(path.canonicalize()?)
            } else {
                None
            };
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                bail!("maintenance or Cargo lock busy: {}", path.display());
            }
            // Darwin flock and record locks share the conflict domain. Holding both
            // would conflict with our own lock; Linux requires both namespaces.
            // OFD locks conflict with Cargo's POSIX locks but survive SourceGuard
            // closing another descriptor that happens to alias the same inode.
            #[cfg(target_os = "linux")]
            {
                let mut record: libc::flock = unsafe { std::mem::zeroed() };
                record.l_type = libc::F_WRLCK as _;
                record.l_whence = libc::SEEK_SET as _;
                if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &record) } != 0 {
                    // No guard exists yet. End the acquired flock before a
                    // concurrent fork can keep its duplicate description alive.
                    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) } != 0 {
                        eprintln!(
                            "buildfit: failed acquisition lock release failed: {}",
                            std::io::Error::last_os_error()
                        );
                    }
                    bail!(
                        "Cargo open-description record lock busy or unsupported: {}",
                        path.display()
                    );
                }
            }
            Ok(Self {
                file,
                #[cfg(target_os = "linux")]
                session,
            })
        }
    }
    use std::os::unix::fs::OpenOptionsExt;
    impl Drop for Lock {
        fn drop(&mut self) {
            #[cfg(target_os = "linux")]
            if let Ok(mut handles) = session_handles().lock() {
                handles.remove(&self.file.as_raw_fd());
            }
            // A concurrent fork can retain a duplicate until exec. Release the
            // record lock explicitly instead of waiting for the last descriptor.
            #[cfg(target_os = "linux")]
            {
                let mut record: libc::flock = unsafe { std::mem::zeroed() };
                record.l_type = libc::F_UNLCK as _;
                record.l_whence = libc::SEEK_SET as _;
                if unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_OFD_SETLK, &record) } != 0 {
                    eprintln!(
                        "buildfit: record lock release failed: {}",
                        std::io::Error::last_os_error()
                    );
                }
            }
            unsafe {
                libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}
#[cfg(unix)]
pub use unix::Lock;
#[cfg(target_os = "linux")]
pub use unix::verified_session_fd;

#[cfg(windows)]
mod windows {
    use anyhow::Result;
    use std::{fs::File, os::windows::io::AsRawHandle, path::Path};
    use windows_sys::Win32::{
        Foundation::{GENERIC_READ, GENERIC_WRITE},
        Storage::FileSystem::*,
        System::IO::OVERLAPPED,
    };
    pub struct Lock(File);
    impl Lock {
        pub fn matches(&self, expected: &crate::platform::FileInfo) -> Result<bool> {
            let info = crate::windows::file::info(&self.0)?;
            Ok(info.regular
                && !info.reparse
                && info.device == expected.device
                && info.inode == expected.inode
                && info.links == expected.links)
        }
        pub fn acquire(path: &Path, create: bool) -> Result<Self> {
            let file = crate::windows::file::open(
                path,
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                create,
            )?;
            let mut overlap: OVERLAPPED = unsafe { std::mem::zeroed() };
            if unsafe {
                LockFileEx(
                    file.as_raw_handle(),
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut overlap,
                )
            } == 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Self(file))
        }
    }
    impl Drop for Lock {
        fn drop(&mut self) {
            let mut overlap: OVERLAPPED = unsafe { std::mem::zeroed() };
            unsafe {
                UnlockFileEx(self.0.as_raw_handle(), 0, u32::MAX, u32::MAX, &mut overlap);
            }
        }
    }
}
#[cfg(windows)]
pub use windows::Lock;
