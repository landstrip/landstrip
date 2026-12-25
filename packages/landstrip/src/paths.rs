// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

pub(crate) mod glob;

pub(crate) use glob::{GlobPattern, NormalizePatterns, OverridesDeny};

pub(crate) fn open_regular_file(path: &Path, kind: &str) -> io::Result<fs::File> {
    let mut options = fs::File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO can block during open, before we can check its type.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let not_regular = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected a regular {kind} file"),
        )
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};
        if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
            return Err(not_regular());
        }
    }
    if !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    Ok(file)
}

pub(crate) trait PathExt {
    fn is_under(&self, root: impl AsRef<Path>) -> bool;
    fn is_strictly_under(&self, root: impl AsRef<Path>) -> bool;

    fn is_under_any<I>(&self, roots: I) -> bool
    where
        I: IntoIterator,
        I::Item: AsRef<Path>,
    {
        roots.into_iter().any(|root| self.is_under(root))
    }

    fn normalize(&self) -> PathBuf;
    fn clean_lexically(&self) -> PathBuf;
    fn join_clean(&self, relative: impl AsRef<Path>) -> PathBuf;
    fn canonicalize_existing_prefix(&self) -> PathBuf;
    fn spellings(&self) -> impl Iterator<Item = PathBuf>;
}

impl PathExt for Path {
    fn is_under(&self, root: impl AsRef<Path>) -> bool {
        self.starts_with(root)
    }

    fn is_strictly_under(&self, root: impl AsRef<Path>) -> bool {
        let root = root.as_ref();
        self.starts_with(root) && self != root
    }

    fn canonicalize_existing_prefix(&self) -> PathBuf {
        if let Ok(canonical) = fs::canonicalize(self) {
            return canonical;
        }

        // Each parent is a prefix of self. Borrow the missing suffix only
        // after finding a canonical ancestor instead of collecting its names.
        let mut prefix = self.components();
        while let Some(Component::Normal(_)) = prefix.next_back() {
            let existing = prefix.as_path();
            if existing.as_os_str().is_empty() {
                break;
            }
            if let Ok(mut canonical) = fs::canonicalize(existing) {
                canonical.extend(self.components().skip(prefix.count()));
                return canonical;
            }
        }

        self.clean_lexically()
    }

    fn normalize(&self) -> PathBuf {
        if cfg!(not(target_os = "macos")) {
            return self.canonicalize_existing_prefix();
        }

        self.clean_lexically()
    }

    fn clean_lexically(&self) -> PathBuf {
        let cleaned = path_clean::clean(self);
        if cleaned == Path::new(".") {
            PathBuf::new()
        } else {
            cleaned
        }
    }

    fn join_clean(&self, relative: impl AsRef<Path>) -> PathBuf {
        let cleaned = relative.as_ref().clean_lexically();
        if cleaned.as_os_str().is_empty() {
            self.clean_lexically()
        } else {
            self.join(cleaned).clean_lexically()
        }
    }

    fn spellings(&self) -> impl Iterator<Item = PathBuf> {
        #[cfg(target_os = "macos")]
        {
            let lexical = self.clean_lexically();
            let canonical = self.canonicalize_existing_prefix().clean_lexically();
            let alias = (canonical != lexical).then_some(canonical);
            std::iter::once(lexical).chain(alias)
        }
        #[cfg(not(target_os = "macos"))]
        {
            std::iter::once(self.canonicalize_existing_prefix().clean_lexically())
        }
    }
}

pub(crate) trait NormalizeRoots {
    #[cfg(any(target_os = "linux", target_os = "windows", feature = "selftest"))]
    fn normalize_roots(&mut self);
    fn sort_and_dedup(&mut self);

    #[cfg(target_os = "windows")]
    fn retain_windows_allow_roots(&mut self);

    #[cfg(target_os = "windows")]
    fn retain_windows_deny_roots(&mut self);
}

impl NormalizeRoots for Vec<PathBuf> {
    #[cfg(any(target_os = "linux", target_os = "windows", feature = "selftest"))]
    fn normalize_roots(&mut self) {
        for path in self.iter_mut() {
            *path = path.clean_lexically();
        }
        self.sort_and_dedup();
    }

    fn sort_and_dedup(&mut self) {
        self.sort_unstable();
        self.dedup();
    }

    #[cfg(target_os = "windows")]
    fn retain_windows_allow_roots(&mut self) {
        self.retain(|path| path.try_exists().unwrap_or(false));
    }

    #[cfg(target_os = "windows")]
    fn retain_windows_deny_roots(&mut self) {
        self.retain(|path| path.parent().is_some() && path.try_exists().unwrap_or(true));
    }
}
