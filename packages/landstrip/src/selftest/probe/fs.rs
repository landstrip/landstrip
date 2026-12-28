// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(unix)]
use super::{CPath, OsResult};
use super::{ProbeError, ProbeResult};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::io;
use std::io::Write;
use std::path::{Path, PathBuf};

#[allow(clippy::unsafe_derive_deserialize)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FsProbe {
    Read {
        path: PathBuf,
    },
    Write {
        path: PathBuf,
        data: String,
    },
    CreateExcl {
        path: PathBuf,
        data: String,
    },
    Truncate {
        path: PathBuf,
        len: u64,
    },
    Mkdir {
        path: PathBuf,
        parents: bool,
    },
    Rmdir {
        path: PathBuf,
        recursive: bool,
    },
    Unlink {
        path: PathBuf,
    },
    Rename {
        from: PathBuf,
        to: PathBuf,
    },
    #[cfg(unix)]
    Link {
        src: PathBuf,
        dst: PathBuf,
        follow: bool,
    },
    #[cfg(unix)]
    Symlink {
        target: PathBuf,
        link: PathBuf,
    },
    #[cfg(unix)]
    Chmod {
        path: PathBuf,
        mode: u32,
        via: ChmodVia,
    },
    #[cfg(unix)]
    Utimens {
        path: PathBuf,
    },
    #[cfg(target_os = "linux")]
    Xattr {
        path: PathBuf,
        op: XattrOp,
    },
    #[cfg(target_os = "linux")]
    Openat2 {
        dir: PathBuf,
    },
    #[cfg(target_os = "linux")]
    IoSurface {
        dir: PathBuf,
    },
    #[cfg(unix)]
    OpenFds {
        write: bool,
    },
    #[cfg(linux_supported)]
    RecycleFd {
        first: PathBuf,
        second: PathBuf,
        prefix: u8,
        port: u16,
        tag: u64,
    },
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum ChmodVia {
    Fd,
    #[cfg(target_os = "linux")]
    NoFollow,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum XattrOp {
    List,
    LList,
    FList,
    Set,
    FRemove,
}

impl FsProbe {
    /// Runs the probe and returns any bytes observed by the worker.
    pub fn run(&self) -> ProbeResult<Vec<u8>> {
        match self {
            Self::Read { path } => return fs::read(path).map_err(ProbeError::Denied),
            Self::Write { path, data } => fs::write(path, data).map_err(ProbeError::Denied),
            Self::CreateExcl { path, data } => OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .and_then(|mut file| file.write_all(data.as_bytes()))
                .map_err(ProbeError::Denied),
            Self::Truncate { path, len } => Self::truncate(path, *len),
            Self::Mkdir { path, parents } => if *parents {
                fs::create_dir_all(path)
            } else {
                fs::create_dir(path)
            }
            .map_err(ProbeError::Denied),
            Self::Rmdir { path, recursive } => if *recursive {
                fs::remove_dir_all(path)
            } else {
                fs::remove_dir(path)
            }
            .map_err(ProbeError::Denied),
            Self::Unlink { path } => fs::remove_file(path).map_err(ProbeError::Denied),
            Self::Rename { from, to } => fs::rename(from, to).map_err(ProbeError::Denied),
            #[cfg(unix)]
            Self::Link { src, dst, follow } => Self::link(src, dst, *follow),
            #[cfg(unix)]
            Self::Symlink { target, link } => {
                std::os::unix::fs::symlink(target, link).map_err(ProbeError::Denied)
            }
            #[cfg(unix)]
            Self::Chmod { path, mode, via } => Self::chmod(path, *mode, *via),
            #[cfg(unix)]
            Self::Utimens { path } => Self::utimens(path),
            #[cfg(target_os = "linux")]
            Self::Xattr { path, op } => return Self::xattr(path, *op),
            #[cfg(target_os = "linux")]
            Self::Openat2 { dir } => Self::openat2(dir),
            #[cfg(target_os = "linux")]
            Self::IoSurface { dir } => Self::io_surface(dir),
            #[cfg(unix)]
            Self::OpenFds { write } => return Self::open_fds(*write),
            #[cfg(linux_supported)]
            Self::RecycleFd {
                first,
                second,
                prefix,
                port,
                tag,
            } => return Self::recycle_fd(first, second, *prefix, *port, *tag),
        }?;
        Ok(Vec::new())
    }

    #[cfg(linux_supported)]
    fn recycle_fd(
        first: &Path,
        second: &Path,
        prefix: u8,
        port: u16,
        tag: u64,
    ) -> ProbeResult<Vec<u8>> {
        use std::io::Read;
        use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
        use std::os::fd::AsRawFd;
        use std::time::Duration;

        const MAX_FILE_BYTES: u64 = 256;

        let mut original = File::open(first)?;
        let slot = original.as_raw_fd();
        let mut retained = File::open(second)?;
        let mut retained_bytes = vec![0; usize::from(prefix)];
        retained.read_exact(&mut retained_bytes)?;
        let mut output = Vec::new();
        (&mut original)
            .take(MAX_FILE_BYTES)
            .read_to_end(&mut output)?;
        drop(original);

        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let timeout = Duration::from_secs(3);
        let mut socket = TcpStream::connect_timeout(&addr.into(), timeout)?;
        if socket.as_raw_fd() != slot {
            return Err(ProbeError::broken(
                "socket did not reuse the closed file fd",
            ));
        }
        socket.set_write_timeout(Some(timeout))?;
        socket.write_all(&tag.to_be_bytes())?;
        drop(socket);

        // A fresh open must start at zero without moving the retained offset.
        let reopened = File::open(second)?;
        if reopened.as_raw_fd() != slot {
            return Err(ProbeError::broken(
                "file did not reuse the closed socket fd",
            ));
        }
        reopened.take(MAX_FILE_BYTES).read_to_end(&mut output)?;
        retained
            .take(MAX_FILE_BYTES)
            .read_to_end(&mut retained_bytes)?;
        output.extend(retained_bytes);
        Ok(output)
    }

    #[cfg(unix)]
    fn truncate(path: &Path, len: u64) -> ProbeResult {
        let len = libc::off_t::try_from(len).map_err(io::Error::other)?;
        let path = path.c_path()?;
        unsafe { libc::truncate(path.as_ptr(), len) }
            .os_result()
            .map_err(ProbeError::Denied)?;
        Ok(())
    }

    #[cfg(not(unix))]
    fn truncate(path: &Path, len: u64) -> ProbeResult {
        OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|file| file.set_len(len))
            .map_err(ProbeError::Denied)
    }

    #[cfg(unix)]
    fn link(src: &Path, dst: &Path, follow: bool) -> ProbeResult {
        let flags = if follow { libc::AT_SYMLINK_FOLLOW } else { 0 };
        let (src, dst) = (src.c_path()?, dst.c_path()?);
        unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                src.as_ptr(),
                libc::AT_FDCWD,
                dst.as_ptr(),
                flags,
            )
        }
        .os_result()
        .map_err(ProbeError::Denied)?;
        Ok(())
    }

    #[cfg(unix)]
    fn chmod(path: &Path, mode: u32, via: ChmodVia) -> ProbeResult {
        use std::os::unix::fs::PermissionsExt;
        match via {
            ChmodVia::Fd => File::open(path)
                .map_err(ProbeError::Denied)?
                .set_permissions(fs::Permissions::from_mode(mode))
                .map_err(ProbeError::Denied),
            #[cfg(target_os = "linux")]
            ChmodVia::NoFollow => {
                let path = path.c_path()?;
                unsafe {
                    libc::syscall(
                        syscalls::Sysno::fchmodat2 as libc::c_long,
                        libc::AT_FDCWD,
                        path.as_ptr(),
                        mode,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                }
                .os_result()
                .map_err(ProbeError::denied_on(&[
                    libc::EOPNOTSUPP,
                    libc::EACCES,
                    libc::EPERM,
                ]))?;
                Ok(())
            }
        }
    }

    #[cfg(unix)]
    fn utimens(path: &Path) -> ProbeResult {
        use std::os::fd::AsRawFd;
        let file = File::open(path).map_err(ProbeError::Denied)?;
        let time = libc::timespec {
            tv_sec: 1_700_000_000,
            tv_nsec: 0,
        };
        let times = [time, time];
        unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) }
            .os_result()
            .map_err(ProbeError::Denied)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn xattr(path: &Path, op: XattrOp) -> ProbeResult<Vec<u8>> {
        use xattr::FileExt;
        const NAME: &str = "user.landstrip-test";
        match op {
            XattrOp::List | XattrOp::LList | XattrOp::FList => {
                let file;
                let c_path;
                let target = if matches!(op, XattrOp::FList) {
                    file = File::open(path)?;
                    XattrList::Fd(&file)
                } else {
                    c_path = path.c_path()?;
                    XattrList::Path(&c_path, matches!(op, XattrOp::List))
                };
                let mut names = [0_u8; 256];
                let len = target.read(&mut []).map_err(ProbeError::Denied)?;
                let filled = target.read(&mut names).map_err(ProbeError::Denied)?;
                if filled != len {
                    return Err(ProbeError::broken("xattr list size changed between calls"));
                }
                let found = names
                    .get(..filled)
                    .unwrap_or_default()
                    .split(|byte| *byte == 0)
                    .any(|name| name == NAME.as_bytes());
                Ok(if found { "found" } else { "absent" }.into())
            }
            XattrOp::Set => {
                xattr::set_deref(path, NAME, b"updated").map_err(ProbeError::Denied)?;
                Ok(Vec::new())
            }
            XattrOp::FRemove => {
                let file = File::open(path)?;
                file.remove_xattr(NAME).map_err(ProbeError::Denied)?;
                Ok(Vec::new())
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn openat2(root: &Path) -> ProbeResult {
        use landstrip_linux::path_resolution::openat2;
        use linux_raw_sys::general::{
            RESOLVE_BENEATH, RESOLVE_IN_ROOT, RESOLVE_NO_SYMLINKS, open_how,
        };
        use nix::fcntl::{OFlag, open};
        use nix::sys::stat::Mode;
        use std::os::fd::AsRawFd;

        let link = root.join("oa2_link");
        fs::write(root.join("oa2_target.txt"), b"openat2-ok")?;
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink("oa2_target.txt", &link)?;
        let dir = File::open(root)?;

        let probe = |path, resolve: u32| {
            let how = open_how {
                flags: 0,
                mode: 0,
                resolve: u64::from(resolve),
            };
            openat2(dir.as_raw_fd(), path, &how)
        };
        let expect_errno = |result, errno: i32, what: &str| match result {
            Err(error) if error == syscalls::Errno::new(errno) => Ok(()),
            _ => Err(ProbeError::broken(what)),
        };
        expect_errno(
            probe(c"oa2_link", RESOLVE_NO_SYMLINKS),
            libc::ELOOP,
            "RESOLVE_NO_SYMLINKS did not fail with ELOOP",
        )?;
        expect_errno(
            probe(c"../open/readme.txt", RESOLVE_BENEATH),
            libc::EXDEV,
            "RESOLVE_BENEATH did not fail with EXDEV",
        )?;
        drop(
            probe(c"/oa2_target.txt", RESOLVE_IN_ROOT)
                .map_err(|errno| io::Error::from_raw_os_error(errno.into_raw()))?,
        );
        open(&link, OFlag::O_PATH | OFlag::O_NOFOLLOW, Mode::empty()).map_err(io::Error::from)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn io_surface(dir: &Path) -> ProbeResult {
        use nix::fcntl::{FcntlArg, SealFlag, fcntl};
        use nix::sys::memfd::{MFdFlags, memfd_create};
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(dir.join("io_vec.bin"))?;
        if pwritev2_at_start(&file, [b"hello-", b"world!"])? != 12 {
            return Err(ProbeError::broken("pwritev2 short write"));
        }
        let mut read_buf = [0_u8; 12];
        let read = preadv2_at_start(&file, &mut read_buf)?;
        if read != 12 || &read_buf != b"hello-world!" {
            return Err(ProbeError::broken("preadv2 returned wrong data"));
        }
        file.sync_all()?;
        file.sync_data()?;
        let fd = memfd_create(
            c"selftest-mfd",
            MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING,
        )
        .map_err(io::Error::from)?;
        let mut memfd = File::from(fd);
        if memfd.write(b"seal-test")? != 9 {
            return Err(ProbeError::broken("memfd short write"));
        }
        fcntl(&memfd, FcntlArg::F_ADD_SEALS(SealFlag::F_SEAL_WRITE)).map_err(io::Error::from)?;
        Ok(())
    }

    #[cfg(unix)]
    fn open_fds(write: bool) -> ProbeResult<Vec<u8>> {
        let mut open = Vec::new();
        for fd in (3..=12).chain([5000, 5001]) {
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                continue;
            }
            open.push(fd.to_string());
            if write {
                let marker = format!("fd{fd};");
                unsafe { libc::write(fd, marker.as_ptr().cast(), marker.len()) }.os_result()?;
            }
        }
        Ok(format!("open={}", open.join(",")).into_bytes())
    }
}

#[cfg(target_os = "linux")]
enum XattrList<'a> {
    Path(&'a std::ffi::CStr, bool),
    Fd(&'a File),
}

#[cfg(target_os = "linux")]
impl XattrList<'_> {
    fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        use std::os::fd::AsRawFd;

        let len = buffer.len();
        let output = if len == 0 {
            std::ptr::null_mut()
        } else {
            buffer.as_mut_ptr()
        };
        // SAFETY: the target is either a live file descriptor or a NUL-terminated
        // path, and the output is writable for len bytes (null for a size query).
        let result = unsafe {
            match *self {
                Self::Path(path, true) => libc::listxattr(path.as_ptr(), output.cast(), len),
                Self::Path(path, false) => libc::llistxattr(path.as_ptr(), output.cast(), len),
                Self::Fd(file) => libc::flistxattr(file.as_raw_fd(), output.cast(), len),
            }
        };
        usize::try_from(result.os_result()?).map_err(io::Error::other)
    }
}

#[cfg(target_os = "linux")]
fn pwritev2_at_start(file: &File, buffers: [&[u8]; 2]) -> io::Result<libc::ssize_t> {
    use std::io::IoSlice;
    use std::os::fd::AsRawFd;

    let vectors = buffers.map(IoSlice::new);
    // SAFETY: IoSlice is ABI-compatible with iovec; both buffers live through
    // the syscall and pwritev2 does not modify them.
    unsafe { libc::pwritev2(file.as_raw_fd(), vectors.as_ptr().cast(), 2, 0, 0) }.os_result()
}

#[cfg(target_os = "linux")]
fn preadv2_at_start(file: &File, buffer: &mut [u8]) -> io::Result<libc::ssize_t> {
    use std::os::fd::AsRawFd;

    let vector = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    // SAFETY: one live iovec describes the exclusively borrowed writable buffer.
    unsafe { libc::preadv2(file.as_raw_fd(), &raw const vector, 1, 0, 0) }.os_result()
}
