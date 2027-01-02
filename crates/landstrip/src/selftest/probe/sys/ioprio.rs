// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Per-thread I/O priority and inheritance, compared with the host by `compat`.

use super::{OsResult, ProbeError, ProbeResult};
use nix::unistd::{getpgrp, getpid, gettid, getuid};
use std::io;

const PROCESS: i32 = 1;
const GROUP: i32 = 2;
const USER: i32 = 3;
const REAL_TIME: i32 = 1 << 13;
const BEST_EFFORT: i32 = 2 << 13;
const IDLE: i32 = 3 << 13;

fn get_raw(which: u64, who: u64) -> io::Result<libc::c_long> {
    // SAFETY: ioprio_get takes two integer arguments, neither a pointer.
    unsafe { libc::syscall(libc::SYS_ioprio_get, which, who) }.os_result()
}

fn set_raw(which: u64, who: u64, priority: u64) -> io::Result<libc::c_long> {
    // SAFETY: ioprio_set takes three integer arguments, none a pointer.
    unsafe { libc::syscall(libc::SYS_ioprio_set, which, who, priority) }.os_result()
}

pub(in crate::selftest::probe) fn get(which: i32, who: i32) -> io::Result<libc::c_long> {
    get_raw(
        u64::from(which.cast_unsigned()),
        u64::from(who.cast_unsigned()),
    )
}

pub(in crate::selftest::probe) fn set(
    which: i32,
    who: i32,
    priority: i32,
) -> io::Result<libc::c_long> {
    set_raw(
        u64::from(which.cast_unsigned()),
        u64::from(who.cast_unsigned()),
        u64::from(priority.cast_unsigned()),
    )
}

fn expect(who: i32, priority: i32) -> ProbeResult {
    if get(PROCESS, who)? != libc::c_long::from(priority) {
        return Err(ProbeError::broken("unexpected per-thread I/O priority"));
    }
    Ok(())
}

fn inheritance() -> ProbeResult {
    set(PROCESS, 0, BEST_EFFORT | 4)?;
    let main = gettid().as_raw();
    std::thread::spawn(move || {
        expect(0, BEST_EFFORT | 4)?;
        expect(gettid().as_raw(), BEST_EFFORT | 4)?;
        expect(main, BEST_EFFORT | 4)?;
        set(PROCESS, 0, IDLE)?;
        expect(0, IDLE)?;
        expect(main, BEST_EFFORT | 4)?;
        set(PROCESS, main, BEST_EFFORT | 6)?;
        expect(0, IDLE)
    })
    .join()
    .map_err(|_| ProbeError::broken("I/O priority thread panicked"))??;
    expect(0, BEST_EFFORT | 6)?;

    let child = unsafe { libc::fork() }.os_result()?;
    if child == 0 {
        let checked = (|| {
            expect(0, BEST_EFFORT | 6)?;
            set(PROCESS, 0, BEST_EFFORT | 7)?;
            expect(0, BEST_EFFORT | 7)
        })();
        unsafe { libc::_exit(i32::from(checked.is_err())) };
    }
    let mut status = 0;
    unsafe { libc::waitpid(child, &raw mut status, 0) }.os_result()?;
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err(ProbeError::broken(
            "child lost or shared its parent's I/O priority",
        ));
    }
    expect(0, BEST_EFFORT | 6)
}

pub(super) fn run() -> ProbeResult<Vec<u8>> {
    for priority in [IDLE, BEST_EFFORT | 4, 0] {
        set(PROCESS, 0, priority)?;
        expect(0, priority)?;
        expect(getpid().as_raw(), priority)?;
    }
    // Group/user reads may include other tasks, so compare selector aliases,
    // not their environment-dependent aggregate priority with the host's.
    for (which, who) in [
        (GROUP, getpgrp().as_raw()),
        (USER, getuid().as_raw().cast_signed()),
    ] {
        if who <= 0 && which == GROUP {
            return Err(ProbeError::broken(
                "I/O priority group is outside the PID namespace",
            ));
        }
        if get(which, 0)? != get(which, who)? {
            return Err(ProbeError::broken("I/O priority selector aliases disagree"));
        }
    }
    inheritance()?;

    let mut errors = Vec::new();
    for (which, who) in [
        (0, 0),
        (-1, 0),
        (4, 0),
        (i32::MAX, 0),
        (PROCESS, -1),
        (GROUP, -1),
        (USER, -1),
    ] {
        for result in [get(which, who), set(which, who, BEST_EFFORT | 4)] {
            errors.push(result.map_err(|error| error.raw_os_error().unwrap_or(libc::EIO)));
        }
        expect(0, BEST_EFFORT | 6)?;
    }
    for priority in [-1, 1, REAL_TIME, 7 << 13] {
        let before = get(PROCESS, 0)?;
        let result = set(PROCESS, 0, priority);
        if result.is_err() && get(PROCESS, 0)? != before {
            return Err(ProbeError::broken(
                "failed I/O priority update changed state",
            ));
        }
        // The real-time class needs CAP_SYS_ADMIN or CAP_SYS_NICE, which a
        // privileged host has and the sandbox drops.
        if priority != REAL_TIME {
            errors.push(result.map_err(|error| error.raw_os_error().unwrap_or(libc::EIO)));
        }
        set(PROCESS, 0, BEST_EFFORT | 6)?;
    }
    let high = 1_u64 << 32;
    set_raw(high | 1, high, high | u64::from(IDLE.cast_unsigned()))?;
    expect(0, IDLE)?;
    let query = get_raw(high | 1, high)?;
    if query != libc::c_long::from(IDLE) {
        return Err(ProbeError::broken(
            "I/O priority arguments were not narrowed to int",
        ));
    }
    Ok(format!("self/group/user queries; updates; independent thread/fork inheritance; int ABI; invalid requests {errors:?}").into_bytes())
}
