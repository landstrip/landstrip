// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Local sandbox account provisioning.

use super::state::{Account, NetworkMode, SecretWide};
use crate::host::windows::win32::{LocalSid, OsStatus, ToWideNul};
use anyhow::{Context, Result};
use chacha20::ChaCha20Rng;
use rand::SeedableRng;
use rand::distr::{Distribution, Uniform};
use std::io;
use std::ptr;
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NERR_Success, NetUserAdd, NetUserDel, UF_DONT_EXPIRE_PASSWD, UF_NORMAL_ACCOUNT,
    UF_PASSWD_CANT_CHANGE, UF_SCRIPT, USER_INFO_1, USER_PRIV_USER,
};
use windows_sys::Win32::Security::{LookupAccountNameW, SID_NAME_USE};
use zeroize::{Zeroize, Zeroizing};

const ACCOUNT_COMMENT: &str = "Landstrip restricted-user sandbox account";
const PASSWORD_BYTES: usize = 32;

impl Account {
    pub(super) fn provision(name: &str, network_mode: NetworkMode) -> Result<Self> {
        let password = Zeroizing::new(Self::random_password()?);
        Self::create(name, &password)?;

        let result = (|| {
            let sid = Self::lookup_sid(name)?;
            let encrypted_password = SecretWide::encrypt(&password)?;
            Ok(Account {
                name: name.to_owned(),
                sid,
                encrypted_password,
                network_mode,
            })
        })();
        drop(password);

        match result {
            Ok(account) => Ok(account),
            Err(error) => match Self::remove(name) {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(error.context(format!(
                    "remove incomplete sandbox account: {cleanup_error:#}"
                ))),
            },
        }
    }

    pub(super) fn remove(name: &str) -> Result<()> {
        let name = name.to_wide_nul();
        let status = unsafe { NetUserDel(ptr::null(), name.as_ptr()) };
        if status == NERR_Success || status == 2221 {
            return Ok(());
        }
        Err(OsStatus::from_code(status)).with_context(|| {
            format!(
                "delete sandbox account {}",
                String::from_utf16_lossy(&name[..name.len().saturating_sub(1)])
            )
        })
    }

    pub(super) fn lookup_sid(name: &str) -> Result<String> {
        let name = name.to_wide_nul();
        let mut sid_size = 0;
        let mut domain_size = 0;
        let mut sid_use: SID_NAME_USE = 0;
        unsafe {
            LookupAccountNameW(
                ptr::null(),
                name.as_ptr(),
                ptr::null_mut(),
                &raw mut sid_size,
                ptr::null_mut(),
                &raw mut domain_size,
                &raw mut sid_use,
            );
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER.cast_signed()) {
            return Err(error).context("query sandbox account SID size");
        }

        let mut sid = vec![0_u8; sid_size as usize];
        let mut domain = vec![0_u16; domain_size as usize];
        if unsafe {
            LookupAccountNameW(
                ptr::null(),
                name.as_ptr(),
                sid.as_mut_ptr().cast(),
                &raw mut sid_size,
                domain.as_mut_ptr(),
                &raw mut domain_size,
                &raw mut sid_use,
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("query sandbox account SID");
        }

        unsafe { LocalSid::format(sid.as_mut_ptr().cast()) }.context("format sandbox account SID")
    }

    pub(super) fn random_identifier<const N: usize>() -> Result<String> {
        let mut random = [0; N];
        Self::fill_random(&mut random)?;
        Ok(hex::encode(random))
    }

    fn create(name: &str, password: &str) -> Result<()> {
        let mut name_wide = name.to_wide_nul();
        let mut password_wide = password.to_wide_nul();
        let mut comment = ACCOUNT_COMMENT.to_wide_nul();
        let mut user = USER_INFO_1 {
            usri1_name: name_wide.as_mut_ptr(),
            usri1_password: password_wide.as_mut_ptr(),
            usri1_password_age: 0,
            usri1_priv: USER_PRIV_USER,
            usri1_home_dir: ptr::null_mut(),
            usri1_comment: comment.as_mut_ptr(),
            usri1_flags: UF_SCRIPT
                | UF_NORMAL_ACCOUNT
                | UF_DONT_EXPIRE_PASSWD
                | UF_PASSWD_CANT_CHANGE,
            usri1_script_path: ptr::null_mut(),
        };
        let mut parameter_error = 0;
        let status = unsafe {
            NetUserAdd(
                ptr::null(),
                1,
                (&raw mut user).cast(),
                &raw mut parameter_error,
            )
        };
        password_wide.zeroize();
        if status != NERR_Success {
            return Err(OsStatus::from_code(status))
                .with_context(|| format!("create sandbox account (field {parameter_error})"));
        }
        Ok(())
    }

    fn random_password() -> Result<String> {
        const ALPHABET: &[u8] =
            b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_+";
        let mut seed = Zeroizing::new(<ChaCha20Rng as SeedableRng>::Seed::default());
        Self::fill_random(seed.as_mut())?;
        let mut rng = ChaCha20Rng::from_seed(*seed);
        seed.zeroize();
        let alphabet = Uniform::new(0, ALPHABET.len()).context("invalid password alphabet")?;

        let mut password = String::with_capacity(PASSWORD_BYTES + 4);
        password.push('a');
        password.push('A');
        password.push('7');
        password.push('!');
        for _ in 0..PASSWORD_BYTES {
            password.push(char::from(ALPHABET[alphabet.sample(&mut rng)]));
        }
        Ok(password)
    }

    fn fill_random(buffer: &mut [u8]) -> Result<()> {
        getrandom::fill(buffer).context("generate sandbox account randomness")
    }
}
