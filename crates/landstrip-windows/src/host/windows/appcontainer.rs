// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Windows sandbox platform using `AppContainer`.

mod doctor;

pub(super) use doctor::{probe_null_device, status};

use super::acl::{PathAccessEntry, Win32Call};
use super::process::startup::{ProcThreadAttributeList, StandardHandles};
use super::process::{
    BreakawayError, CommandLine, ExtendedCommand, HostJob, SandboxJob, SpawnedProcess,
};
use super::win32::{LocalSid, NamedMutex, OsStatus, ToWideNul};
use anyhow::{Context, Result};
use landstrip_sandbox::error::{Cause, Error as LandstripError, PolicyViolation};
use landstrip_sandbox::launch::LaunchRequest;
use landstrip_sandbox::policy::AccessPolicy;
use landstrip_sandbox::policy::settings::AppContainerMode;
use std::collections::hash_map::DefaultHasher;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io;
use std::mem;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, GetLastError, INVALID_HANDLE_VALUE, WAIT_FAILED,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::WindowsFirewall::{
    NetworkIsolationGetAppContainerConfig, NetworkIsolationSetAppContainerConfig,
};
use windows_sys::Win32::Security::Authorization::GRANT_ACCESS;
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, EqualSid, FreeSid, PSID, SECURITY_CAPABILITIES, SECURITY_MAX_SID_SIZE,
    SID_AND_ATTRIBUTES, WELL_KNOWN_SID_TYPE, WinCapabilityInternetClientServerSid,
    WinCapabilityInternetClientSid, WinCapabilityPrivateNetworkClientServerSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapFree};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;

const SE_GROUP_ENABLED: u32 = 0x0000_0004;
/// The `HRESULT` facility that wraps a Win32 error code.
const FACILITY_WIN32: u32 = 7;
const LOOPBACK_MUTEX_NAME: &str = "Global\\landstrip-loopback-config";
const LOOPBACK_PROFILE_PREFIX: &str = "landstrip.loopback.";
static NEXT_PROFILE_ID: AtomicU64 = AtomicU64::new(0);
const NETWORK_CAPABILITY_SIDS: [WELL_KNOWN_SID_TYPE; 3] = [
    WinCapabilityInternetClientSid,
    WinCapabilityInternetClientServerSid,
    WinCapabilityPrivateNetworkClientServerSid,
];

#[derive(Clone, Copy)]
struct HResult(i32);

impl HResult {
    /// The Win32 error this `HRESULT` carries, when it carries one at all.
    fn win32(self) -> Option<u16> {
        let hresult = self.0.cast_unsigned();

        ((hresult >> 16) & 0x7ff == FACILITY_WIN32).then_some((hresult & 0xffff) as u16)
    }

    /// What this `HRESULT` failure means. The profile APIs report an `HRESULT`,
    /// not a Win32 error code, and `io::Error` on Windows carries Win32 codes:
    /// handing it the `HRESULT` verbatim (`0x800700b7`, say) makes it render a
    /// message for an error nobody reported. Unwrap the Win32 error where the
    /// `HRESULT` wraps one, and report the raw value where it does not.
    fn cause(self) -> Cause {
        match self
            .win32()
            .map(|code| io::Error::from_raw_os_error(i32::from(code)))
        {
            Some(error) => error.into(),
            None => format!("HRESULT 0x{:08x}", self.0.cast_unsigned()).into(),
        }
    }
}

pub(crate) fn execute(policy: &AccessPolicy, launch: &LaunchRequest<'_>) -> Result<i32> {
    validate_policy(policy)?;
    let moniker = AppContainerProfile::moniker(launch.tool, policy, policy.windows.allow_loopback);
    let mut profile = AppContainerProfile::new(&moniker)?;
    if policy.windows.allow_loopback {
        tracing::warn!("AppContainer loopback exemption permits all local loopback services");
        profile.enable_loopback()?;
    }
    let entries = PathAccessEntry::policy_entries(policy)?;
    let _grants = GrantedAccess::new(&entries, &profile.sid)?;

    let job = SandboxJob::new(launch.limits)?;
    let process = create_process_in_appcontainer(
        &job,
        &profile.sid,
        launch.cwd,
        launch.tool,
        launch.args,
        policy.network_access.is_unrestricted(),
        policy.windows.app_container_mode,
    )?;
    Ok(job.wait(&process, launch.control)?.cast_signed())
}

pub(super) fn validate_policy(policy: &AccessPolicy) -> landstrip_sandbox::error::Result<()> {
    if !policy.network_access.connect_tcp_ports().is_empty() {
        return Err(PolicyViolation::AppContainerTcpPortsUnsupported.into());
    }
    Ok(())
}

pub(super) struct AppContainerProfile<'a> {
    sid: OwnedSid,
    moniker: &'a str,
    loopback_marker: Option<PathBuf>,
}

impl<'a> AppContainerProfile<'a> {
    fn moniker(tool: &OsStr, policy: &AccessPolicy, loopback: bool) -> String {
        let mut hasher = DefaultHasher::new();
        Path::new(tool).hash(&mut hasher);
        policy.hash(&mut hasher);
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .hash(&mut hasher);
        NEXT_PROFILE_ID
            .fetch_add(1, Ordering::Relaxed)
            .hash(&mut hasher);
        let profile_id = hasher.finish();
        if loopback {
            format!(
                "{LOOPBACK_PROFILE_PREFIX}{:x}.{profile_id:016x}",
                std::process::id()
            )
        } else {
            format!("landstrip.{:x}.{profile_id:016x}", std::process::id())
        }
    }

    fn delete_profile(moniker: &str) -> Result<()> {
        let moniker = moniker.to_wide_nul();
        let hr = unsafe { DeleteAppContainerProfile(moniker.as_ptr()) };
        if hr != 0 {
            return Err(LandstripError::sandbox_setup(HResult(hr).cause()).into());
        }
        Ok(())
    }

    fn new(moniker: &'a str) -> Result<Self> {
        let name = moniker.to_wide_nul();
        let display = "landstrip".to_wide_nul();
        let description = "landstrip sandbox".to_wide_nul();
        let mut sid = ptr::null_mut();
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                display.as_ptr(),
                description.as_ptr(),
                ptr::null_mut(),
                0,
                &raw mut sid,
            )
        };

        // Each run owns a fresh profile. Never adopt or delete a colliding profile.
        if hr != 0 {
            return Err(LandstripError::sandbox_setup(HResult(hr).cause()).into());
        }

        Ok(Self {
            sid: OwnedSid(sid),
            moniker,
            loopback_marker: None,
        })
    }

    fn sid(&self) -> PSID {
        self.sid.0
    }

    fn enable_loopback(&mut self) -> Result<()> {
        let _mutex =
            NamedMutex::lock(LOOPBACK_MUTEX_NAME).map_err(LandstripError::sandbox_setup)?;
        let state_dir = dirs::data_local_dir()
            .ok_or_else(|| LandstripError::sandbox_setup("local data directory is unavailable"))?
            .join("landstrip")
            .join("loopback");
        fs::create_dir_all(&state_dir).map_err(LandstripError::sandbox_setup)?;
        StaleLoopbackProfile::cleanup(&state_dir)?;

        let marker = state_dir.join(self.moniker);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
            .map_err(LandstripError::sandbox_setup)?;
        if let Err(error) = LoopbackConfig::update(Some(self.sid()), &[]) {
            if let Err(cleanup) = remove_marker(&marker) {
                tracing::warn!(error = %format_args!("{cleanup:#}"), "roll back loopback marker");
            }
            return Err(error);
        }
        self.loopback_marker = Some(marker);
        Ok(())
    }

    fn remove(&self) -> Result<()> {
        let Some(marker) = &self.loopback_marker else {
            return Self::delete_profile(self.moniker);
        };

        let _mutex =
            NamedMutex::lock(LOOPBACK_MUTEX_NAME).map_err(LandstripError::sandbox_setup)?;
        LoopbackConfig::update(None, &[self.sid()])?;
        Self::delete_profile(self.moniker)?;
        remove_marker(marker)
    }
}

impl Drop for AppContainerProfile<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.remove() {
            tracing::warn!(error = %format_args!("{error:#}"), "remove AppContainer profile");
        }
    }
}

struct StaleLoopbackProfile {
    marker: PathBuf,
    moniker: String,
    sid: OwnedSid,
}

impl StaleLoopbackProfile {
    fn cleanup(state_dir: &Path) -> Result<()> {
        let mut stale = Vec::new();
        for entry in fs::read_dir(state_dir).map_err(LandstripError::sandbox_setup)? {
            let entry = entry.map_err(LandstripError::sandbox_setup)?;
            let Some(moniker) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(pid) = Self::pid_from_moniker(&moniker) else {
                continue;
            };
            if process_is_running(pid) {
                continue;
            }
            match OwnedSid::derive(&moniker) {
                Ok(Some(sid)) => stale.push(Self {
                    marker: entry.path(),
                    moniker,
                    sid,
                }),
                Ok(None) => remove_marker(&entry.path())?,
                Err(error) => {
                    tracing::warn!(error = %format_args!("{error:#}"), "inspect stale loopback profile");
                }
            }
        }

        if stale.is_empty() {
            return Ok(());
        }
        let stale_sids = stale
            .iter()
            .map(|profile| profile.sid.0)
            .collect::<Vec<_>>();
        LoopbackConfig::update(None, &stale_sids)?;
        for profile in stale {
            if let Err(error) = AppContainerProfile::delete_profile(&profile.moniker) {
                tracing::warn!(error = %format_args!("{error:#}"), "delete stale loopback profile");
                continue;
            }
            remove_marker(&profile.marker)?;
        }
        Ok(())
    }

    fn pid_from_moniker(moniker: &str) -> Option<u32> {
        let suffix = moniker.strip_prefix(LOOPBACK_PROFILE_PREFIX)?;
        let (pid, _) = suffix.split_once('.')?;
        u32::from_str_radix(pid, 16).ok()
    }
}

fn process_is_running(pid: u32) -> bool {
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return unsafe { GetLastError() } != ERROR_INVALID_PARAMETER;
    }
    let process = unsafe { OwnedHandle::from_raw_handle(handle) };
    matches!(
        unsafe { WaitForSingleObject(process.as_raw_handle(), 0) },
        WAIT_TIMEOUT | WAIT_FAILED
    )
}

fn remove_marker(marker: &Path) -> Result<()> {
    match fs::remove_file(marker) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(LandstripError::sandbox_setup(error).into()),
    }
}

struct OwnedSid(PSID);

impl OwnedSid {
    fn derive(moniker: &str) -> Result<Option<Self>> {
        let moniker = moniker.to_wide_nul();
        let mut sid = ptr::null_mut();
        let hr =
            unsafe { DeriveAppContainerSidFromAppContainerName(moniker.as_ptr(), &raw mut sid) };
        if HResult(hr).win32().map(u32::from) == Some(ERROR_NOT_FOUND) {
            return Ok(None);
        }
        if hr != 0 {
            return Err(LandstripError::sandbox_setup(HResult(hr).cause()).into());
        }
        Ok(Some(Self(sid)))
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeSid(self.0) };
        }
    }
}

struct LoopbackConfig {
    count: u32,
    entries: *mut SID_AND_ATTRIBUTES,
}

impl LoopbackConfig {
    fn get() -> Result<Self> {
        let mut count = 0;
        let mut entries = ptr::null_mut();
        let status =
            unsafe { NetworkIsolationGetAppContainerConfig(&raw mut count, &raw mut entries) };
        if status != 0 {
            return Err(LandstripError::sandbox_setup(OsStatus::from_code(status)).into());
        }
        Ok(Self { count, entries })
    }

    fn entries(&self) -> &[SID_AND_ATTRIBUTES] {
        if self.entries.is_null() {
            return &[];
        }
        unsafe { std::slice::from_raw_parts(self.entries, self.count as usize) }
    }

    fn update(add: Option<PSID>, remove: &[PSID]) -> Result<()> {
        if add.is_none() && remove.is_empty() {
            return Ok(());
        }
        let config = Self::get()?;
        let same_sid =
            |entry: &SID_AND_ATTRIBUTES, sid: PSID| unsafe { EqualSid(entry.Sid, sid) != 0 };
        let mut entries = config
            .entries()
            .iter()
            .filter(|entry| !remove.iter().any(|sid| same_sid(entry, *sid)))
            .copied()
            .collect::<Vec<_>>();
        if let Some(sid) = add
            && !entries.iter().any(|entry| same_sid(entry, sid))
        {
            entries.push(SID_AND_ATTRIBUTES {
                Sid: sid,
                Attributes: 0,
            });
        }
        let count = u32::try_from(entries.len()).map_err(|_| LandstripError::IntegerTooLarge)?;
        let entries_ptr = if entries.is_empty() {
            ptr::null()
        } else {
            entries.as_ptr()
        };
        let status = unsafe { NetworkIsolationSetAppContainerConfig(count, entries_ptr) };
        if status != 0 {
            return Err(LandstripError::sandbox_setup(OsStatus::from_code(status)).into());
        }
        Ok(())
    }
}

impl Drop for LoopbackConfig {
    fn drop(&mut self) {
        let heap = unsafe { GetProcessHeap() };
        for entry in self.entries() {
            if !entry.Sid.is_null() {
                unsafe { HeapFree(heap, 0, entry.Sid.cast()) };
            }
        }
        if !self.entries.is_null() {
            unsafe { HeapFree(heap, 0, self.entries.cast()) };
        }
    }
}

impl<'a> GrantedAccess<'a> {
    fn new(entries: &'a [PathAccessEntry], sid: &'a OwnedSid) -> Result<Self> {
        let mut granted = Self {
            sid,
            entries: Vec::with_capacity(entries.len()),
        };
        for entry in entries {
            if let Err((api, error)) = entry.apply(sid.0) {
                if api == Win32Call::SetSecurityInfo {
                    // A failed propagating write may have updated part of the tree.
                    granted.entries.push(entry);
                } else if api != Win32Call::AclLock
                    && api != Win32Call::SetEntries
                    && entry.access_mode == GRANT_ACCESS
                    && OsStatus::is_locked(&error)
                {
                    // An inaccessible grant that did not propagate is fail-closed.
                    continue;
                }
                return Err(PathAccessEntry::format_error(
                    &entry.path,
                    entry.access_mode,
                    api,
                    &error,
                )
                .into());
            }
            granted.entries.push(entry);
        }
        Ok(granted)
    }
}

/// Roots requiring lookup permissions for `AppContainer` sandboxes.
pub(super) struct LookupRoots(Vec<PathBuf>);
impl LookupRoots {
    pub(super) fn discover() -> Self {
        let system_drive = std::env::var_os("SystemDrive").map_or_else(
            || r"C:\".to_string(),
            |drive| {
                format!(
                    "{}:\\",
                    drive.to_string_lossy().trim_end_matches([':', '\\', '/'])
                )
            },
        );
        let system_root = PathBuf::from(system_drive);
        let users = system_root.join("Users");
        let mut roots = Vec::with_capacity(4);
        let mut add = |path: PathBuf| {
            if !roots.contains(&path) && path.is_dir() {
                roots.push(path);
            }
        };
        add(system_root);
        if let Some(home) = dirs::home_dir() {
            if let Some(profiles) = home.parent() {
                add(profiles.to_path_buf());
            }
            if let Some(root) = home.ancestors().last() {
                add(root.to_path_buf());
            }
        }
        add(users);
        Self(roots)
    }

    // Workspaces outside the standard system and profile roots need elevation.
    pub(super) fn prepare(&self) -> Result<()> {
        let sids = LocalSid::app_container_groups()?;

        let ancestor_access = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        for root in &self.0 {
            for sid in &sids {
                PathAccessEntry::grant(root, ancestor_access, false)
                    .apply(sid.as_ptr())
                    .map_err(|(api, error)| {
                        anyhow::anyhow!(
                            "grant AppContainer lookup access on {}: {} failed: {error}",
                            root.display(),
                            api.name()
                        )
                    })?;
            }
        }
        Ok(())
    }

    fn probe(&self) -> Result<()> {
        for root in &self.0 {
            let path_wide = root.to_wide_nul();
            let handle = unsafe {
                CreateFileW(
                    path_wide.as_ptr(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error()).with_context(|| {
                    format!(
                        "open {} for AppContainer path lookup; run landstrip windows prepare-appcontainer",
                        root.display()
                    )
                });
            }
            drop(unsafe { OwnedHandle::from_raw_handle(handle) });
        }
        Ok(())
    }
}

struct GrantedAccess<'a> {
    sid: &'a OwnedSid,
    entries: Vec<&'a PathAccessEntry>,
}

impl Drop for GrantedAccess<'_> {
    fn drop(&mut self) {
        for entry in self.entries.iter().rev() {
            if let Err((api, error)) = entry.revoke(self.sid.0) {
                tracing::warn!(path = %entry.path.display(), api = api.name(), %error, "revoke AppContainer access");
            }
        }
    }
}

fn create_process_in_appcontainer(
    job: &SandboxJob,
    sid: &OwnedSid,
    cwd: &Path,
    tool: &OsStr,
    args: &[OsString],
    grant_network: bool,
    app_container_mode: AppContainerMode,
) -> Result<OwnedHandle> {
    // Process mitigation policies not enabled:
    //
    // - `IMAGE_LOAD_PREFER_SYSTEM32` (required for MinGW/Cygwin DLL resolution)
    // - `PROCESS_WIN32K_SYSCALL_DISABLE` (required for GUI tooling)
    // - `IMAGE_LOAD_NO_LOW_LABEL` (required for MinGW/Cygwin/MSYS2 DLL resolution)
    const MITIGATION_POLICY: u64 = (1u64 << 32)  // DisableExtensionPoints
        | (1u64 << 48)  // FontDisable
        | (1u64 << 52); // ImageLoadNoRemote
    let mut command_line = CommandLine::for_program(tool, args)
        .map_err(|message| LandstripError::launch(tool, message))?;
    let standard_handles = StandardHandles::duplicate()?;
    let mut startup_info = standard_handles.startup_info()?;
    let mut inherited_handles = standard_handles.raw();

    let mut job_handle = job.as_raw();
    let mut mitigation_policy = MITIGATION_POLICY;
    let attribute_count = if app_container_mode == AppContainerMode::Lpac {
        5
    } else {
        4
    };
    let mut sids = [CapabilitySid::default(); NETWORK_CAPABILITY_SIDS.len()];
    let mut entries = [SID_AND_ATTRIBUTES::default(); NETWORK_CAPABILITY_SIDS.len()];
    let mut capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    if grant_network {
        for (index, kind) in NETWORK_CAPABILITY_SIDS.into_iter().enumerate() {
            entries[index] = sids[index].initialize(kind)?;
        }
        capabilities.Capabilities = entries.as_mut_ptr();
        capabilities.CapabilityCount = u32::try_from(entries.len())?;
    }
    let mut all_packages_policy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;

    let mut attribute_list = ProcThreadAttributeList::new(attribute_count)?;
    attribute_list.update(
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
        &mut capabilities,
    )?;
    if app_container_mode == AppContainerMode::Lpac {
        attribute_list.update(
            PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
            &mut all_packages_policy,
        )?;
    }
    attribute_list.update(PROC_THREAD_ATTRIBUTE_JOB_LIST, &mut job_handle)?;
    attribute_list.update(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &mut inherited_handles)?;
    if mitigation_policy != 0 {
        attribute_list.update(
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            &mut mitigation_policy,
        )?;
    }

    startup_info.lpAttributeList = attribute_list.as_mut_ptr();
    let spawned = SpawnedProcess::create_extended(
        ExtendedCommand::Run {
            command_line: &mut command_line,
            cwd,
        },
        &mut startup_info,
        HostJob::BreakAwayIfNeeded,
    )
    .map_err(|error| match error {
        BreakawayError::IncompatibleJob(source) => LandstripError::HostJobIncompatible {
            source: source.into(),
        },
        BreakawayError::JobQuery(source) => LandstripError::sandbox_setup(source),
        BreakawayError::Os(source) => LandstripError::launch(tool, source),
    })?;
    Ok(spawned.process)
}

// A Windows SID includes DWORD subauthorities and must be DWORD-aligned.
#[derive(Clone, Copy, Default)]
struct CapabilitySid([u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(mem::size_of::<u32>())]);

impl CapabilitySid {
    fn initialize(&mut self, kind: WELL_KNOWN_SID_TYPE) -> Result<SID_AND_ATTRIBUTES> {
        let mut size = SECURITY_MAX_SID_SIZE;
        let sid = self.0.as_mut_ptr().cast();
        // The caller keeps this backing array in place until the attribute list is deleted.
        if unsafe { CreateWellKnownSid(kind, ptr::null_mut(), sid, &raw mut size) } == 0 {
            return Err(LandstripError::sandbox_setup(io::Error::last_os_error()).into());
        }
        Ok(SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: SE_GROUP_ENABLED,
        })
    }
}
