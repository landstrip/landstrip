// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Windows Filtering Platform rules for restricted sandbox accounts.
//!
//! The installation owns persistent per-account blocks. Loopback permits for
//! the ports a policy declares are added to a private engine session for the
//! duration of a single run and disappear when that session closes.

use super::super::win32::{OwnedSecurityDescriptor, ToWideNul};
use super::state::{Account, Installation, LEGACY_INSTALLATION_VERSION, NetworkMode};
use anyhow::{Context, Result, bail};
use std::ptr;
use windows_sys::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND,
    FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_EMPTY, FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED, FWP_MATCH_EQUAL,
    FWP_MATCH_RANGE, FWP_RANGE_TYPE, FWP_RANGE0, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT8,
    FWP_UINT16, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
    FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_ACTION0_0, FWPM_CONDITION_ALE_USER_ID,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0,
    FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0, FWPM_FILTER0_0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_LISTEN_V4, FWPM_LAYER_ALE_AUTH_LISTEN_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_PROVIDER0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0,
    FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0,
    FwpmFilterAdd0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteByKey0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0, FwpmProviderAdd0,
    FwpmProviderDeleteByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;
use windows_sys::core::GUID;

const IPPROTO_TCP: u8 = 6;
const FILTER_WEIGHT_BLOCK: u8 = 0;
const FILTER_WEIGHT_PERMIT: u8 = 15;
const CONNECT_LAYERS: [(GUID, AddressFamily); 2] = [
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, AddressFamily::V4),
    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, AddressFamily::V6),
];
const INBOUND_LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_LISTEN_V4,
    FWPM_LAYER_ALE_AUTH_LISTEN_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];
const NOT_FOUND_STATUSES: [u32; 2] = [
    FWP_E_FILTER_NOT_FOUND.cast_unsigned(),
    FWP_E_NOT_FOUND.cast_unsigned(),
];

pub(super) fn install(installation: &Installation) -> Result<()> {
    let engine = Engine::open(0)?;
    let transaction = Transaction::begin(&engine)?;
    let provider = parse_key(&installation.wfp_provider)?;
    let sublayer = parse_key(&installation.wfp_sublayer)?;

    add_provider(engine.handle, provider)?;
    add_sublayer(engine.handle, provider, sublayer)?;

    let mut keys = installation.wfp_filters.iter().map(String::as_str);
    for account in installation
        .accounts
        .iter()
        .filter(|account| account.network_mode == NetworkMode::Restricted)
    {
        add_account_filters(engine.handle, account, provider, sublayer, &mut keys)?;
    }
    if keys.next().is_some() {
        bail!("restricted-user state has surplus WFP filter keys");
    }

    transaction.commit()?;
    Ok(())
}

pub(super) fn uninstall(installation: &Installation) -> Result<()> {
    let engine = Engine::open(0)?;
    let transaction = Transaction::begin(&engine)?;
    let sublayer = parse_key(&installation.wfp_sublayer)?;
    let provider = parse_key(&installation.wfp_provider)?;

    if installation.version == LEGACY_INSTALLATION_VERSION {
        // Old non-dynamic sessions left unrecorded permits behind. Find them
        // only in this installation's provider/sublayer, before removing its
        // blocks. Keep the whole removal atomic.
        for (layer, _) in CONNECT_LAYERS {
            for key in legacy_permit_keys(&engine, provider, sublayer, layer)? {
                delete_filter(&engine, &key)?;
            }
        }
    }
    for key in installation.wfp_filters.iter().rev() {
        delete_filter(&engine, &parse_key(key)?)?;
    }

    ensure_success_or(
        unsafe { FwpmSubLayerDeleteByKey0(engine.handle, &raw const sublayer) },
        "FwpmSubLayerDeleteByKey0",
        &[
            FWP_E_SUBLAYER_NOT_FOUND.cast_unsigned(),
            FWP_E_NOT_FOUND.cast_unsigned(),
        ],
    )?;
    ensure_success_or(
        unsafe { FwpmProviderDeleteByKey0(engine.handle, &raw const provider) },
        "FwpmProviderDeleteByKey0",
        &[
            FWP_E_PROVIDER_NOT_FOUND.cast_unsigned(),
            FWP_E_NOT_FOUND.cast_unsigned(),
        ],
    )?;

    transaction.commit()?;
    Ok(())
}

fn delete_filter(engine: &Engine, key: &GUID) -> Result<()> {
    ensure_success_or(
        unsafe { FwpmFilterDeleteByKey0(engine.handle, key) },
        "FwpmFilterDeleteByKey0",
        &NOT_FOUND_STATUSES,
    )
}

fn legacy_permit_keys(
    engine: &Engine,
    mut provider: GUID,
    sublayer: GUID,
    layer: GUID,
) -> Result<Vec<GUID>> {
    const PAGE_SIZE: u32 = 64;

    let template = FWPM_FILTER_ENUM_TEMPLATE0 {
        providerKey: &raw mut provider,
        layerKey: layer,
        flags: FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
        actionMask: u32::MAX,
        ..Default::default()
    };
    let mut handle = ptr::null_mut();
    let status =
        unsafe { FwpmFilterCreateEnumHandle0(engine.handle, &raw const template, &raw mut handle) };
    if status == FWP_E_PROVIDER_NOT_FOUND.cast_unsigned() {
        return Ok(Vec::new());
    }
    ensure_success_or(status, "FwpmFilterCreateEnumHandle0", &[])?;
    let enumeration = FilterEnumeration { engine, handle };
    let mut keys = Vec::new();
    loop {
        let mut entries = ptr::null_mut();
        let mut count = 0;
        ensure_success_or(
            unsafe {
                FwpmFilterEnum0(
                    engine.handle,
                    enumeration.handle,
                    PAGE_SIZE,
                    &raw mut entries,
                    &raw mut count,
                )
            },
            "FwpmFilterEnum0",
            &[],
        )?;
        let page = FilterPage(entries);
        if count == 0 {
            return Ok(keys);
        }
        if page.0.is_null() || count > PAGE_SIZE {
            bail!("FwpmFilterEnum0 returned an invalid filter page");
        }
        for &entry in unsafe { std::slice::from_raw_parts(page.0, count as usize) } {
            let filter = unsafe { entry.as_ref() }.context("missing enumerated WFP filter")?;
            if same_key(&filter.subLayerKey, &sublayer) && filter.action.r#type == FWP_ACTION_PERMIT
            {
                keys.push(filter.filterKey);
            }
        }
        if count < PAGE_SIZE {
            return Ok(keys);
        }
    }
}

fn same_key(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

struct FilterEnumeration<'a> {
    engine: &'a Engine,
    handle: HANDLE,
}

impl Drop for FilterEnumeration<'_> {
    fn drop(&mut self) {
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine.handle, self.handle) };
    }
}

struct FilterPage(*mut *mut FWPM_FILTER0);

impl Drop for FilterPage {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
        }
    }
}

/// Loopback permits for the ports one run may reach.
///
/// The filters belong to a private engine session, so they vanish when the
/// guard is dropped even if the process terminates abnormally.
pub(super) struct RunPermits {
    _engine: Engine,
}

impl RunPermits {
    pub(super) fn add(
        installation: &Installation,
        account_sid: &str,
        ports: &[u16],
    ) -> Result<Option<Self>> {
        if ports.is_empty() {
            return Ok(None);
        }
        let engine = Engine::open(FWPM_SESSION_FLAG_DYNAMIC)?;
        let transaction = Transaction::begin(&engine)?;
        let provider = parse_key(&installation.wfp_provider)?;
        let sublayer = parse_key(&installation.wfp_sublayer)?;
        let user = UserCondition::new(account_sid)?;
        for port in ports {
            for (layer, family) in CONNECT_LAYERS {
                add_proxy_permit(
                    engine.handle,
                    Boundary {
                        provider,
                        sublayer,
                        layer,
                    },
                    Guidelines::run(),
                    family,
                    *port,
                    &user,
                )?;
            }
        }
        transaction.commit()?;
        Ok(Some(Self { _engine: engine }))
    }
}

fn add_account_filters<'a>(
    engine: HANDLE,
    account: &Account,
    provider: GUID,
    sublayer: GUID,
    keys: &mut impl Iterator<Item = &'a str>,
) -> Result<()> {
    let user = UserCondition::new(&account.sid)?;
    for (layer, _) in CONNECT_LAYERS {
        let boundary = Boundary {
            provider,
            sublayer,
            layer,
        };
        let key = next_filter_key(keys)?;
        add_block(engine, boundary, Guidelines::install(key), &user)?;
    }
    for layer in INBOUND_LAYERS {
        let boundary = Boundary {
            provider,
            sublayer,
            layer,
        };
        let key = next_filter_key(keys)?;
        add_block(engine, boundary, Guidelines::install(key), &user)?;
    }
    Ok(())
}

fn next_filter_key<'a>(keys: &mut impl Iterator<Item = &'a str>) -> Result<GUID> {
    let key = keys
        .next()
        .context("restricted-user state is missing a WFP filter key")?;
    parse_key(key)
}

fn add_provider(engine: HANDLE, key: GUID) -> Result<()> {
    let name = "Landstrip restricted-user sandbox".to_wide_nul();
    let provider = FWPM_PROVIDER0 {
        providerKey: key,
        displayData: display(&name),
        flags: FWPM_PROVIDER_FLAG_PERSISTENT,
        providerData: empty_blob(),
        serviceName: ptr::null_mut(),
    };
    ensure_success_or(
        unsafe { FwpmProviderAdd0(engine, &raw const provider, ptr::null_mut()) },
        "FwpmProviderAdd0",
        &[FWP_E_ALREADY_EXISTS.cast_unsigned()],
    )
}

fn add_sublayer(engine: HANDLE, provider: GUID, key: GUID) -> Result<()> {
    let name = "Landstrip restricted-user sandbox".to_wide_nul();
    let mut provider = provider;
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: key,
        displayData: display(&name),
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerKey: &raw mut provider,
        providerData: empty_blob(),
        weight: u16::MAX,
    };
    ensure_success_or(
        unsafe { FwpmSubLayerAdd0(engine, &raw const sublayer, ptr::null_mut()) },
        "FwpmSubLayerAdd0",
        &[FWP_E_ALREADY_EXISTS.cast_unsigned()],
    )
}

fn add_proxy_permit(
    engine: HANDLE,
    boundary: Boundary,
    guidelines: Guidelines,
    family: AddressFamily,
    port: u16,
    user: &UserCondition,
) -> Result<()> {
    let mut port_range = FWP_RANGE0 {
        valueLow: uint16_value(port),
        valueHigh: uint16_value(port),
    };
    let mut v4_loopback = FWP_V4_ADDR_AND_MASK {
        addr: u32::from_be_bytes([127, 0, 0, 0]),
        mask: u32::from_be_bytes([255, 0, 0, 0]),
    };
    let mut v6_loopback = FWP_V6_ADDR_AND_MASK {
        addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        prefixLength: 128,
    };
    let address_value = match family {
        AddressFamily::V4 => FWP_CONDITION_VALUE0 {
            r#type: FWP_V4_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                v4AddrMask: &raw mut v4_loopback,
            },
        },
        AddressFamily::V6 => FWP_CONDITION_VALUE0 {
            r#type: FWP_V6_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                v6AddrMask: &raw mut v6_loopback,
            },
        },
    };
    let mut conditions = vec![
        user.filter_condition(),
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_TCP },
            },
        },
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: address_value,
        },
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_RANGE,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_RANGE_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    rangeValue: &raw mut port_range,
                },
            },
        },
    ];
    add_filter(
        engine,
        boundary,
        guidelines,
        FWP_ACTION_PERMIT,
        FILTER_WEIGHT_PERMIT,
        &mut conditions,
    )
}

fn add_block(
    engine: HANDLE,
    boundary: Boundary,
    guidelines: Guidelines,
    user: &UserCondition,
) -> Result<()> {
    let mut conditions = [user.filter_condition()];
    add_filter(
        engine,
        boundary,
        guidelines,
        FWP_ACTION_BLOCK,
        FILTER_WEIGHT_BLOCK,
        &mut conditions,
    )
}

#[derive(Clone, Copy)]
struct Boundary {
    provider: GUID,
    sublayer: GUID,
    layer: GUID,
}

#[derive(Clone, Copy)]
struct Guidelines {
    key: Option<GUID>,
    persistent: bool,
}

impl Guidelines {
    fn install(key: GUID) -> Self {
        Self {
            key: Some(key),
            persistent: true,
        }
    }

    fn run() -> Self {
        Self {
            key: None,
            persistent: false,
        }
    }
}

fn add_filter(
    engine: HANDLE,
    boundary: Boundary,
    guidelines: Guidelines,
    action: u32,
    weight: u8,
    conditions: &mut [FWPM_FILTER_CONDITION0],
) -> Result<()> {
    let name = "Landstrip restricted-user network boundary".to_wide_nul();
    let mut provider = boundary.provider;
    let flags = if guidelines.persistent {
        FWPM_FILTER_FLAG_PERSISTENT
    } else {
        0
    };
    let filter = FWPM_FILTER0 {
        filterKey: guidelines.key.unwrap_or_else(|| GUID::from_u128(0)),
        displayData: display(&name),
        flags,
        providerKey: &raw mut provider,
        providerData: empty_blob(),
        layerKey: boundary.layer,
        subLayerKey: boundary.sublayer,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: weight },
        },
        numFilterConditions: u32::try_from(conditions.len())
            .context("too many WFP filter conditions")?,
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: action,
            Anonymous: FWPM_ACTION0_0 {
                filterType: GUID::from_u128(0),
            },
        },
        Anonymous: FWPM_FILTER0_0 { rawContext: 0 },
        reserved: ptr::null_mut(),
        filterId: 0,
        effectiveWeight: empty_value(),
    };
    let mut id = 0;
    ensure_success_or(
        unsafe { FwpmFilterAdd0(engine, &raw const filter, ptr::null_mut(), &raw mut id) },
        "FwpmFilterAdd0",
        &[],
    )
}

#[derive(Clone, Copy)]
enum AddressFamily {
    V4,
    V6,
}

struct UserCondition {
    _descriptor: OwnedSecurityDescriptor,
    blob: FWP_BYTE_BLOB,
}

impl UserCondition {
    fn new(sid: &str) -> Result<Self> {
        let descriptor = OwnedSecurityDescriptor::from_sddl(format!("D:(A;;0x00000001;;;{sid})"))
            .context("build WFP account condition")?;
        let blob = FWP_BYTE_BLOB {
            size: descriptor.size(),
            data: descriptor.as_ptr().cast(),
        };
        Ok(Self {
            _descriptor: descriptor,
            blob,
        })
    }

    fn filter_condition(&self) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_USER_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    sd: (&raw const self.blob).cast_mut(),
                },
            },
        }
    }
}

struct Engine {
    handle: HANDLE,
}

impl Engine {
    fn open(flags: u32) -> Result<Self> {
        let name = "Landstrip restricted-user management".to_wide_nul();
        let session = FWPM_SESSION0 {
            sessionKey: GUID::from_u128(0),
            displayData: display(&name),
            flags,
            txnWaitTimeoutInMSec: u32::MAX,
            processId: 0,
            sid: ptr::null_mut(),
            username: ptr::null_mut(),
            kernelMode: 0,
        };
        let mut handle = ptr::null_mut();
        ensure_success_or(
            unsafe {
                FwpmEngineOpen0(
                    ptr::null(),
                    RPC_C_AUTHN_DEFAULT.cast_unsigned(),
                    ptr::null(),
                    &raw const session,
                    &raw mut handle,
                )
            },
            "FwpmEngineOpen0",
            &[],
        )?;
        Ok(Self { handle })
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                FwpmEngineClose0(self.handle);
            }
        }
    }
}

struct Transaction<'a> {
    engine: &'a Engine,
    committed: bool,
}

impl<'a> Transaction<'a> {
    fn begin(engine: &'a Engine) -> Result<Self> {
        ensure_success_or(
            unsafe { FwpmTransactionBegin0(engine.handle, 0) },
            "FwpmTransactionBegin0",
            &[],
        )?;
        Ok(Self {
            engine,
            committed: false,
        })
    }

    fn commit(mut self) -> Result<()> {
        ensure_success_or(
            unsafe { FwpmTransactionCommit0(self.engine.handle) },
            "FwpmTransactionCommit0",
            &[],
        )?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.committed {
            unsafe {
                FwpmTransactionAbort0(self.engine.handle);
            }
        }
    }
}

fn ensure_success_or(result: u32, operation: &str, allowed: &[u32]) -> Result<()> {
    if result == 0 || allowed.contains(&result) {
        Ok(())
    } else {
        bail!("{operation} failed with WFP status 0x{result:08x}")
    }
}

fn parse_key(value: &str) -> Result<GUID> {
    let value = u128::from_str_radix(value, 16)
        .with_context(|| format!("invalid WFP object key {value}"))?;
    Ok(GUID::from_u128(value))
}

fn uint16_value(value: u16) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT16,
        Anonymous: FWP_VALUE0_0 { uint16: value },
    }
}

fn empty_blob() -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: 0,
        data: ptr::null_mut(),
    }
}

fn empty_value() -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_EMPTY,
        Anonymous: FWP_VALUE0_0 {
            uint64: ptr::null_mut(),
        },
    }
}

fn display(name: &[u16]) -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: name.as_ptr().cast_mut(),
        description: ptr::null_mut(),
    }
}
