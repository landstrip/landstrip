// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Windows Filtering Platform rules for restricted sandbox accounts.
//!
//! The installation owns persistent per-account blocks. Loopback permits for
//! the ports a policy declares are added to a private engine session for the
//! duration of a single run and disappear when that session closes.

use super::state::{Account, Installation, LEGACY_INSTALLATION_VERSION, NetworkMode};
use crate::host::windows::win32::{OwnedSecurityDescriptor, ToWideNul};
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
pub(super) const FILTERS_PER_RESTRICTED_ACCOUNT: usize =
    CONNECT_LAYERS.len() + INBOUND_LAYERS.len();
const NOT_FOUND_STATUSES: [u32; 2] = [
    FWP_E_FILTER_NOT_FOUND.cast_unsigned(),
    FWP_E_NOT_FOUND.cast_unsigned(),
];

trait GuidExt: Sized {
    fn parse(value: &str) -> Result<Self>;
    fn matches(&self, other: &Self) -> bool;
}

impl GuidExt for GUID {
    fn parse(value: &str) -> Result<Self> {
        let value = u128::from_str_radix(value, 16)
            .with_context(|| format!("invalid WFP object key {value}"))?;
        Ok(Self::from_u128(value))
    }

    fn matches(&self, other: &Self) -> bool {
        self.data1 == other.data1
            && self.data2 == other.data2
            && self.data3 == other.data3
            && self.data4 == other.data4
    }
}

/// Persistent and run-scoped Windows Filtering Platform rules.
pub(super) struct WfpPolicy<'a> {
    installation: &'a Installation,
}

impl<'a> WfpPolicy<'a> {
    pub(super) const fn new(installation: &'a Installation) -> Self {
        Self { installation }
    }

    pub(super) fn install(&self) -> Result<()> {
        let installation = self.installation;
        let engine = Engine::open(0)?;
        let transaction = Transaction::begin(&engine)?;
        let provider = GUID::parse(&installation.wfp_provider)?;
        let sublayer = GUID::parse(&installation.wfp_sublayer)?;

        engine.add_provider(provider)?;
        engine.add_sublayer(provider, sublayer)?;

        let mut keys = installation.wfp_filters.iter().map(String::as_str);
        for account in installation
            .accounts
            .iter()
            .filter(|account| account.network_mode == NetworkMode::Restricted)
        {
            engine.add_account_filters(account, provider, sublayer, &mut keys)?;
        }
        if keys.next().is_some() {
            bail!("restricted-user state has surplus WFP filter keys");
        }

        transaction.commit()?;
        Ok(())
    }

    pub(super) fn uninstall(&self) -> Result<()> {
        let installation = self.installation;
        let engine = Engine::open(0)?;
        let transaction = Transaction::begin(&engine)?;
        let sublayer = GUID::parse(&installation.wfp_sublayer)?;
        let provider = GUID::parse(&installation.wfp_provider)?;

        if installation.version == LEGACY_INSTALLATION_VERSION {
            // Old non-dynamic sessions left unrecorded permits behind. Find them
            // only in this installation's provider/sublayer, before removing its
            // blocks. Keep the whole removal atomic.
            for (layer, _) in CONNECT_LAYERS {
                for key in engine.legacy_permit_keys(provider, sublayer, layer)? {
                    engine.delete_filter(&key)?;
                }
            }
        }
        for key in installation.wfp_filters.iter().rev() {
            engine.delete_filter(&GUID::parse(key)?)?;
        }

        Engine::ensure_success_or(
            unsafe { FwpmSubLayerDeleteByKey0(engine.handle, &raw const sublayer) },
            "FwpmSubLayerDeleteByKey0",
            &[
                FWP_E_SUBLAYER_NOT_FOUND.cast_unsigned(),
                FWP_E_NOT_FOUND.cast_unsigned(),
            ],
        )?;
        Engine::ensure_success_or(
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
        let provider = GUID::parse(&installation.wfp_provider)?;
        let sublayer = GUID::parse(&installation.wfp_sublayer)?;
        let user = UserCondition::new(account_sid)?;
        for port in ports {
            for (layer, family) in CONNECT_LAYERS {
                engine.add_proxy_permit(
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
            displayData: FWPM_DISPLAY_DATA0::from_name(&name),
            flags,
            txnWaitTimeoutInMSec: u32::MAX,
            processId: 0,
            sid: ptr::null_mut(),
            username: ptr::null_mut(),
            kernelMode: 0,
        };
        let mut handle = ptr::null_mut();
        Self::ensure_success_or(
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

    fn ensure_success_or(result: u32, operation: &str, allowed: &[u32]) -> Result<()> {
        if result == 0 || allowed.contains(&result) {
            Ok(())
        } else {
            bail!("{operation} failed with WFP status 0x{result:08x}")
        }
    }

    fn delete_filter(&self, key: &GUID) -> Result<()> {
        Self::ensure_success_or(
            unsafe { FwpmFilterDeleteByKey0(self.handle, key) },
            "FwpmFilterDeleteByKey0",
            &NOT_FOUND_STATUSES,
        )
    }

    fn legacy_permit_keys(
        &self,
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
        let status = unsafe {
            FwpmFilterCreateEnumHandle0(self.handle, &raw const template, &raw mut handle)
        };
        if status == FWP_E_PROVIDER_NOT_FOUND.cast_unsigned() {
            return Ok(Vec::new());
        }
        Self::ensure_success_or(status, "FwpmFilterCreateEnumHandle0", &[])?;
        let enumeration = FilterEnumeration {
            engine: self,
            handle,
        };
        let mut keys = Vec::new();
        loop {
            let mut entries = ptr::null_mut();
            let mut count = 0;
            Self::ensure_success_or(
                unsafe {
                    FwpmFilterEnum0(
                        self.handle,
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
                if filter.subLayerKey.matches(&sublayer)
                    && filter.action.r#type == FWP_ACTION_PERMIT
                {
                    keys.push(filter.filterKey);
                }
            }
            if count < PAGE_SIZE {
                return Ok(keys);
            }
        }
    }

    fn add_provider(&self, key: GUID) -> Result<()> {
        let name = "Landstrip restricted-user sandbox".to_wide_nul();
        let provider = FWPM_PROVIDER0 {
            providerKey: key,
            displayData: FWPM_DISPLAY_DATA0::from_name(&name),
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            providerData: FWP_BYTE_BLOB::empty(),
            serviceName: ptr::null_mut(),
        };
        Self::ensure_success_or(
            unsafe { FwpmProviderAdd0(self.handle, &raw const provider, ptr::null_mut()) },
            "FwpmProviderAdd0",
            &[FWP_E_ALREADY_EXISTS.cast_unsigned()],
        )
    }

    fn add_sublayer(&self, provider: GUID, key: GUID) -> Result<()> {
        let name = "Landstrip restricted-user sandbox".to_wide_nul();
        let mut provider = provider;
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: key,
            displayData: FWPM_DISPLAY_DATA0::from_name(&name),
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &raw mut provider,
            providerData: FWP_BYTE_BLOB::empty(),
            weight: u16::MAX,
        };
        Self::ensure_success_or(
            unsafe { FwpmSubLayerAdd0(self.handle, &raw const sublayer, ptr::null_mut()) },
            "FwpmSubLayerAdd0",
            &[FWP_E_ALREADY_EXISTS.cast_unsigned()],
        )
    }

    fn add_account_filters<'a>(
        &self,
        account: &Account,
        provider: GUID,
        sublayer: GUID,
        keys: &mut impl Iterator<Item = &'a str>,
    ) -> Result<()> {
        let user = UserCondition::new(&account.sid)?;
        for layer in CONNECT_LAYERS
            .into_iter()
            .map(|(layer, _)| layer)
            .chain(INBOUND_LAYERS)
        {
            let boundary = Boundary {
                provider,
                sublayer,
                layer,
            };
            let key = keys
                .next()
                .context("restricted-user state is missing a WFP filter key")?;
            self.add_block(boundary, Guidelines::install(GUID::parse(key)?), &user)?;
        }
        Ok(())
    }

    fn add_proxy_permit(
        &self,
        boundary: Boundary,
        guidelines: Guidelines,
        family: AddressFamily,
        port: u16,
        user: &UserCondition,
    ) -> Result<()> {
        let mut port_range = FWP_RANGE0 {
            valueLow: FWP_VALUE0::uint16(port),
            valueHigh: FWP_VALUE0::uint16(port),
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
        self.add_filter(
            boundary,
            guidelines,
            FWP_ACTION_PERMIT,
            FILTER_WEIGHT_PERMIT,
            &mut conditions,
        )
    }

    fn add_block(
        &self,
        boundary: Boundary,
        guidelines: Guidelines,
        user: &UserCondition,
    ) -> Result<()> {
        let mut conditions = [user.filter_condition()];
        self.add_filter(
            boundary,
            guidelines,
            FWP_ACTION_BLOCK,
            FILTER_WEIGHT_BLOCK,
            &mut conditions,
        )
    }

    fn add_filter(
        &self,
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
            displayData: FWPM_DISPLAY_DATA0::from_name(&name),
            flags,
            providerKey: &raw mut provider,
            providerData: FWP_BYTE_BLOB::empty(),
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
            effectiveWeight: FWP_VALUE0::empty(),
        };
        let mut id = 0;
        Self::ensure_success_or(
            unsafe { FwpmFilterAdd0(self.handle, &raw const filter, ptr::null_mut(), &raw mut id) },
            "FwpmFilterAdd0",
            &[],
        )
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
        Engine::ensure_success_or(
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
        Engine::ensure_success_or(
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

trait FwpValueExt: Sized {
    fn uint16(value: u16) -> Self;
    fn empty() -> Self;
}

impl FwpValueExt for FWP_VALUE0 {
    fn uint16(value: u16) -> Self {
        Self {
            r#type: FWP_UINT16,
            Anonymous: FWP_VALUE0_0 { uint16: value },
        }
    }

    fn empty() -> Self {
        Self {
            r#type: FWP_EMPTY,
            Anonymous: FWP_VALUE0_0 {
                uint64: ptr::null_mut(),
            },
        }
    }
}

trait FwpByteBlobExt: Sized {
    fn empty() -> Self;
}

impl FwpByteBlobExt for FWP_BYTE_BLOB {
    fn empty() -> Self {
        Self {
            size: 0,
            data: ptr::null_mut(),
        }
    }
}

trait FwpmDisplayDataExt: Sized {
    fn from_name(name: &[u16]) -> Self;
}

impl FwpmDisplayDataExt for FWPM_DISPLAY_DATA0 {
    fn from_name(name: &[u16]) -> Self {
        Self {
            name: name.as_ptr().cast_mut(),
            description: ptr::null_mut(),
        }
    }
}
