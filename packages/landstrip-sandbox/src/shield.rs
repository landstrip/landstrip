// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The shields a platform offers and the order in which they stack.

use crate::error::{Error, Result};
use serde::de::{DeserializeSeed, Error as DeError, IgnoredAny, SeqAccess, Unexpected, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use strum::VariantArray;

/// One layer of isolation.
#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    strum::AsRefStr,
    strum::Display,
    strum::EnumString,
    VariantArray,
)]
#[strum(serialize_all = "kebab-case")]
pub enum Shield {
    #[cfg(target_os = "macos")]
    Seatbelt,
    #[cfg(not(any(windows, target_os = "macos")))]
    Container,
    #[cfg(linux_supported)]
    Machine,
    #[cfg(windows)]
    #[strum(serialize = "appcontainer")]
    AppContainer,
    #[cfg(windows)]
    RestrictedUser,
}

impl Shield {
    /// Parses the name of one layer.
    ///
    /// # Errors
    ///
    /// Returns a message that lists the shields of this platform if `value`
    /// names none of them.
    pub fn parse_layer(value: &str) -> std::result::Result<Self, String> {
        value.parse().map_err(|_| {
            let names = Self::VARIANTS
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>()
                .join(" or ");
            format!("expected one shield: {names}")
        })
    }
}

/// A stack of shields this platform supports, in activation order. An empty
/// stack stands for native execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShieldOrder(&'static [Shield]);

impl ShieldOrder {
    /// Native execution, without any shield.
    pub const NATIVE: Self = Self(&[]);

    const SUPPORTED: &'static [&'static [Shield]] = &[
        &[],
        #[cfg(target_os = "macos")]
        &[Shield::Seatbelt],
        #[cfg(not(any(windows, target_os = "macos")))]
        &[Shield::Container],
        #[cfg(linux_supported)]
        &[Shield::Machine],
        #[cfg(linux_supported)]
        &[Shield::Container, Shield::Machine],
        #[cfg(linux_supported)]
        &[Shield::Machine, Shield::Container],
        #[cfg(windows)]
        &[Shield::AppContainer],
        #[cfg(windows)]
        &[Shield::RestrictedUser],
    ];

    /// Validates `layers`, given in activation order.
    ///
    /// # Errors
    ///
    /// Returns a usage error if the platform cannot stack `layers`.
    pub fn from_layers(layers: &[Shield]) -> Result<Self> {
        Self::SUPPORTED
            .iter()
            .copied()
            .find(|supported| *supported == layers)
            .map(Self)
            .ok_or_else(|| {
                Error::usage(if cfg!(linux_supported) {
                    "--shield expects one or two distinct shields"
                } else {
                    "--shield expects exactly one shield"
                })
            })
    }

    /// The layers in activation order.
    #[must_use]
    pub const fn layers(self) -> &'static [Shield] {
        self.0
    }

    /// Whether the stack stands for native execution.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

impl Default for ShieldOrder {
    fn default() -> Self {
        Self::NATIVE
    }
}

impl Serialize for ShieldOrder {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(AsRef::as_ref))
    }
}

struct Layer;

impl<'de> DeserializeSeed<'de> for Layer {
    type Value = <Self as Visitor<'de>>::Value;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        deserializer.deserialize_string(self)
    }
}

impl Visitor<'_> for Layer {
    // Report invalid names at the sequence level to preserve error locations.
    type Value = std::result::Result<Shield, String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_str<E: DeError>(self, name: &str) -> std::result::Result<Self::Value, E> {
        Ok(Shield::parse_layer(name))
    }

    fn visit_bytes<E: DeError>(self, bytes: &[u8]) -> std::result::Result<Self::Value, E> {
        let name = std::str::from_utf8(bytes)
            .map_err(|_| E::invalid_value(Unexpected::Bytes(bytes), &self))?;
        self.visit_str(name)
    }
}

impl<'de> Deserialize<'de> for ShieldOrder {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Order;

        impl<'de> Visitor<'de> for Order {
            type Value = ShieldOrder;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an ordered array of distinct platform shields")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut next_layer = || {
                    seq.next_element_seed(Layer)?
                        .transpose()
                        .map_err(A::Error::custom)
                };
                let Some(first) = next_layer()? else {
                    return Ok(ShieldOrder::NATIVE);
                };
                let order = if let Some(second) = next_layer()? {
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(A::Error::invalid_length(3, &self));
                    }
                    ShieldOrder::from_layers(&[first, second])
                } else {
                    ShieldOrder::from_layers(&[first])
                };
                order.map_err(|_| A::Error::custom("invalid shield order"))
            }
        }

        deserializer.deserialize_seq(Order)
    }
}
