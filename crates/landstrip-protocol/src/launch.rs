// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The launch document that `run` and `Jobs.Start` accept.

use anyhow::{Context, Result, ensure};
use landstrip_sandbox::paths::PathExt;
use landstrip_sandbox::resources::ResourceLimits;
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use std::ffi::OsStr;
use std::fmt;
use std::io::Read;
use std::marker::PhantomData;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Launch {
    #[serde(deserialize_with = "Launch::object")]
    pub execution: Execution,
    #[serde(deserialize_with = "Launch::object")]
    pub supervision: Supervision,
    #[serde(
        deserialize_with = "Launch::object",
        skip_serializing_if = "ResourceLimits::is_empty"
    )]
    pub resources: ResourceLimits,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Execution {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Supervision {
    #[serde(
        deserialize_with = "Ownership::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub owner: Option<Ownership>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grace_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "camelCase", deny_unknown_fields)]
pub enum Ownership {
    Parent {},
    Detached {},
    Pid { pid: NonZeroU32 },
}

impl Ownership {
    fn optional<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Self>, D::Error> {
        Launch::object(deserializer).map(Some)
    }
}

impl Launch {
    const MAX_BYTES: u64 = 64 * 1024;

    pub(crate) fn object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        struct Object<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
            type Value = T;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a launch configuration object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }

        deserializer.deserialize_map(Object(PhantomData))
    }

    /// Reads a document from a path, or from the text after `json:`.
    ///
    /// # Errors
    ///
    /// Returns an error if the document is unreadable, too long, or invalid.
    pub fn read(source: &OsStr) -> Result<Self> {
        let mut bytes = Vec::new();
        let data = if let Some(json) = source.to_str().and_then(|s| s.strip_prefix("json:")) {
            json.as_bytes()
        } else {
            let path = Path::new(source);
            path.open_regular("launch")
                .and_then(|file| file.take(Self::MAX_BYTES + 1).read_to_end(&mut bytes))
                .with_context(|| format!("read {}", path.display()))?;
            &bytes
        };
        ensure!(
            data.len() as u64 <= Self::MAX_BYTES,
            "launch document exceeds 64 KiB"
        );
        let mut deserializer = serde_json::Deserializer::from_slice(data);
        let launch: Self = Self::object(&mut deserializer)?;
        deserializer.end()?;
        launch.validate()?;
        Ok(launch)
    }

    /// Checks the values that their types do not restrict.
    ///
    /// # Errors
    ///
    /// Returns the field at fault.
    pub fn validate(&self) -> Result<()> {
        for (field, path) in [
            ("cwd", &self.execution.cwd),
            ("output", &self.execution.output),
        ] {
            if let Some(path) = path {
                ensure!(
                    !path.is_empty() && !path.contains('\0'),
                    "invalid execution.{field}"
                );
            }
        }
        if let Some(timeout) = self.supervision.timeout_ms {
            i64::try_from(timeout.get()).context("supervision.timeoutMs out of range")?;
        }
        if let Some(grace) = self.supervision.grace_ms {
            i64::try_from(grace).context("supervision.graceMs out of range")?;
        }
        if let Some(memory) = self.resources.memory {
            i64::try_from(memory.bytes()).context("resources.memory out of range")?;
        }
        if let Some(pids) = self.resources.pids {
            i64::try_from(pids.count()).context("resources.pids out of range")?;
        }
        Ok(())
    }
}
