// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Resource limits for the sandboxed process tree. A policy file is portable,
//! so the values are validated on every host; only Linux enforces them.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::num::NonZeroU64;

/// Limits that apply to every process in one sandbox together.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ResourceLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) memory: Option<MemoryLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cpu: Option<CpuLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pids: Option<TaskLimit>,
}

impl ResourceLimits {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) const fn is_empty(&self) -> bool {
        self.memory.is_none() && self.cpu.is_none() && self.pids.is_none()
    }
}

/// Memory the sandbox may use before the kernel reclaims or kills, in bytes.
/// Policies give an integer or a string with a `K`, `M`, `G`, or `T` suffix
/// (powers of 1024).
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(try_from = "MemoryInput", into = "u64")]
pub(crate) struct MemoryLimit(NonZeroU64);

impl MemoryLimit {
    pub(crate) const fn bytes(self) -> u64 {
        self.0.get()
    }
}

impl From<MemoryLimit> for u64 {
    fn from(limit: MemoryLimit) -> Self {
        limit.bytes()
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MemoryInput {
    Bytes(u64),
    Text(String),
}

impl TryFrom<MemoryInput> for MemoryLimit {
    type Error = LimitError;

    fn try_from(input: MemoryInput) -> Result<Self, LimitError> {
        let bytes = match input {
            MemoryInput::Bytes(bytes) => bytes,
            MemoryInput::Text(text) => {
                let (digits, shift) = [('K', 10), ('M', 20), ('G', 30), ('T', 40)]
                    .into_iter()
                    .find_map(|(suffix, shift)| text.strip_suffix(suffix).map(|d| (d, shift)))
                    .unwrap_or((text.as_str(), 0));
                let value: u64 = digits.parse().map_err(|_| LimitError::Memory)?;
                value.checked_mul(1 << shift).ok_or(LimitError::Memory)?
            }
        };
        NonZeroU64::new(bytes).map(Self).ok_or(LimitError::Memory)
    }
}

/// CPU time the sandbox may use, in CPUs: `1.5` is one and a half CPUs'
/// worth of time per second across all of its threads.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(try_from = "f64", into = "f64")]
pub(crate) struct CpuLimit {
    quota_per_second_us: NonZeroU64,
}

impl CpuLimit {
    /// The smallest quota the kernel accepts per period.
    const MIN_QUOTA_US: u64 = 1_000;
    const MICROS_PER_SECOND: f64 = 1_000_000.0;
    /// Bounds the conversion well inside the range an `f64` holds exactly.
    const MAX_CPUS: f64 = 1_048_576.0;

    /// The CPU time allowed per second of wall time, in microseconds.
    pub(crate) const fn quota_per_second_us(self) -> u64 {
        self.quota_per_second_us.get()
    }
}

impl TryFrom<f64> for CpuLimit {
    type Error = LimitError;

    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the value is finite, positive, and bounded by MAX_CPUS"
    )]
    fn try_from(cpus: f64) -> Result<Self, LimitError> {
        if !(cpus.is_finite() && cpus > 0.0 && cpus <= Self::MAX_CPUS) {
            return Err(LimitError::Cpu);
        }
        let quota = (cpus * Self::MICROS_PER_SECOND).round() as u64;
        if quota < Self::MIN_QUOTA_US {
            return Err(LimitError::Cpu);
        }
        NonZeroU64::new(quota)
            .map(|quota_per_second_us| Self {
                quota_per_second_us,
            })
            .ok_or(LimitError::Cpu)
    }
}

impl From<CpuLimit> for f64 {
    #[allow(
        clippy::cast_precision_loss,
        reason = "quotas are bounded by MAX_CPUS seconds, which an f64 holds exactly"
    )]
    fn from(limit: CpuLimit) -> Self {
        limit.quota_per_second_us() as f64 / CpuLimit::MICROS_PER_SECOND
    }
}

/// The number of processes and threads the sandbox may have at once.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(transparent)]
pub(crate) struct TaskLimit(NonZeroU64);

impl TaskLimit {
    #[cfg_attr(not(linux_supported), allow(dead_code))]
    pub(crate) const fn count(self) -> u64 {
        self.0.get()
    }
}

#[derive(Debug)]
pub(crate) enum LimitError {
    Memory,
    Cpu,
}

impl fmt::Display for LimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Memory => {
                "memory must be a positive byte count, optionally with a K, M, G, or T suffix"
            }
            Self::Cpu => "cpu must be a number of CPUs of at least 0.001",
        })
    }
}
