// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! NUL-terminated Varlink frames.

use serde::{Deserialize, Serialize};
use std::io::{self, Write};

pub(crate) const MAX_REQUEST_CAPACITY: usize = 64 * 1024;
/// Longest request a service accepts, including its terminator.
pub const MAX_REQUEST_BYTES: u64 = MAX_REQUEST_CAPACITY as u64;
/// Longest reply a client accepts, including its terminator.
pub const MAX_REPLY_CAPACITY: usize = 16 * 1024 * 1024;
/// [`MAX_REPLY_CAPACITY`] as a stream limit.
pub const MAX_REPLY_BYTES: u64 = MAX_REPLY_CAPACITY as u64;

/// The parameters of a call or reply that has none.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

#[derive(Deserialize, Serialize)]
struct Reply<T> {
    parameters: T,
}

/// NUL-terminated JSON messages.
pub struct Frame;

impl Frame {
    /// Encodes any Varlink message.
    ///
    /// # Errors
    ///
    /// Fails if `message` has no JSON representation.
    pub fn encode(message: impl Serialize) -> serde_json::Result<Vec<u8>> {
        let mut frame = serde_json::to_vec(&message)?;
        frame.push(0);
        Ok(frame)
    }

    /// Encodes a success reply without building a JSON value tree.
    ///
    /// # Errors
    ///
    /// Fails if `parameters` has no JSON representation.
    pub fn success(parameters: impl Serialize) -> serde_json::Result<Vec<u8>> {
        Self::encode(Reply { parameters })
    }

    /// Encodes a reply in at most `limit` bytes, including the NUL.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::success`], plus
    /// [`io::ErrorKind::FileTooLarge`] if the frame would exceed `limit`.
    pub fn bounded_success(
        parameters: impl Serialize,
        limit: usize,
    ) -> serde_json::Result<Vec<u8>> {
        Self::bounded(Reply { parameters }, limit)
    }

    pub(crate) fn decode_success<'de, T: Deserialize<'de>>(
        body: &'de [u8],
    ) -> serde_json::Result<T> {
        Ok(serde_json::from_slice::<Reply<T>>(body)?.parameters)
    }

    pub(crate) fn bounded(message: impl Serialize, limit: usize) -> serde_json::Result<Vec<u8>> {
        struct Bounded {
            bytes: Vec<u8>,
            limit: usize,
        }

        impl Write for Bounded {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let len = self.bytes.len();
                // Count the trailing NUL against both the length and capacity limits.
                if buf.len() >= self.limit - len {
                    return Err(io::ErrorKind::FileTooLarge.into());
                }
                let required = len + buf.len() + 1;
                let capacity = self.bytes.capacity();
                if required > capacity {
                    let next = capacity.saturating_mul(2).max(required).min(self.limit);
                    self.bytes.reserve_exact(next - len);
                }
                self.bytes.extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut frame = Bounded {
            bytes: Vec::with_capacity(128.min(limit)),
            limit,
        };
        serde_json::to_writer(&mut frame, &message)?;
        frame.bytes.push(0);
        Ok(frame.bytes)
    }
}
