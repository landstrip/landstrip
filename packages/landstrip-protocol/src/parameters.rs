// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The parameters of a received call.

use serde_json::Value;

/// Untyped parameters whose errors name the parameter at fault.
#[derive(Clone, Copy, Debug)]
pub struct Parameters<'a>(Option<&'a Value>);

impl<'a> Parameters<'a> {
    #[must_use]
    pub const fn new(parameters: Option<&'a Value>) -> Self {
        Self(parameters)
    }

    /// Returns the parameter named `known`, if the call has it.
    ///
    /// # Errors
    ///
    /// Returns the name of any other parameter.
    pub fn only(self, known: Option<&str>) -> Result<Option<&'a Value>, &'a str> {
        let Some(parameters) = self.0 else {
            return Ok(None);
        };
        let object = parameters.as_object().ok_or("parameters")?;
        if let Some(name) = object.keys().find(|name| Some(name.as_str()) != known) {
            return Err(name);
        }
        Ok(known.and_then(|name| object.get(name)))
    }
}
