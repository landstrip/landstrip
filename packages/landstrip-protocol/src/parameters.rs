// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The parameters of a received call.

use serde_json::{Map, Value};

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
        if self.0.is_none() {
            return Ok(None);
        }
        let object = self.object(known.as_slice(), "parameters")?;
        Ok(known.and_then(|name| object.get(name)))
    }

    pub(crate) fn object(
        self,
        known: &[&str],
        label: &'static str,
    ) -> Result<&'a Map<String, Value>, &'a str> {
        let object = self.0.and_then(Value::as_object).ok_or(label)?;
        match object.keys().find(|name| !known.contains(&name.as_str())) {
            Some(name) => Err(name),
            None => Ok(object),
        }
    }
}
