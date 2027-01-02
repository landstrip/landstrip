// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{CallExt, Connection};
use crate::host::Management;
use landstrip_protocol::failure::ServiceFailure;
use landstrip_protocol::frame::Frame;
use landstrip_protocol::parameters::Parameters;
use std::io;
use std::os::windows::io::AsRawHandle;
use varlink::{Call, CallTrait, Interface};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType, WriteFile};

pub(super) struct Windows;

impl Windows {
    pub(super) fn dispatch(&self, call: &mut Call) -> varlink::Result<()> {
        if call.is_oneway() {
            return Ok(());
        }
        let Some(request) = call.get_request() else {
            return Ok(());
        };
        if request.method.strip_prefix(self.get_name()) != Some(".Status") {
            return call.reply_method_not_found(request.method.to_string());
        }
        if let Err(name) = Parameters::new(request.parameters.as_ref()).only(None) {
            return call.reply_invalid_parameter(name.to_owned());
        }
        let reply = Management::status().and_then(|status| Ok(Frame::success(status)?));
        call.write_outcome(reply, ServiceFailure::windows)
    }
}

impl Connection {
    pub(super) fn stdout_closed() -> io::Result<bool> {
        let output = io::stdout();
        let handle = output.as_raw_handle();
        if unsafe { GetFileType(handle) } != FILE_TYPE_PIPE {
            return Ok(false);
        }
        let mut written = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                b"".as_ptr(),
                0,
                &raw mut written,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::BrokenPipe {
            Ok(true)
        } else {
            Err(error)
        }
    }
}
