// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

macro_rules! failure {
    ($callback:ident) => {
        $callback! {
            InvalidArgument(message: string),
            InvalidPolicy(violation: PolicyViolation),
            PolicyParseFailed(?context: string, diagnostic: Diagnostic),
            PolicyIoFailed(?context: string, diagnostic: Diagnostic),
            SandboxSetupFailed(diagnostic: Diagnostic),
            SuperviseFailed(diagnostic: Diagnostic),
            LaunchFailed(program: string, diagnostic: Diagnostic),
            HostJobIncompatible(diagnostic: Diagnostic),
            IntegerTooLarge(),
            PlatformUnsupported(),
            InternalError(diagnostic: Diagnostic),
        }
    };
}

pub(crate) use failure;
