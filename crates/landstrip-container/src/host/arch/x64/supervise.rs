// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{MutationSpec, SyscallClass};

notification_groups! {
    ACCESS { SYS_access => Access, }
    FILESYSTEM { SYS_open => Open, }
}
