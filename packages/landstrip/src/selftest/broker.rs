// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod container;
mod kvm;

use self::kvm::{AddressSpaceModel, BitmapModel};
use super::context::SandboxContext;
use super::machine::{Failure, Machine, Progress, RunConfig, ScenarioMachine};
use crate::platform::LinuxBackend;
use hegel::TestCase;

pub fn run(
    config: &RunConfig<'_>,
    ctx: &SandboxContext,
    progress: &dyn Fn(Progress),
) -> Result<(), Failure> {
    match ctx.backend {
        LinuxBackend::Container => Machine::<ContainerBroker>::run(config, ctx, progress),
        LinuxBackend::Machine => Machine::<KvmBroker>::run(config, ctx, progress),
        LinuxBackend::Auto => Machine::<Broker>::run(config, ctx, progress),
    }
}

struct ContainerBroker;

impl ScenarioMachine for ContainerBroker {
    const STEPS: i64 = 16;

    fn new(_ctx: SandboxContext) -> Self {
        Self
    }
}

#[hegel::state_machine]
#[allow(
    clippy::needless_pass_by_value,
    clippy::unused_self,
    reason = "Hegel state machine rules take &mut self and TestCase by value"
)]
impl ContainerBroker {
    #[rule]
    fn procfs(&mut self, tc: TestCase) {
        container::check_procfs_paths_and_open_how(&tc);
        container::check_procfs_fd_labels(&tc);
    }

    #[rule]
    fn process(&mut self, tc: TestCase) {
        container::check_remote_memory_reads(&tc);
        container::check_scoped_path_resolution(&tc);
    }

    #[rule]
    fn network(&mut self, tc: TestCase) {
        container::check_network_mediation(&tc);
        container::check_unix_socket_mediation(&tc);
    }

    #[rule]
    fn supervise(&mut self, tc: TestCase) {
        container::check_supervise_laws(tc);
    }
}

struct KvmBroker {
    bitmap: BitmapModel,
    address_space: AddressSpaceModel,
}

impl ScenarioMachine for KvmBroker {
    const STEPS: i64 = 24;

    fn new(_ctx: SandboxContext) -> Self {
        Self {
            bitmap: BitmapModel::new(),
            address_space: AddressSpaceModel::new(),
        }
    }
}

#[hegel::state_machine]
#[allow(
    clippy::needless_pass_by_value,
    clippy::unused_self,
    reason = "Hegel state machine rules and invariants take &mut self and TestCase by value"
)]
impl KvmBroker {
    #[rule]
    fn bitmap_insert(&mut self, tc: TestCase) {
        self.bitmap.insert(&tc);
    }

    #[rule]
    fn bitmap_remove(&mut self, tc: TestCase) {
        self.bitmap.remove(&tc);
    }

    #[rule(weight = 0.5)]
    fn bitmap_migrate(&mut self, tc: TestCase) {
        self.bitmap.migrate_base(&tc);
        self.bitmap.query_range(&tc);
    }

    #[rule]
    fn vma_map(&mut self, tc: TestCase) {
        self.address_space.map_range(&tc);
    }

    #[rule]
    fn vma_unmap(&mut self, tc: TestCase) {
        self.address_space.unmap_range(&tc);
    }

    #[rule]
    fn vma_protect_and_query(&mut self, tc: TestCase) {
        self.address_space.protect_range(&tc);
        self.address_space.query_alloc_and_coverage(&tc);
        kvm::check_mapping_meta_relocation_and_alignment(&tc);
    }

    #[rule]
    fn guest_memory(&mut self, tc: TestCase) {
        kvm::check_guest_memory_isolation(&tc);
        kvm::check_guest_memory_vectors_and_cas(&tc);
    }

    #[rule]
    fn policy_and_network(&mut self, tc: TestCase) {
        kvm::check_policy_and_dangling_symlinks(&tc);
        kvm::check_network_endpoints(&tc);
    }

    #[rule]
    fn payload(&mut self, tc: TestCase) {
        kvm::check_shebang_parsing(&tc);
        kvm::check_elf64_parsing(&tc);
    }

    #[invariant]
    fn check_stateful_models(&self, _tc: TestCase) {
        self.bitmap.verify_invariants();
        self.address_space.verify_invariants();
    }
}

struct Broker {
    kvm: KvmBroker,
}

impl ScenarioMachine for Broker {
    const STEPS: i64 = 24;

    fn new(ctx: SandboxContext) -> Self {
        Self {
            kvm: KvmBroker::new(ctx),
        }
    }
}

#[hegel::state_machine]
#[allow(
    clippy::needless_pass_by_value,
    clippy::unused_self,
    reason = "Hegel state machine rules and invariants take &mut self and TestCase by value"
)]
impl Broker {
    #[rule]
    fn container_procfs(&mut self, tc: TestCase) {
        container::check_procfs_paths_and_open_how(&tc);
        container::check_procfs_fd_labels(&tc);
    }

    #[rule]
    fn container_process(&mut self, tc: TestCase) {
        container::check_remote_memory_reads(&tc);
        container::check_scoped_path_resolution(&tc);
    }

    #[rule]
    fn container_network(&mut self, tc: TestCase) {
        container::check_network_mediation(&tc);
        container::check_unix_socket_mediation(&tc);
    }

    #[rule]
    fn container_supervise(&mut self, tc: TestCase) {
        container::check_supervise_laws(tc);
    }

    #[rule]
    fn kvm_bitmap_insert(&mut self, tc: TestCase) {
        self.kvm.bitmap.insert(&tc);
    }

    #[rule]
    fn kvm_bitmap_remove(&mut self, tc: TestCase) {
        self.kvm.bitmap.remove(&tc);
    }

    #[rule(weight = 0.5)]
    fn kvm_bitmap_migrate(&mut self, tc: TestCase) {
        self.kvm.bitmap.migrate_base(&tc);
        self.kvm.bitmap.query_range(&tc);
    }

    #[rule]
    fn kvm_vma_map(&mut self, tc: TestCase) {
        self.kvm.address_space.map_range(&tc);
    }

    #[rule]
    fn kvm_vma_unmap(&mut self, tc: TestCase) {
        self.kvm.address_space.unmap_range(&tc);
    }

    #[rule]
    fn kvm_vma_protect_and_query(&mut self, tc: TestCase) {
        self.kvm.address_space.protect_range(&tc);
        self.kvm.address_space.query_alloc_and_coverage(&tc);
        kvm::check_mapping_meta_relocation_and_alignment(&tc);
    }

    #[rule]
    fn kvm_guest_memory(&mut self, tc: TestCase) {
        kvm::check_guest_memory_isolation(&tc);
        kvm::check_guest_memory_vectors_and_cas(&tc);
    }

    #[rule]
    fn kvm_policy_and_network(&mut self, tc: TestCase) {
        kvm::check_policy_and_dangling_symlinks(&tc);
        kvm::check_network_endpoints(&tc);
    }

    #[rule]
    fn kvm_payload(&mut self, tc: TestCase) {
        kvm::check_shebang_parsing(&tc);
        kvm::check_elf64_parsing(&tc);
    }

    #[invariant]
    fn check_stateful_models(&self, _tc: TestCase) {
        self.kvm.bitmap.verify_invariants();
        self.kvm.address_space.verify_invariants();
    }
}
