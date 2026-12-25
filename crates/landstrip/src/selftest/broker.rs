// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod container;
mod kvm;

use self::kvm::{AddressSpaceModel, BitmapModel};
use super::context::SandboxContext;
use super::machine::{ScenarioMachine, draw_ascii};
use crate::host::Shield;
use anyhow::{Context, Result};
use fastrand::Rng;

pub(super) struct Broker;

impl Broker {
    pub(super) fn run_case(ctx: SandboxContext, rng: &mut Rng) -> Result<()> {
        match ctx.shield {
            Shield::Container => ContainerBroker::run_case(ctx, rng),
            Shield::Machine | Shield::ContainerMachine | Shield::MachineContainer => {
                KvmBroker::run_case(ctx, rng)
            }
        }
    }
}

struct ContainerBroker;

impl ScenarioMachine for ContainerBroker {
    const STEPS: u32 = 16;

    fn new(_ctx: SandboxContext) -> Result<Self> {
        Ok(Self)
    }

    fn step(&mut self, rng: &mut Rng) -> Result<()> {
        match rng.u8(0..4) {
            0 => {
                container::check_procfs_paths_and_open_how(rng)
                    .context("procfs paths and open_how")?;
                container::check_procfs_fd_labels(rng).context("procfs fd labels")
            }
            1 => {
                container::check_remote_memory_reads(rng).context("process memory reads")?;
                container::check_scoped_path_resolution(rng).context("process path resolution")
            }
            2 => {
                container::check_network_mediation(rng).context("network mediation")?;
                container::check_unix_socket_mediation(rng).context("Unix socket mediation")
            }
            _ => container::check_supervise_laws(rng).context("supervise"),
        }
    }
}

struct KvmBroker {
    bitmap: BitmapModel,
    address_space: AddressSpaceModel,
}

impl ScenarioMachine for KvmBroker {
    const STEPS: u32 = 24;

    fn new(_ctx: SandboxContext) -> Result<Self> {
        Ok(Self {
            bitmap: BitmapModel::new(),
            address_space: AddressSpaceModel::new(),
        })
    }

    fn step(&mut self, rng: &mut Rng) -> Result<()> {
        match rng.u8(0..17) {
            0..=1 => self.bitmap.insert(rng).context("bitmap insert"),
            2..=3 => self.bitmap.remove(rng).context("bitmap remove"),
            4 => {
                self.bitmap.migrate_base(rng).context("bitmap migrate")?;
                self.bitmap
                    .query_range(rng)
                    .context("bitmap query after migration")
            }
            5..=6 => self.address_space.map_range(rng).context("VMA map"),
            7..=8 => self.address_space.unmap_range(rng).context("VMA unmap"),
            9..=10 => {
                self.address_space.protect_range(rng);
                self.address_space
                    .query_alloc_and_coverage(rng)
                    .context("VMA protect and query")?;
                kvm::check_mapping_meta_relocation_and_alignment(rng)
                    .context("VMA relocation and alignment")
            }
            11..=12 => {
                kvm::check_guest_memory_isolation(rng).context("guest memory isolation")?;
                kvm::check_guest_memory_vectors_and_cas(rng).context("guest memory vectors and CAS")
            }
            13..=14 => {
                kvm::check_policy_and_dangling_symlinks(rng)
                    .context("policy and dangling symlinks")?;
                kvm::check_network_endpoints(rng).context("network endpoints")
            }
            _ => {
                kvm::check_shebang_parsing(rng).context("payload shebang")?;
                kvm::check_elf64_parsing(rng).context("payload ELF64")
            }
        }
    }

    fn verify(&self) -> Result<()> {
        self.bitmap
            .verify_invariants()
            .context("bitmap invariants")?;
        self.address_space
            .verify_invariants()
            .context("VMA invariants")
    }
}
