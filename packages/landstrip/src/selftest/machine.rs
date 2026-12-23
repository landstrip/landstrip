// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::context::SandboxContext;
use anyhow::Context;
use fastrand::Rng;

macro_rules! sandbox {
    ($name:ident, $steps:literal, $($(#[cfg($guard:meta)])? $action:ident),+ $(,)?) => {
        pub struct $name(SandboxState);

        impl $crate::selftest::machine::ScenarioMachine for $name {
            const STEPS: u32 = $steps;

            fn new(ctx: SandboxContext) -> anyhow::Result<Self> {
                SandboxState::new(ctx).map(Self)
            }

            fn step(&mut self, rng: &mut fastrand::Rng) -> anyhow::Result<()> {
                use anyhow::Context as _;
                let (name, action) = rng.choice([
                    $($(#[cfg($guard)])? (stringify!($action), Self::$action as $crate::selftest::machine::Action),)+
                ]).context("no actions for this platform")?;
                action(&mut self.0, rng).context(name)
            }

            fn verify(&self) -> anyhow::Result<()> {
                self.0.verify_invariants()
            }
        }
    };
}

pub(super) use sandbox;
pub(super) type Action = fn(&mut super::state::SandboxState, &mut Rng) -> anyhow::Result<()>;

pub(super) trait Sample: strum::VariantArray + Copy {
    fn sample(rng: &mut Rng) -> anyhow::Result<Self> {
        rng.choice(Self::VARIANTS)
            .copied()
            .with_context(|| format!("no variants of {}", std::any::type_name::<Self>()))
    }
}

impl<T: strum::VariantArray + Copy> Sample for T {}

pub(super) fn draw_ascii(
    rng: &mut Rng,
    alphabet: &[u8],
    len: std::ops::RangeInclusive<usize>,
) -> anyhow::Result<String> {
    (0..rng.usize(len))
        .map(|_| {
            rng.choice(alphabet)
                .copied()
                .map(char::from)
                .context("empty alphabet")
        })
        .collect()
}

pub trait ScenarioMachine: Sized {
    const STEPS: u32;

    fn new(ctx: SandboxContext) -> anyhow::Result<Self>;
    fn step(&mut self, rng: &mut Rng) -> anyhow::Result<()>;
    fn verify(&self) -> anyhow::Result<()> {
        Ok(())
    }

    fn run_case(ctx: SandboxContext, rng: &mut Rng) -> anyhow::Result<()> {
        let mut model = Self::new(ctx).context("initialize model")?;
        model.verify().context("initial state")?;
        for step in 1..=Self::STEPS {
            model.step(rng).with_context(|| format!("step {step}"))?;
            model
                .verify()
                .with_context(|| format!("after step {step}"))?;
        }
        Ok(())
    }
}
