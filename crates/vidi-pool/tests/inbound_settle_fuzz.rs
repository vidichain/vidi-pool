// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate.

//! Inbound parse fuzz + settlement invariant breadth.
//!
//! Census note (zero rebuild): proptest_pool.rs already drives the vardiff
//! clamp/step and the Window settle conservation (256 cases each); the two
//! live drills (pool_live, pool_settle_live) cover the replica faces.
//! This file adds the MISSING faces only:
//!   1. inbound parse primitives — every decoder the bin-private `route`
//!      reaches (share_target_met / share_bits_with / share_weight /
//!      share_key), driven over arbitrary inputs: no panic, fail-closed
//!      rejects, determinism. The router itself is bin-private (same
//!      constraint the faucet audit batches handled), so the props pin the
//!      exact primitives it calls, in the same order.
//!   2. settlement breadth — the PplnsWindow ring settle (never prop-tested)
//!      over arbitrary share sequences: exact conservation Σpay+dust==reward,
//!      deterministic ordering, ring-cap slide, forfeit removal, and the
//!      ZERO-FEE red line pinned literally: the reserve can only ever
//!      receive dust, there is no operator fee face anywhere in the output.

use proptest::prelude::*;
use vidi_pool::{share_bits_with, share_key, share_target_met, share_weight, PplnsWindow, Window};

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// Any input string is a legal probe: share_target_met answers a bool,
    /// never panics, and is deterministic — bit-exact pass-through of the
    /// consensus judge primitive (check_target_v2). A leading non-hex char
    /// fails closed; a non-hex char AFTER a satisfying zero-prefix is
    /// unreachable (the prefix check returns first) — pinned by the
    /// pass-through equality, not by a stronger claim.
    #[test]
    fn share_target_never_panics_and_rejects_garbage(
        raw in prop::collection::vec(any::<u8>(), 0..=80),
        bits in 0u32..=256,
        height in 0u64..u64::MAX,
    ) {
        let digest = String::from_utf8_lossy(&raw).into_owned();
        let a = share_target_met(&digest, bits, height);
        let b = share_target_met(&digest, bits, height);
        prop_assert_eq!(a, b, "deterministic");
        prop_assert_eq!(
            a,
            tnet_core::validate::check_target_v2(&digest, bits as usize),
            "pass-through of the consensus judge, bit-exact"
        );
        if digest
            .chars()
            .next()
            .map(|c| c.to_digit(16).is_none())
            .unwrap_or(false)
        {
            prop_assert!(!a, "leading non-hex char fails closed");
        }
    }

    /// share bits: the margin subtraction saturates and never reaches zero.
    #[test]
    fn share_bits_clamp(network_bits in any::<u32>(), margin in any::<u32>()) {
        let got = share_bits_with(network_bits, margin);
        let want = network_bits.saturating_sub(margin).max(1);
        prop_assert_eq!(got, want);
        prop_assert!(got >= 1, "impossible zero-bit target must never surface");
        prop_assert!(got <= network_bits.max(1));
    }

    /// Share weight is monotone in bits and never overflows u64 (the 63 cap).
    #[test]
    fn share_weight_monotone(lo in 0u32..=256, hi in 0u32..=256) {
        let (lo, hi) = (lo.min(hi), lo.max(hi));
        prop_assert!(share_weight(lo) <= share_weight(hi), "monotone");
        prop_assert_eq!(share_weight(hi), 1u64 << hi.min(63), "cap at 63 bits");
    }

    /// share_key: fixed 64-char lowercase hex, deterministic, and sensitive
    /// to every input component (distinctness spot-check, not a collision proof).
    #[test]
    fn share_key_shape_and_sensitivity(
        seed in prop::collection::vec(any::<u8>(), 0..=64),
        nonce in any::<u64>(),
        miner in prop::collection::vec(any::<u8>(), 0..=64),
    ) {
        let seed = String::from_utf8_lossy(&seed).into_owned();
        let miner = String::from_utf8_lossy(&miner).into_owned();
        let k = share_key(&seed, nonce, &miner);
        prop_assert_eq!(k.len(), 64, "sha256 hex");
        prop_assert!(k.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        prop_assert_eq!(k.clone(), share_key(&seed, nonce, &miner), "deterministic");
        let alt_seed = format!("{seed}x");
        prop_assert_ne!(share_key(&alt_seed, nonce, &miner), k.clone(), "seed-sensitive");
        prop_assert_ne!(share_key(&seed, nonce.wrapping_add(1), &miner), k.clone(), "nonce-sensitive");
        prop_assert_ne!(share_key(&seed, nonce, &format!("{miner}x")), k, "miner-sensitive");
    }

    /// PplnsWindow settle conserves EXACTLY over arbitrary share sequences
    /// and slice sizes: Σpayout + reserve delta == reward, every payout
    /// positive, addresses sorted, and the window only ever shrinks.
    #[test]
    fn pplns_settle_conserves_exactly(
        shares in prop::collection::vec((0usize..6, 1u64..(1 << 20)), 1..=48),
        reward in 1u64..u64::MAX / 4,
        n_work in 0u128..(1 << 40),
        reserve_seed in 0u64..1_000_000,
    ) {
        let mut w = PplnsWindow::new(reserve_seed, 64);
        let names: [&str; 6] = ["m0", "m1", "m2", "m3", "m4", "m5"];
        let mut expect_total: u128 = 0;
        for (i, weight) in &shares {
            w.add_weight(names[*i], *weight);
            expect_total += *weight as u128;
        }
        prop_assert_eq!(w.total_weight(), expect_total.min(64 * (1u64 << 20) as u128),
                        "ring cap bounds the live window");
        let reserve_before = w.reserve;
        let len_before = w.len();
        let payouts = w.settle(reward, n_work);
        let paid: u128 = payouts.iter().map(|(_, p)| *p as u128).sum();
        prop_assert_eq!(
            paid + (w.reserve - reserve_before) as u128,
            reward as u128,
            "Σpayout + reserve delta == reward, exactly — no third face"
        );
        prop_assert!(payouts.iter().all(|(_, p)| *p > 0), "dust-only miners are not listed");
        prop_assert!(payouts.windows(2).all(|a| a[0].0 <= a[1].0), "deterministic order");
        prop_assert!(w.len() <= len_before, "settle slides, never grows");
        // zero-fee red line, literal: nothing outside {payouts, dust} exists
        // — the reserve delta is BY CONSTRUCTION reward − Σpayout (asserted
        // above); there is no operator fee field, no cut, no receiver.
    }

    /// Zero-reward and empty-window settles are no-ops that route the whole
    /// reward to the reserve (the cushion, not a fee).
    #[test]
    fn pplns_degenerate_settles_route_to_reserve(
        reserve_seed in 0u64..1_000_000,
        reward in 1u64..u64::MAX,
    ) {
        let mut w = PplnsWindow::new(reserve_seed, 16);
        prop_assert!(w.settle(0, 1 << 30).is_empty(), "zero reward pays nothing");
        prop_assert_eq!(w.reserve, reserve_seed, "and must not touch the reserve");
        let payouts = w.settle(reward, 0); // empty window: n_work irrelevant
        prop_assert!(payouts.is_empty());
        prop_assert_eq!(w.reserve, reserve_seed.saturating_add(reward));
    }

    /// forfeit removes exactly the named miner's work; an unknown address
    /// forfeits nothing; conservation of the remaining window is exact.
    #[test]
    fn forfeit_removes_exactly(
        shares in prop::collection::vec((0usize..6, 1u64..(1 << 20)), 1..=32),
        victim in 0usize..6,
        reward in 1u64..u64::MAX / 4,
        n_work in 0u128..(1 << 40),
        reserve_seed in 0u64..1_000_000,
    ) {
        let names: [&str; 6] = ["m0", "m1", "m2", "m3", "m4", "m5"];
        let mut w = PplnsWindow::new(reserve_seed, 128);
        let mut expected: std::collections::HashMap<usize, u128> = Default::default();
        for (i, weight) in &shares {
            w.add_weight(names[*i], *weight);
            *expected.entry(*i).or_insert(0) += *weight as u128;
        }
        let total_before = w.total_weight();
        let victim_w = expected.get(&victim).copied().unwrap_or(0);
        let removed = w.forfeit(names[victim]);
        prop_assert_eq!(removed, victim_w, "removed work == the victim's work");
        prop_assert_eq!(w.total_weight(), total_before - victim_w);
        prop_assert!(!w.per_miner_weights().iter().any(|(a, _)| *a == names[victim]));
        // an unknown address forfeits zero
        prop_assert_eq!(w.forfeit("never-joined"), 0u128);
        // and the window still settles exactly after the removal
        let reserve_before = w.reserve;
        let payouts = w.settle(reward, n_work);
        let paid: u128 = payouts.iter().map(|(_, p)| *p as u128).sum();
        prop_assert_eq!(paid + (w.reserve - reserve_before) as u128, reward as u128);
    }

    /// Window (simple) edge domains: zero weights never pay, repeated
    /// credits accumulate, an empty window routes everything to the
    /// reserve, and a max-value reward cannot mint atoms out of thin air.
    #[test]
    fn window_edge_domains(
        reward in 1u64..u64::MAX,
        reserve_seed in 0u64..1_000_000,
    ) {
        // empty window
        let mut w = Window::new(reserve_seed);
        prop_assert!(w.settle(reward).is_empty());
        prop_assert_eq!(w.reserve, reserve_seed.saturating_add(reward));
        // zero-weight credits are structurally possible; they must not pay
        let mut w = Window::new(0);
        w.add_weight("ghost", 0);
        prop_assert_eq!(w.total_weight(), 0u128);
        prop_assert!(w.settle(reward).is_empty());
        prop_assert_eq!(w.reserve, reward, "all dust, no payout");
        // accumulation: same miner twice = the sum
        let mut w = Window::new(0);
        w.add_weight("m", 5);
        w.add_weight("m", 7);
        prop_assert_eq!(w.total_weight(), 12u128);
        let payouts = w.settle(12);
        prop_assert_eq!(payouts, vec![("m".to_string(), 12u64)]);
        // max reward, saturated pot: pot is a u64 (reserve+reward saturates),
        // conservation still exact against the SATURATED pot — no minting
        let mut w = Window::new(u64::MAX);
        w.add_weight("m", 1);
        let payouts = w.settle(u64::MAX);
        let paid: u128 = payouts.iter().map(|(_, p)| *p as u128).sum();
        let pot = u64::MAX.saturating_add(u64::MAX); // == u64::MAX, per the u64 pot
        prop_assert_eq!(paid + w.reserve as u128, pot as u128, "saturated pot conserved");
    }
}
