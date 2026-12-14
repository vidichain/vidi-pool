// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! G10: property tests over the pool's accounting and vardiff math.

use proptest::prelude::*;
use vidi_pool::{next_target_bits, Window, MAX_MARGIN};

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// vardiff: the next target always stays inside
    /// `[max(1, baseline - MAX_MARGIN), baseline]`, moves by at most one bit,
    /// and moves in the observed direction.
    #[test]
    fn vardiff_clamps_and_steps(
        cur in 0u32..64,
        baseline in 0u32..64,
        dt_ms in 0u64..60_000,
    ) {
        let next = next_target_bits(cur, baseline, dt_ms);
        let lo = baseline.saturating_sub(MAX_MARGIN).max(1);
        let hi = baseline.max(1);
        prop_assert!(next >= lo && next <= hi, "next {} outside [{},{}]", next, lo, hi);
        // a target already outside the clamp band is snapped back to it, so
        // the one-bit step rule is asserted only for in-band inputs
        if cur >= lo && cur <= hi {
            let delta = next as i64 - cur as i64;
            prop_assert!(delta.abs() <= 1, "step larger than one bit: {}", delta);
            let tgt = 3_000u64;
            if dt_ms > tgt * 2 && cur > lo { prop_assert!(next <= cur); }
            if dt_ms * 2 < tgt && cur < hi { prop_assert!(next >= cur); }
        }
        prop_assert_eq!(next, next_target_bits(cur, baseline, dt_ms), "determinism");
    }

    /// Worked settlement: paid + new reserve equals the pot exactly, for any
    /// mix of weights, and the window is cleared afterwards.
    #[test]
    fn settle_conserves_exactly(
        weights in prop::collection::vec(1u64..(1 << 20), 1..=8),
        reward in 0u64..1_000_000_000_000,
        reserve_seed in 0u64..1_000_000,
    ) {
        let mut w = Window::new(reserve_seed);
        for (i, weight) in weights.iter().enumerate() {
            w.add_weight(&format!("miner{i}"), *weight);
        }
        let expected_total: u128 = weights.iter().map(|x| *x as u128).sum();
        prop_assert_eq!(w.total_weight(), expected_total);
        let payouts = w.settle(reward);
        let paid: u64 = payouts.iter().map(|(_, p)| *p).sum();
        let pot = reserve_seed as u128 + reward as u128;
        prop_assert_eq!(paid as u128 + w.reserve as u128, pot);
        prop_assert_eq!(w.total_weight(), 0);
        // deterministic ordering of payouts
        prop_assert!(payouts.windows(2).all(|p| p[0].0 <= p[1].0));
    }
}
