//! vidi-pool — share accounting and payout math.
//!
//! Shares: a miner reports a unit whose `pow_digest` meets the **share
//! target** (network bits minus a margin, so shares are far more frequent
//! than blocks). v0.1 limitation, stated plainly: the pool credits shares
//! on the digest alone (cheap check) — it does NOT recompute the forward
//! per share (that is the GPU-sized work the network itself does on every
//! block). Forgery is therefore possible per-share but is caught at block
//! level: only blocks that pass the node's GPU full-recompute settle payouts,
//! and settlement re-prorates over the window, so systematic freeloaders
//! dilute themselves while honest miners stay proportional.
//!
//! Payout: on an accepted block, the 70% miner coinbase is split pro-rata
//! over the window's shares (integer floor; remainder rolls into the pool
//! reserve — never a fee: the protocol's permanent split is untouched).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

pub use tnet_core::validate::check_target_v2;

/// Default share margin: shares are 4 bits easier than the network target
/// (16× more frequent).
pub const SHARE_MARGIN: u32 = 4;

/// Cheap share-target check — bit-granular v2 only. v0.3 runs the v2 target
/// from genesis (no hex-prefix era), so the old below-retarget branch is gone;
/// `height` stays in the signature because share accounting still names the
/// height a share was found at.
pub fn share_target_met(pow_digest: &str, bits: u32, height: u64) -> bool {
    let _ = height;
    check_target_v2(pow_digest, bits as usize)
}

/// Derive share bits with a caller-supplied margin (0 keeps network bits;
/// the `.max(1)` floor prevents an impossible zero-bit target).
pub fn share_bits_with(network_bits: u32, margin: u32) -> u32 {
    network_bits.saturating_sub(margin).max(1)
}

/// Derive the share bits for a network target — the default-margin
/// ([`SHARE_MARGIN`]) version.
pub fn share_bits(network_bits: u32) -> u32 {
    share_bits_with(network_bits, SHARE_MARGIN)
}

// ---- vardiff (R3a) + difficulty-weighted accounting --------------------
//
// The pool keeps each miner's share target near a rate (one share every
// `TARGET_SHARE_S`), adapting ±1 bit at a time and never letting a target sit
// more than `MAX_MARGIN` bits below the network baseline (so a share can never
// be cheaper than the baseline implies). Because targets differ per miner,
// accounting is by *work* (`2^bits` per share), not raw share count.

/// vardiff: target seconds between a miner's shares.
pub const TARGET_SHARE_S: u64 = 3;
/// vardiff: how many bits below the network baseline a share target may reach.
pub const MAX_MARGIN: u32 = 8;
/// Difficulty weight of one share found at `bits` leading-zero bits: `2^bits`.
/// Shares with different targets are compared fairly by this weight in settle.
pub fn share_weight(bits: u32) -> u64 {
    1u64 << bits.min(63)
}

/// vardiff: the next target bit count for a miner whose last two shares were
/// `dt_ms` apart. Too slow (> 2× target interval) → easier (−1 bit, floored at
/// `baseline − MAX_MARGIN`, and never below 1); too fast (< ½ target interval)
/// → harder (+1 bit, capped at `baseline`). Otherwise unchanged. The result is
/// always clamped to `[max(1, baseline − MAX_MARGIN), baseline]`.
pub fn next_target_bits(cur: u32, baseline: u32, dt_ms: u64) -> u32 {
    let lo = baseline.saturating_sub(MAX_MARGIN).max(1);
    let hi = baseline.max(1);
    let tgt_ms = TARGET_SHARE_S * 1000;
    let mut next = cur;
    if dt_ms > tgt_ms * 2 {
        next = cur.saturating_sub(1);
    } else if dt_ms * 2 < tgt_ms {
        next = cur.saturating_add(1);
    }
    next.clamp(lo, hi)
}

/// One mining window: difficulty-weighted share work since the last settled
/// block. With per-miner vardiff targets, a raw share count is not fair; we
/// accumulate `2^bits` work per share and split by work in [`Window::settle`].
#[derive(Default)]
pub struct Window {
    /// miner address → accumulated share work (Σ 2^bits).
    pub work: HashMap<String, u128>,
    pub reserve: u64,
}

impl Window {
    pub fn new(reserve_seed: u64) -> Self {
        Window {
            work: HashMap::new(),
            reserve: reserve_seed,
        }
    }

    /// Credit `weight` (`2^bits` of a share) to a miner.
    pub fn add_weight(&mut self, miner_addr: &str, weight: u64) {
        *self.work.entry(miner_addr.to_string()).or_insert(0) += weight as u128;
    }

    pub fn total_weight(&self) -> u128 {
        self.work.values().sum()
    }

    /// Settle a reward pro-rata *by work* (integer floor). Remainder + previous
    /// reserve stays in the reserve. Returns per-miner payouts and clears the
    /// window. Conservation holds exactly: Σ payout + new reserve == pot.
    pub fn settle(&mut self, reward: u64) -> Vec<(String, u64)> {
        let total = self.total_weight();
        let mut out = Vec::new();
        if total == 0 {
            self.reserve = self.reserve.saturating_add(reward);
            return out;
        }
        let pot = self.reserve.saturating_add(reward);
        let mut paid = 0u64;
        let mut miners: Vec<&String> = self.work.keys().collect();
        miners.sort();
        for addr in miners {
            let w = self.work[addr];
            let pay = ((pot as u128) * w / total) as u64;
            if pay > 0 {
                out.push((addr.clone(), pay));
                paid += pay;
            }
        }
        self.reserve = pot - paid;
        self.work.clear();
        out
    }
}

/// vardiff: the next target bit count with caller-supplied knobs (the env
/// surfaces `POOL_TARGET_SHARE_S` / `POOL_MAX_MARGIN`; the const version
/// above delegates here with the defaults).
pub fn next_target_bits_with(
    cur: u32,
    baseline: u32,
    dt_ms: u64,
    target_share_s: u64,
    max_margin: u32,
) -> u32 {
    let lo = baseline.saturating_sub(max_margin).max(1);
    let hi = baseline.max(1);
    let tgt_ms = target_share_s * 1000;
    let mut next = cur;
    if dt_ms > tgt_ms * 2 {
        next = cur.saturating_sub(1);
    } else if dt_ms * 2 < tgt_ms {
        next = cur.saturating_add(1);
    }
    next.clamp(lo, hi)
}

// ---- PPLNS accounting window (pool v0.4, design §3) --------------
//
// The `Window` above is the PROP-family round window: it settles on every
// accepted hit and clears, which leaves round position exploitable (a
// miner can mine a round's head and quit a long round — Rosenfeld 2011).
// The PPLNS window below replaces it on the server: a share stays in the
// window across block boundaries and is paid at every settlement whose
// last-N-work slice still contains it (~k slices in steady state, 1/k of
// the pot each), so income converges to plain work-proportional with no
// position left to exploit.
//
// Residual rules (design §3.4): integer-floor dust goes to `reserve` —
// the fee cushion, never a fee to the operator; the boundary share at the
// N-work edge counts in full; shares slid out of the window are past
// their payout life (their expected income was delivered across earlier
// settlements). `reserve` never enters a pot: settle distributes `reward`
// only — conservation is Σpayout + dust == reward, exactly.

/// One share record in the PPLNS queue (oldest first).
#[derive(Clone, Debug, PartialEq)]
pub struct ShareRec {
    pub addr: String,
    /// difficulty weight of the share (`2^bits`), frozen at credit time —
    /// no time decay: the sliding window itself removes round position.
    pub weight: u64,
}

/// PPLNS accounting window: a capped queue of share records, a rolling
/// work total, and the pool's fee-cushion reserve.
pub struct PplnsWindow {
    queue: VecDeque<ShareRec>,
    total_work: u128,
    /// fee cushion + accumulated floor dust; never negative, never an
    /// operator fee, never part of any settlement pot.
    pub reserve: u64,
    ring_cap: usize,
}

impl PplnsWindow {
    pub fn new(reserve_seed: u64, ring_cap: usize) -> Self {
        PplnsWindow {
            queue: VecDeque::new(),
            total_work: 0,
            reserve: reserve_seed,
            ring_cap: ring_cap.max(16),
        }
    }

    /// Credit one share; the ring cap only guards memory (design §7 default
    /// 8192 ≫ the expected window depth ~3×2^margin ≤ 768 records).
    pub fn add_weight(&mut self, addr: &str, weight: u64) {
        self.queue.push_back(ShareRec {
            addr: addr.to_string(),
            weight,
        });
        self.total_work += weight as u128;
        while self.queue.len() > self.ring_cap {
            if let Some(r) = self.queue.pop_front() {
                self.total_work -= r.weight as u128;
            }
        }
    }

    pub fn total_weight(&self) -> u128 {
        self.total_work
    }

    /// Serialize the live window (shares + reserve) for a restart. The PPLNS
    /// window is the one piece of settlement state a restart would otherwise
    /// erase: funded rounds then settle over an empty roster and whole pots
    /// move to the reserve.
    pub fn snapshot(&self) -> serde_json::Value {
        let shares: Vec<serde_json::Value> = self
            .queue
            .iter()
            .map(|r| serde_json::json!({"a": r.addr, "w": r.weight}))
            .collect();
        serde_json::json!({
            "v": 1,
            "reserve": self.reserve,
            "ring_cap": self.ring_cap,
            "shares": shares,
        })
    }

    /// Restore a window from `snapshot`. Weights are re-added, which
    /// recomputes total_work and enforces the ring cap, so a hand-edited or
    /// truncated snapshot cannot inflate the window.
    pub fn restore(snapshot: &serde_json::Value, default_cap: usize) -> Result<Self, String> {
        let cap = snapshot["ring_cap"]
            .as_u64()
            .map(|c| c as usize)
            .unwrap_or(default_cap);
        let reserve = snapshot["reserve"].as_u64().unwrap_or(0);
        let shares = snapshot["shares"]
            .as_array()
            .ok_or_else(|| "window snapshot has no shares array".to_string())?;
        let mut w = PplnsWindow::new(reserve, cap);
        for s in shares {
            let a = s["a"]
                .as_str()
                .ok_or_else(|| "window share without addr".to_string())?;
            let wt = s["w"]
                .as_u64()
                .ok_or_else(|| "window share without weight".to_string())?;
            w.add_weight(a, wt);
        }
        Ok(w)
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Settle a reward over the last `n_work` work slice, floor per miner
    /// in deterministic address order. Dust goes to the reserve (cushion);
    /// the slice's older neighbours are slid out — paid life delivered.
    /// Conservation holds exactly: Σ payout + reserve delta == reward.
    pub fn settle(&mut self, reward: u64, n_work: u128) -> Vec<(String, u64)> {
        if reward == 0 {
            return Vec::new();
        }
        if self.queue.is_empty() {
            self.reserve = self.reserve.saturating_add(reward);
            return Vec::new();
        }
        // walk from the newest share backwards until `n_work` work is
        // covered; the boundary share counts in full (§3.4-2).
        let mut acc: u128 = 0;
        let mut start = self.queue.len();
        for i in (0..self.queue.len()).rev() {
            acc += self.queue[i].weight as u128;
            start = i;
            if acc >= n_work {
                break;
            }
        }
        let slice_work = acc;
        let mut per: BTreeMap<String, u128> = BTreeMap::new();
        for r in self.queue.iter().skip(start) {
            *per.entry(r.addr.clone()).or_insert(0) += r.weight as u128;
        }
        let mut paid_total: u64 = 0;
        let mut out = Vec::with_capacity(per.len());
        for (addr, w) in per {
            let pay = ((reward as u128) * w / slice_work) as u64;
            if pay > 0 {
                paid_total = paid_total.saturating_add(pay);
                out.push((addr, pay));
            }
        }
        // dust → the cushion; Σpay + dust == reward exactly (each floor is
        // per-miner, and floor sums cannot exceed the whole).
        self.reserve = self.reserve.saturating_add(reward - paid_total);
        // slide: everything older than the slice leaves the window.
        for _ in 0..start {
            if let Some(r) = self.queue.pop_front() {
                self.total_work -= r.weight as u128;
            }
        }
        out
    }

    /// Remove all of `addr`'s entries (spot-check failure or settlement
    /// delinquency). Returns the removed work; conservation after forfeit
    /// stays exact because the pot is computed from the surviving slice.
    pub fn forfeit(&mut self, addr: &str) -> u128 {
        let mut removed: u128 = 0;
        let mut i = 0;
        while i < self.queue.len() {
            if self.queue[i].addr == addr {
                let r = self.queue.remove(i).expect("index in range");
                removed += r.weight as u128;
            } else {
                i += 1;
            }
        }
        self.total_work = self.total_work.saturating_sub(removed);
        removed
    }

    /// Per-miner window weights, heaviest first (address as tiebreak) —
    /// the operator's and each miner's own "what the window owes me"
    /// view (an earnings self-check face).
    pub fn per_miner_weights(&self) -> Vec<(String, u64)> {
        let mut per: BTreeMap<String, u64> = BTreeMap::new();
        for r in &self.queue {
            *per.entry(r.addr.clone()).or_insert(0) += r.weight;
        }
        let mut out: Vec<(String, u64)> = per.into_iter().collect();
        out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        out
    }
}

/// PPLNS slice size: `rounds` × the expected work of one block at
/// `baseline_bits` (design §3.1 — N_work = 3 × 2^baseline by default).
/// Work-denominated so the window is difficulty-independent in block
/// units and vardiff shares compare fairly by weight.
pub fn pplns_n_work(baseline_bits: u32, rounds: u64) -> u128 {
    (1u128 << baseline_bits.min(100)) * (rounds.max(1) as u128)
}

// ---- settlement obligations (pool v0.4, design §2.3, r2) ---------
//
// The chain pays the 70% miner coinbase straight to the finder; the pool
// only ever handles what a committed finder forwards. A round's forwarding
// clock starts at LIQUIDITY (the finder's spendable balance covers the
// expected coinbase), NOT at the hit: a fresh coinbase sits in mining
// escrow until the miner seals it (default seal rhythm 16 blocks, burn
// window 64 — v03.rs ESCROW_WINDOW), so a deadline counted from the hit
// would make every honest default-config miner systematically delinquent
// on money they cannot yet spend.

/// Round lifecycle. Terminal: Paid / Skipped / Delinquent / Expired / Burned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObligationState {
    /// obligation exists; waiting for the finder's balance to cover it
    Funding,
    /// liquidity observed at `liq_h`; the forwarding window is running
    Liquid,
    /// a verified forward arrived in time; settlement triggered
    Funded,
    /// payout executed and the acta receipt written
    Paid,
    /// funded round whose settlement window was empty (no work to split):
    /// nothing to pay, no tx, no receipt — a distinct terminal state, never
    /// "paid with an empty tx_id"
    Skipped,
    /// liquid but no verified forward by `liq_h + fwd_deadline_h`
    Delinquent,
    /// uncommitted finder: no payout, no penalty; the window rolls on
    Expired,
    /// never liquid within `liq_cap_h`: the escrow burned (funds never in
    /// hand); no penalty, the window rolls on
    Burned,
}

/// Unix seconds - the wall-clock anchor persisted on an obligation row.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One finder round: the forwarding obligation attached to an accepted
/// (or index-adjudicated) block.
#[derive(Clone, Debug)]
pub struct Obligation {
    pub height: u64,
    /// finder's 33-byte address (hex)
    pub finder: String,
    /// expected forward = the height's 70% miner coinbase (`coinbase_for`)
    pub expected: u64,
    pub opened_at_h: u64,
    /// Wall-clock opening time (unix seconds) - PERSISTED, unlike the
    /// `opened_at` anchor below (which is per-process and deliberately
    /// refreshed on load). It is the anchor the relay pacing gate falls back
    /// to when the pool's in-memory attempt map is empty, i.e. right after a
    /// restart: without it a duplicate candidate for a height whose first
    /// candidate is still under committee verification slips through the
    /// pacing window and buys a second committee round for one height.
    pub opened_at_wall: u64,
    /// tip height at which liquidity was first observed; None until then
    pub liq_h: Option<u64>,
    /// Wall-clock anchors for the time deadlines. The env knobs are named in
    /// HOURS (`POOL_FWD_DEADLINE_H`/`POOL_LIQ_CAP_H`); the heights above are
    /// kept for indexing/display only. A restored obligation gets fresh
    /// anchors (the pool's load path) — conservative: it never strikes a
    /// round whose window this process did not witness.
    pub opened_at: Option<Instant>,
    pub liq_at: Option<Instant>,
    pub state: ObligationState,
    pub funded_tx: Option<String>,
    pub paid_tx: Option<String>,
    pub fwd_strikes: u32,
}

/// Settlement knobs (all env-tunable at the server; design §7).
#[derive(Clone, Copy, Debug)]
pub struct SettleCfg {
    pub fwd_deadline_h: u64,
    pub liq_cap_h: u64,
    pub fee_allowance: u64,
    pub fwd_strikes_ban: u32,
}

impl Obligation {
    pub fn new(height: u64, finder: &str, expected: u64, tip_h: u64) -> Self {
        Obligation {
            height,
            finder: finder.to_string(),
            expected,
            opened_at_h: tip_h,
            opened_at_wall: unix_now(),
            liq_h: None,
            opened_at: Some(Instant::now()),
            liq_at: None,
            state: ObligationState::Funding,
            funded_tx: None,
            paid_tx: None,
            fwd_strikes: 0,
        }
    }

    /// Observe the finder's spendable balance; starts the forwarding clock
    /// when the balance first covers `expected − allowance`. Returns true
    /// when the clock started on this call.
    pub fn observe_liquidity(&mut self, balance: u64, tip_h: u64, cfg: &SettleCfg) -> bool {
        self.observe_liquidity_at(balance, tip_h, cfg, Instant::now())
    }

    /// `observe_liquidity` with an injected clock (tests).
    pub fn observe_liquidity_at(
        &mut self,
        balance: u64,
        tip_h: u64,
        cfg: &SettleCfg,
        now: Instant,
    ) -> bool {
        if self.state != ObligationState::Funding {
            return false;
        }
        let need = self.expected.saturating_sub(cfg.fee_allowance);
        if balance >= need {
            self.liq_h = Some(tip_h);
            self.liq_at = Some(now);
            self.state = ObligationState::Liquid;
            true
        } else {
            false
        }
    }

    /// Advance the deadline machinery to `tip_h`; returns the terminal event
    /// that fired on this call, if any.
    pub fn advance(&mut self, tip_h: u64, cfg: &SettleCfg) -> Option<ObligationState> {
        self.advance_at(tip_h, cfg, Instant::now())
    }

    /// `advance` with an injected clock. The deadlines are WALL-CLOCK HOURS
    /// (`fwd_deadline_h`/`liq_cap_h`); `tip_h` is retained for call-site
    /// symmetry but no longer measures the deadline. Height-based deadlines
    /// were the release blocker: at a ~7-minute cadence 10 "hours" elapsed in
    /// ~70 minutes and honest finders were struck before their forward could
    /// mine (observed h=407).
    pub fn advance_at(
        &mut self,
        _tip_h: u64,
        cfg: &SettleCfg,
        now: Instant,
    ) -> Option<ObligationState> {
        match self.state {
            ObligationState::Funding => {
                let spent = self
                    .opened_at
                    .map(|t| now.saturating_duration_since(t))
                    .unwrap_or(Duration::ZERO);
                if spent >= Duration::from_secs(cfg.liq_cap_h.saturating_mul(3600)) {
                    self.state = ObligationState::Burned;
                    Some(ObligationState::Burned)
                } else {
                    None
                }
            }
            ObligationState::Liquid => {
                let spent = self
                    .liq_at
                    .map(|t| now.saturating_duration_since(t))
                    .unwrap_or(Duration::ZERO);
                if spent >= Duration::from_secs(cfg.fwd_deadline_h.saturating_mul(3600)) {
                    self.state = ObligationState::Delinquent;
                    self.fwd_strikes += 1;
                    Some(ObligationState::Delinquent)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// A verified forward arrived. `true` when it lands inside the window
    /// (Funded); late forwards are rejected here — the server routes the
    /// funds to the reserve and keeps the strike (design §2.3).
    pub fn note_funded(&mut self, tx_id: &str, tip_h: u64, cfg: &SettleCfg) -> bool {
        self.note_funded_at(tx_id, tip_h, cfg, Instant::now())
    }

    /// `note_funded` with an injected clock; the window is wall-clock hours
    /// counted from the liquidity observation.
    pub fn note_funded_at(
        &mut self,
        tx_id: &str,
        _tip_h: u64,
        cfg: &SettleCfg,
        now: Instant,
    ) -> bool {
        if self.state != ObligationState::Liquid {
            return false;
        }
        let spent = self
            .liq_at
            .map(|t| now.saturating_duration_since(t))
            .unwrap_or(Duration::ZERO);
        if spent <= Duration::from_secs(cfg.fwd_deadline_h.saturating_mul(3600)) {
            self.state = ObligationState::Funded;
            self.funded_tx = Some(tx_id.to_string());
            true
        } else {
            false
        }
    }

    pub fn is_banned(&self, cfg: &SettleCfg) -> bool {
        self.fwd_strikes >= cfg.fwd_strikes_ban
    }
}

/// Ack-face gate decision for a relayed hit (from the settlement-hardening
/// design: the round state machine and the funding deadline).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateDecision {
    /// all three gates passed — open the obligation
    Open,
    /// the (finder, height) key already exists in ANY state — idempotent
    /// no-open, never a second live round; idempotency crosses the accept
    /// boundary (a Paid obligation still answers Duplicate)
    Duplicate,
    /// the hit names a height that is not the next expected block
    Stale,
    /// the node refused the relay
    Refused,
}

/// Pure accept-boundary decision (no network, no clock): relay ok + the
/// height must be the next expected block (`tip + 1`; the caller passes a
/// cache-TTL-bypassing fresh tip) + the (finder, height) key absent across
/// ALL eight states. The caller turns every non-Open decision into an
/// `ok:false` answer with a readable err — never `ok:true` — so an
/// unlanded face never enters the miner's mined ledger (the miner's
/// reconcile face, tip_hash_is, then rules recovered/rejected).
pub fn obligation_gate(
    relay_ok: bool,
    hit_height: u64,
    tip: u64,
    existing: Option<ObligationState>,
) -> GateDecision {
    if !relay_ok {
        return GateDecision::Refused;
    }
    if hit_height != tip.saturating_add(1) {
        return GateDecision::Stale;
    }
    if existing.is_some() {
        return GateDecision::Duplicate;
    }
    GateDecision::Open
}

/// R2 strike-suppression guard: a Delinquent event on an obligation
/// whose height already carries a Funded|Paid sibling (the round's real
/// forward landed; this obligation is a same-height ghost — e.g. a
/// duplicate-relay legacy) downgrades to Burned: zero forfeit, zero
/// strikes, the window rolls on. `sibling_states` = every obligation state
/// at that height, self included (self is Delinquent here, never a match).
pub fn delinquent_suppressed(sibling_states: &[ObligationState]) -> bool {
    sibling_states
        .iter()
        .any(|s| matches!(s, ObligationState::Funded | ObligationState::Paid))
}

/// Force-majeure face of the pool's stall guard: while the chain tip is
/// stalled a finder's forward cannot confirm (no blocks mine), so every
/// live round's deadline clock is re-anchored to `now` — a Funding round's
/// liquidity cap and a Liquid round's forwarding window both restart full
/// once the chain resumes. Terminal states are untouched. Returns how many
/// live rounds were held. The freeze rehearsal of 2026-12-14 struck four
/// honest rounds (h=536..539) and banned the finder during a 3h57m tip
/// freeze; this face keeps the wall-clock deadlines measuring usable chain
/// time instead of outage time.
pub fn hold_deadline_clocks(obs: &mut [Obligation], now: Instant) -> usize {
    let mut held = 0;
    for o in obs.iter_mut() {
        match o.state {
            ObligationState::Funding => {
                o.opened_at = Some(now);
                held += 1;
            }
            ObligationState::Liquid => {
                o.liq_at = Some(now);
                held += 1;
            }
            _ => {}
        }
    }
    held
}

/// Rehabilitation face of the strike ledger: a funded round is good-behavior
/// evidence and erodes one live strike (floor zero). Without erosion a
/// finder living near the ban line can never recover from a rough patch;
/// the strike ledger then only ever ratchets. Returns true when a strike
/// actually eroded. Note the complementary face: a BANNED miner earns no
/// funded rounds at all, so bans themselves must carry a finite sentence
/// (the pool's POOL_BAN_HOURS expiry) — decay alone cannot reach them.
pub fn decay_strike(strikes: &mut u32) -> bool {
    if *strikes > 0 {
        *strikes -= 1;
        true
    } else {
        false
    }
}

/// Exclusive writer lock beside the receipt directory — one
/// pool process per receipt tree. Taken before the bind so a second
/// instance is refused loudly (exit 2, refuse-to-start family) while the
/// port is still free; the guard releases at process exit, including
/// panics. The lock file lives BESIDE POOL_RECEIPT_DIR, not inside it:
/// the receipts are wipe/archive-safe, the lock must not die with them.
pub struct WriterLock {
    _file: std::fs::File,
}

pub fn acquire_writer_lock(receipt_dir: &std::path::Path) -> Result<WriterLock, String> {
    let dir = receipt_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let path = dir.join("vidi-pool.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| format!("vidi-pool: cannot open lock file {path:?}: {e}"))?;
    match file.try_lock() {
        Ok(()) => Ok(WriterLock { _file: file }),
        Err(_) => Err(format!(
            "vidi-pool: another vidi-pool holds {path:?} — refusing to start \
             (one writer per receipt dir)"
        )),
    }
}

/// Why a connection was refused — each carries a one-line
/// JSON error face, same family as the bad-json envelope.
#[derive(Debug)]
pub enum ConnRefuse {
    PoolFull,
    IpLimit,
}

impl ConnRefuse {
    pub fn err_face(&self) -> &'static str {
        match self {
            ConnRefuse::PoolFull => "{\"err\":\"pool full\"}",
            ConnRefuse::IpLimit => "{\"err\":\"ip connection limit\"}",
        }
    }
}

/// Pure cap decision (no socket, no clock): the pool-total cap wins over
/// per-ip room; a count exactly AT a cap refuses the next one.
pub fn admit(
    total: usize,
    ip_count: Option<usize>,
    max_total: usize,
    max_per_ip: usize,
) -> Result<(), ConnRefuse> {
    if total >= max_total {
        return Err(ConnRefuse::PoolFull);
    }
    if let Some(n) = ip_count {
        if n >= max_per_ip {
            return Err(ConnRefuse::IpLimit);
        }
    }
    Ok(())
}

/// Connection accounting: the decision and both increments
/// happen under one lock (so `total` is never observed mid-flight), and
/// the guard un-counts on every exit path — return, error, panic unwind.
pub struct ConnMeter {
    total: std::sync::atomic::AtomicUsize,
    per_ip: std::sync::Mutex<HashMap<std::net::IpAddr, usize>>,
}

#[derive(Debug)]
pub struct ConnGuard {
    meter: std::sync::Arc<ConnMeter>,
    ip: std::net::IpAddr,
}

impl std::fmt::Debug for ConnMeter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnMeter")
            .field("total", &self.total.load(std::sync::atomic::Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl ConnMeter {
    pub fn new() -> Self {
        ConnMeter {
            total: std::sync::atomic::AtomicUsize::new(0),
            per_ip: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn admit_conn(
        self: &std::sync::Arc<Self>,
        ip: std::net::IpAddr,
        max_total: usize,
        max_per_ip: usize,
    ) -> Result<ConnGuard, ConnRefuse> {
        let mut m = self
            .per_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let total = self.total.load(std::sync::atomic::Ordering::SeqCst);
        admit(total, m.get(&ip).copied(), max_total, max_per_ip)?;
        self.total
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *m.entry(ip).or_insert(0) += 1;
        Ok(ConnGuard {
            meter: std::sync::Arc::clone(self),
            ip,
        })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.meter
            .total
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        let mut m = self
            .meter
            .per_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

/// Digest a share record for duplicate detection (same seed+nonce+miner
/// reported twice must not double-credit).
pub fn share_key(seed_hex: &str, nonce: u64, miner: &str) -> String {
    let mut h = Sha256::new();
    h.update(seed_hex.as_bytes());
    h.update(nonce.to_le_bytes());
    h.update(miner.as_bytes());
    tnet_core::tx::hex(&h.finalize())
}

/// Serialize a settlement receipt envelope and write it: serialization
/// failure is a typed io::Error, never an empty file on disk (W21-3 — the
/// bin previously `unwrap_or_default()`-ed into an empty-byte write that
/// still reported `ok: true`).
pub fn write_settlement_receipt(
    file: &std::path::Path,
    env: &serde_json::Value,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(env)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("receipt serialize: {e}")))?;
    std::fs::write(file, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settlement_receipt_file_is_never_empty_and_round_trips() {
        let dir = std::env::temp_dir().join(format!("pool_receipt_pin_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settle-1-deadbeef.acta.json");
        let env = serde_json::json!({"receipt_id": "deadbeef", "ok": true, "v": 2});
        write_settlement_receipt(&file, &env).unwrap();
        let bytes = std::fs::read(&file).unwrap();
        assert!(!bytes.is_empty(), "a written receipt file must never be empty");
        let back: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back, env, "receipt bytes must parse back to the envelope");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn share_target_rules_match_fork() {
        let digest_v1 = "0abc…".replace('…', "");
        assert!(share_target_met(&digest_v1, 4, 100));
        assert!(!share_target_met("1abc", 4, 100));
        // v2 side: bit-granular — use check_target_v2 semantics via known input
        let z = "0".repeat(64);
        assert!(share_target_met(&z, 8, 1000));
        assert!(!share_target_met(&z, 512, 1000)); // impossible bits can't be met
    }

    #[test]
    fn payout_is_pro_rata_by_weight_with_reserve_remainder() {
        let mut w = Window::new(0);
        w.add_weight("A", 1);
        w.add_weight("A", 1);
        w.add_weight("B", 1);
        w.add_weight("C", 1);
        w.add_weight("C", 1);
        w.add_weight("C", 1);
        assert_eq!(w.total_weight(), 6);
        let payouts = w.settle(100);
        let m: HashMap<String, u64> = payouts.into_iter().collect();
        assert_eq!(m["A"], 33); // 2/6 of 100, floored
        assert_eq!(m["B"], 16); // 1/6
        assert_eq!(m["C"], 50); // 3/6
                                // paid 33+16+50 = 99, remainder 1 rolls into reserve
        let mut w = Window::new(0);
        w.add_weight("A", 1);
        w.add_weight("B", 1);
        w.settle(100);
        let payouts = w.settle(0); // empty window: previous reserve carried
        assert!(payouts.is_empty());
    }

    #[test]
    fn settle_clears_window_and_keeps_dust() {
        let mut w = Window::new(7);
        w.add_weight("A", 1);
        let payouts = w.settle(10);
        assert_eq!(payouts, vec![("A".to_string(), 17)]);
        assert_eq!(w.total_weight(), 0);
        assert_eq!(w.reserve, 0);
    }

    /// Weighted accounting is fair across heterogeneous targets: a miner with a
    /// single harder share (more bits → higher weight) is paid more than one
    /// with a single easier share, by exactly the weight ratio.
    #[test]
    fn weighted_accounting_compares_by_work_not_count() {
        let mut w = Window::new(0);
        w.add_weight("easy", share_weight(4)); // 2^4 = 16
        w.add_weight("hard", share_weight(8)); // 2^8 = 256
        assert_eq!(w.total_weight(), 16 + 256);
        let m: HashMap<String, u64> = w.settle(272).into_iter().collect();
        assert_eq!(m["easy"], 16); // 272 * 16/272
        assert_eq!(m["hard"], 256); // 272 * 256/272
                                    // conservative: exact, remainder 0
    }

    /// Weighted settle conserves exactly even with awkward integer ratios.
    #[test]
    fn weighted_settle_conserves_exactly() {
        let mut w = Window::new(3);
        w.add_weight("A", 7);
        w.add_weight("B", 11);
        w.add_weight("C", 13);
        let reward = 1000u64;
        let payouts = w.settle(reward);
        let paid: u64 = payouts.iter().map(|(_, p)| *p).sum();
        assert_eq!(paid + w.reserve, 3 + reward, "conservation must hold exactly");
    }

    #[test]
    fn vardiff_adapts_and_clamps() {
        // Slow (> 2× interval) → easier (−1), floored at baseline − MAX_MARGIN.
        assert_eq!(next_target_bits(10, 12, 10_000), 9);
        assert_eq!(next_target_bits(5, 12, 10_000), 4); // 12-8 = 4 floor
        assert_eq!(next_target_bits(4, 12, 10_000), 4); // already at floor
        // Fast (< ½ interval) → harder (+1), capped at baseline.
        assert_eq!(next_target_bits(10, 12, 500), 11);
        assert_eq!(next_target_bits(12, 12, 500), 12); // already at ceiling
        // In band → unchanged.
        assert_eq!(next_target_bits(10, 12, TARGET_SHARE_S * 1000), 10);
        // The floor never goes below 1 even for a tiny baseline.
        assert_eq!(next_target_bits(2, 2, 10_000), 1);
    }

    #[test]
    fn share_keys_dedup_inputs() {
        assert_eq!(share_key("aa", 1, "m"), share_key("aa", 1, "m"));
        assert_ne!(share_key("aa", 1, "m"), share_key("aa", 2, "m"));
    }

    #[test]
    fn share_bits_margin_is_caller_supplied_with_a_floor() {
        assert_eq!(share_bits_with(20, 6), 14);
        assert_eq!(share_bits_with(2, 6), 1); // the .max(1) floor
        assert_eq!(share_bits(20), 16); // the default-margin path is unchanged
    }

    #[test]
    fn next_target_bits_with_matches_the_const_version() {
        for dt in [400u64, 900, 3_000, 6_000, 10_000, 60_000] {
            for cur in 2u32..14 {
                for baseline in 6u32..14 {
                    assert_eq!(
                        next_target_bits(cur, baseline, dt),
                        next_target_bits_with(cur, baseline, dt, TARGET_SHARE_S, MAX_MARGIN),
                        "const wrapper must equal the parametrised form"
                    );
                }
            }
        }
    }

    // ---- PPLNS window (pool v0.4) ---------------------------------

    #[test]
    fn pplns_n_work_formula() {
        assert_eq!(pplns_n_work(10, 3), 3 * (1 << 10));
        assert_eq!(pplns_n_work(0, 1), 1);
        assert_eq!(pplns_n_work(20, 2), 2 * (1 << 20));
    }

    #[test]
    fn pplns_settle_conserves_exactly_over_the_whole_window() {
        let mut w = PplnsWindow::new(3, 8192);
        for _ in 0..7 {
            w.add_weight("A", 5);
        }
        for _ in 0..11 {
            w.add_weight("B", 5);
        }
        for _ in 0..13 {
            w.add_weight("C", 5);
        }
        let total = w.total_weight(); // 155
        let before = w.reserve;
        let out = w.settle(1000, total); // slice = the whole queue
        let m: HashMap<String, u64> = out.into_iter().collect();
        assert_eq!(m["A"], 225); // 1000·35/155
        assert_eq!(m["B"], 354); // 1000·55/155
        assert_eq!(m["C"], 419); // 1000·65/155
        // conservation: Σpay + dust == reward; dust = 1000−998 = 2 → reserve
        assert_eq!(w.reserve, before + 2);
        // nothing was evicted: the slice covered the whole window
        assert_eq!(w.total_weight(), total);
    }

    #[test]
    fn pplns_slice_is_last_n_work_and_slides_out() {
        let mut w = PplnsWindow::new(0, 8192);
        for _ in 0..7 {
            w.add_weight("A", 5);
        }
        for _ in 0..11 {
            w.add_weight("B", 5);
        }
        for _ in 0..13 {
            w.add_weight("C", 5);
        }
        // n_work = 48 → the newest 10 shares (C's) cover it; the boundary
        // share counts in full (50 ≥ 48), everything older slides out.
        let out = w.settle(1000, 48);
        assert_eq!(out, vec![("C".to_string(), 1000)]);
        assert_eq!(w.total_weight(), 50);
        assert_eq!(w.len(), 10);
        // a second settle sees only the surviving slice
        let out2 = w.settle(500, 48);
        assert_eq!(out2, vec![("C".to_string(), 500)]);
        assert_eq!(w.total_weight(), 50);
    }

    #[test]
    fn pplns_forfeit_conserves_and_removes_exactly_that_miner() {
        let mut w = PplnsWindow::new(0, 8192);
        w.add_weight("A", 8);
        w.add_weight("B", 16);
        w.add_weight("A", 8);
        assert_eq!(w.total_weight(), 32);
        let removed = w.forfeit("A");
        assert_eq!(removed, 16);
        assert_eq!(w.total_weight(), 16);
        // the pot math runs over the surviving slice: B takes the whole pot
        let out = w.settle(1000, w.total_weight());
        assert_eq!(out, vec![("B".to_string(), 1000)]);
        // PPLNS never clears: the surviving slice stays in the window
        assert_eq!(w.total_weight(), 16);
        // forfeiting an absent miner is a no-op
        assert_eq!(w.forfeit("A"), 0);
    }

    #[test]
    fn pplns_ring_cap_keeps_the_totals_consistent() {
        let mut w = PplnsWindow::new(0, 16);
        for i in 0..20u64 {
            w.add_weight(&format!("m{i}"), 2);
        }
        assert_eq!(w.len(), 16);
        assert_eq!(w.total_weight(), 32); // the oldest 4 slid out via the cap
        let out = w.settle(32, 32); // slice = everything surviving
        let paid: u64 = out.iter().map(|(_, p)| *p).sum();
        assert_eq!(paid, 32);
    }

    #[test]
    fn pplns_round_hopping_earns_no_position_premium() {
        // two-miner sim: A mines every round; B (the hopper) mines half of
        // each round at a per-round RANDOM offset (LCG) — a real miner cannot
        // choose its position against block arrivals, so its within-round
        // phase must be modelled as uniform, not pinned. Equal-weight
        // shares; window ≈ 2 rounds of work. The PPLNS guarantee under test:
        // per-share income converges to equality (no schedule premium),
        // while conservation holds settle by settle.
        let per_round = 50usize;
        let rounds = 200;
        let reward = 10_000u64;
        let mut w = PplnsWindow::new(0, 8192);
        let n_work = (2 * per_round) as u128;
        let mut lcg_state = 0x2545_F491_4F6C_DD1Du64;
        let mut lcg = move || {
            lcg_state = lcg_state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (lcg_state >> 33) as usize
        };
        let (mut a_paid, mut b_paid, mut a_shares, mut b_shares) = (0u64, 0u64, 0u64, 0u64);
        for _ in 0..rounds {
            let half = per_round / 2;
            let off = lcg() % (per_round - half + 1);
            for s in 0..per_round {
                w.add_weight("A", 1);
                a_shares += 1;
                if s >= off && s < off + half {
                    w.add_weight("B", 1);
                    b_shares += 1;
                }
            }
            for (addr, pay) in w.settle(reward, n_work) {
                if addr == "A" {
                    a_paid += pay;
                } else {
                    b_paid += pay;
                }
            }
        }
        let a_ps = a_paid as f64 / a_shares as f64;
        let b_ps = b_paid as f64 / b_shares as f64;
        let ratio = b_ps / a_ps;
        // The security property under test: NO SCHEDULE PREMIUM — a miner
        // that picks when to mine must never out-earn honest work. (The
        // observed ratio here sits slightly BELOW 1: a contiguous block at
        // a fixed cadence takes a small window-edge exposure discount, an
        // artifact of the deterministic geometry that vardiff's Poisson
        // arrivals do not produce; the guarantee that matters is the ceiling.)
        assert!(
            ratio <= 1.02,
            "hopper per-share {b_ps} vs honest {a_ps} (ratio {ratio}) — POSITION PREMIUM LEAKED"
        );
        assert!(
            ratio >= 0.75,
            "hopper per-share {b_ps} vs honest {a_ps} (ratio {ratio}) — sanity floor broken"
        );
    }

    // ---- obligations: the forwarding clock (design §2.3 r2) --------------

    const CFG: SettleCfg = SettleCfg {
        fwd_deadline_h: 10,
        liq_cap_h: 80,
        fee_allowance: 2_000_000,
        fwd_strikes_ban: 3,
    };

    #[test]
    fn obligation_forward_clock_starts_at_liquidity_not_at_the_hit() {
        // the escrow-rhythm regression pin: the deadline is wall-clock HOURS
        // counted from the liquidity observation, never from the hit.
        let t0 = Instant::now();
        let mut o = Obligation::new(100, "A", 5_000_000, 100);
        o.opened_at = Some(t0);
        // ten hours past the hit: nothing fires while still Funding
        assert_eq!(
            o.advance_at(110, &CFG, t0 + Duration::from_secs(10 * 3600)),
            None
        );
        assert_eq!(o.state, ObligationState::Funding);
        // coinbase still in escrow
        assert!(!o.observe_liquidity_at(1_000, 115, &CFG, t0 + Duration::from_secs(1)));
        assert_eq!(o.state, ObligationState::Funding);
        // released: the clock starts HERE
        assert!(o.observe_liquidity_at(3_000_000, 116, &CFG, t0 + Duration::from_secs(2)));
        assert_eq!(o.state, ObligationState::Liquid);
        assert_eq!(o.liq_h, Some(116));
        // deadline = liq_at + 10h; the strike fires when the deadline is
        // REACHED (spent >= fwd_deadline_h — hours-scale deadline, the
        // boundary second carries no grace)
        assert_eq!(
            o.advance_at(126, &CFG, t0 + Duration::from_secs(2 + 10 * 3600)),
            Some(ObligationState::Delinquent)
        );
        assert_eq!(o.fwd_strikes, 1);
        assert!(!o.is_banned(&CFG));
        // terminal stays terminal
        assert_eq!(
            o.advance_at(127, &CFG, t0 + Duration::from_secs(3 + 10 * 3600)),
            None
        );
        assert_eq!(
            o.advance_at(200, &CFG, t0 + Duration::from_secs(50 * 3600)),
            None
        ); // terminal stays terminal
    }

    #[test]
    fn obligation_burned_at_cap_without_liquidity_no_penalty() {
        let cfg = SettleCfg {
            fwd_deadline_h: 10,
            liq_cap_h: 80,
            fee_allowance: 0,
            fwd_strikes_ban: 3,
        };
        let t0 = Instant::now();
        let mut o = Obligation::new(100, "A", 5_000_000, 100);
        o.opened_at = Some(t0);
        assert!(!o.observe_liquidity_at(100, 150, &cfg, t0 + Duration::from_secs(1)));
        assert_eq!(o.advance_at(179, &cfg, t0 + Duration::from_secs(79 * 3600)), None);
        // past open+80h nothing could ever have become liquid — Burned, no strike
        assert_eq!(
            o.advance_at(180, &cfg, t0 + Duration::from_secs(80 * 3600)),
            Some(ObligationState::Burned)
        );
        assert_eq!(o.fwd_strikes, 0);
    }

    #[test]
    fn obligation_funded_inside_window_late_forward_rejected() {
        let t0 = Instant::now();
        let mut o = Obligation::new(50, "A", 1_000_000, 50);
        o.opened_at = Some(t0);
        assert!(o.observe_liquidity_at(2_000_000, 60, &CFG, t0 + Duration::from_secs(1)));
        assert!(o.note_funded_at(
            "tx1",
            70,
            &CFG,
            t0 + Duration::from_secs(1 + 10 * 3600)
        )); // deadline inclusive
        assert_eq!(o.state, ObligationState::Funded);
        assert!(!o.note_funded_at(
            "tx2",
            71,
            &CFG,
            t0 + Duration::from_secs(2 + 10 * 3600)
        )); // terminal: no re-fire

        let mut late = Obligation::new(50, "A", 1_000_000, 50);
        late.opened_at = Some(t0);
        assert!(late.observe_liquidity_at(2_000_000, 60, &CFG, t0 + Duration::from_secs(1)));
        assert!(!late.note_funded_at(
            "tx3",
            71,
            &CFG,
            t0 + Duration::from_secs(1 + 10 * 3600 + 1)
        )); // one second past the deadline
        assert_eq!(late.state, ObligationState::Liquid); // delinquency fires via advance
        // one tick past the deadline on the SAME injected clock the anchors
        // were set with — the wall-clock variant would measure a zero-age
        // obligation against real now and never fire
        assert_eq!(
            late.advance_at(71, &CFG, t0 + Duration::from_secs(1 + 10 * 3600 + 2)),
            Some(ObligationState::Delinquent)
        );
    }

    #[test]
    fn obligation_liquidity_needs_only_expected_minus_allowance() {
        let mut o = Obligation::new(50, "A", 1_000_000, 50);
        // fee allowance (2,000,000) covers the shortfall — liquid
        assert!(o.observe_liquidity(999_999_999, 55, &CFG));
        let mut o2 = Obligation::new(50, "A", 4_000_000, 50);
        // short of expected − allowance: not liquid yet
        assert!(!o2.observe_liquidity(1_999_999, 55, &CFG));
        assert!(o2.observe_liquidity(2_000_000, 56, &CFG));
    }

    // ---- ack-face gate + strike suppression ----

    #[test]
    fn gate_opens_only_on_ok_next_height_absent_key() {
        // relay refused dominates every other face
        assert_eq!(
            obligation_gate(false, 11, 10, None),
            GateDecision::Refused
        );
        // the height must be exactly tip + 1 (fresh tip at the caller)
        assert_eq!(obligation_gate(true, 11, 10, None), GateDecision::Open);
        assert_eq!(
            obligation_gate(true, 10, 10, None),
            GateDecision::Stale,
            "the accepted height itself is already behind"
        );
        assert_eq!(
            obligation_gate(true, 12, 10, None),
            GateDecision::Stale,
            "a future height is not the next expected block either"
        );
        // tip boundary without wrap: tip = u64::MAX - 1 makes h = u64::MAX
        // exactly tip + 1 (saturating add never wraps into a false accept
        // one past the boundary)
        assert_eq!(obligation_gate(true, u64::MAX, u64::MAX - 1, None), GateDecision::Open);
    }

    #[test]
    fn gate_duplicate_across_all_eight_states() {
        // idempotency crosses the accept boundary: ANY existing state —
        // live or terminal, Paid included — opens nothing
        let states = [
            ObligationState::Funding,
            ObligationState::Liquid,
            ObligationState::Funded,
            ObligationState::Paid,
            ObligationState::Skipped,
            ObligationState::Delinquent,
            ObligationState::Expired,
            ObligationState::Burned,
        ];
        for s in states {
            assert_eq!(
                obligation_gate(true, 11, 10, Some(s)),
                GateDecision::Duplicate,
                "state {s:?} must gate as Duplicate"
            );
        }
    }

    #[test]
    fn delinquent_suppressed_only_by_funded_or_paid_sibling() {
        // the real forward landed for this height: ghosts must not strike
        assert!(delinquent_suppressed(&[ObligationState::Funded]));
        assert!(delinquent_suppressed(&[ObligationState::Paid]));
        assert!(delinquent_suppressed(&[
            ObligationState::Funding,
            ObligationState::Paid,
        ]));
        // no sibling, or only non-landing siblings: the normal path stands
        assert!(!delinquent_suppressed(&[]));
        assert!(!delinquent_suppressed(&[ObligationState::Funding]));
        assert!(!delinquent_suppressed(&[ObligationState::Delinquent]));
        assert!(!delinquent_suppressed(&[
            ObligationState::Funding,
            ObligationState::Burned,
        ]));
    }

    #[test]
    fn hold_deadline_clocks_reanchors_live_rounds_only() {
        // the stall-guard pin: a stalled tip re-anchors the liquidity cap of
        // a Funding round and the forwarding window of a Liquid round, while
        // terminal rounds keep their faces untouched
        let now = Instant::now();
        let earlier = now - Duration::from_secs(3600);
        let mut funding = Obligation::new(1, "F", 5_000_000, 1);
        funding.state = ObligationState::Funding;
        funding.opened_at = Some(earlier);
        let mut liquid = Obligation::new(2, "L", 5_000_000, 2);
        liquid.state = ObligationState::Liquid;
        liquid.liq_at = Some(earlier);
        let mut paid = Obligation::new(3, "P", 5_000_000, 3);
        paid.state = ObligationState::Paid;
        paid.opened_at = Some(earlier);
        let mut delinquent = Obligation::new(4, "D", 5_000_000, 4);
        delinquent.state = ObligationState::Delinquent;
        delinquent.liq_at = Some(earlier);
        let mut obs = [funding, liquid, paid, delinquent];
        let held = hold_deadline_clocks(&mut obs, now);
        assert_eq!(held, 2, "only the two live rounds count as held");
        assert_eq!(obs[0].opened_at, Some(now), "Funding cap restarts");
        assert_eq!(obs[1].liq_at, Some(now), "Liquid window restarts");
        assert_eq!(obs[2].opened_at, Some(earlier), "terminal untouched");
        assert_eq!(obs[3].liq_at, Some(earlier), "terminal untouched");
        // the re-anchored Liquid round survives a full deadline past the old
        // anchor and only matures on the NEW clock
        assert_eq!(
            obs[1].advance_at(10, &CFG, now + Duration::from_secs(9 * 3600)),
            None
        );
    }

    #[test]
    fn decay_strike_erodes_to_floor_zero() {
        let mut n = 3u32;
        assert!(decay_strike(&mut n));
        assert_eq!(n, 2);
        n = 1;
        assert!(decay_strike(&mut n));
        assert_eq!(n, 0, "one live strike erodes to zero");
        assert!(!decay_strike(&mut n), "floor zero erodes nothing");
        assert_eq!(n, 0);
    }
}
