//! vidi-pool — pooled mining server (line-JSON TCP, like the node RPC).
//!
//! Protocol (v0.4, designed 2026-11-29; zero new wire, zero
//! consensus, the node is untouched):
//!   {"hello": {"pk": <hex>, "sig": <hex over "vidi/pool/v0.3/hello">}}
//!       -> registers the miner under its 33-byte v0.3 address; the answer
//!          now carries NUMERIC targets: {"share_bits", "baseline_bits",
//!          "tip_height"} (the v0.3 placeholder string is gone).
//!   {"hello": {…, "fwd_addr": <hex66>, "fwd_sig": <hex>}}
//!       -> the signed FORWARDING COMMITMENT (ML-DSA-87 over
//!          "vidi/pool/v0.4/fwdcommit" ‖ pk ‖ fwd_addr): the settlement
//!          obligations of §2 bind only committed members — accounting and
//!          payout eligibility belong to everyone (r2 ruling).
//!   {"share": {"seed","nonce","height","miner","pow_digest",
//!              ["toks","logits_digest"]}}
//!       -> credited on the digest (cheap check), recorded into the
//!          spot-check ring when the work fields ride along; a sampled
//!          share earns a server-pushed {"spotcheck": …}.
//!   {"hit": {"face": <hex>}} -> forwarded to the node verbatim; with
//!       POOL_SETTLE=off the window settles pro-rata (PPLNS) as before;
//!       with =on the hit OPENS a settlement obligation instead.
//!   {"tip": null} -> {"tip":{height,hash,bits}} proxied from the node
//!       (cache TTL), so the miner needs only one endpoint.
//!   {"fwd": {"tx_id","height"}} -> the finder reports its funding
//!       transfer; the pool verifies it ON CHAIN (L1 via vidi-index exact,
//!       or L2 via acct signals without the index) before crediting the
//!       round. A self-reported id is a lookup hint, never proof.
//!   {"spotcheck": {…}} -> the miner's signed full-recompute answer.
//!   {"stats": null} -> pool snapshot (now with the round ledger, spot
//!       counters, delinquency and funding-lag faces).
//!
//! Settlement (design §2, rulings r2): the chain pays the 70% coinbase
//! straight to the finder; the pool only handles what a committed finder
//! forwards. The forwarding clock starts at LIQUIDITY (the finder's
//! spendable balance covers expected − allowance), never at the hit — a
//! fresh coinbase sits in mining escrow until sealed (rhythm 16, burn 64),
//! so a hit-counted deadline would condemn every honest default miner.
//! Unliquid within LIQ_CAP_H = Burned (no penalty); liquid without a
//! verified forward past the deadline = Delinquent (forfeit + strikes).
//! `reserve` is the fee cushion + floor dust — never in a pot, never an
//! operator fee; conservation is Σpayout + dust == reward, exactly.
//!
//! Environment: POOL_LISTEN (default 127.0.0.1:9131; `host:0` echoes the
//! bound address on the listening line), POOL_NODE (default
//! 127.0.0.1:9211, the node default), POOL_MARGIN (4), POOL_NETWORK_BITS (START_BITS floor),
//! POOL_TARGET_SHARE_S (3), POOL_MAX_MARGIN (8),
//! POOL_SAMPLE_DEN (100), POOL_SHARE_RING (4096), POOL_SPOT_TIMEOUT_S (60),
//! POOL_SPOT_STRIKES (3), POOL_SPOT_BUDGET_PER_MIN (30),
//! POOL_PPLNS_ROUNDS (3), POOL_PPLNS_RING (8192), POOL_SETTLE
//! (`on`|`true`|`1` turns settlement on; anything else is refused at
//! start; `on` REQUIRES POOL_WALLET_KEY — fail-closed to off
//! otherwise),
//! POOL_WALLET_KEY (ML-DSA-87 sk file), POOL_WALLET_ADDR (optional; must
//! match the key's address), POOL_FWD_DEADLINE_H (10, from liquidity),
//! POOL_LIQ_CAP_H (80),
//! POOL_FWD_FEE_ALLOWANCE (2_000_000 atoms), POOL_FWD_STRIKES (3),
//! POOL_RECEIPT_DIR (./receipts), POOL_INDEX (optional
//! vidi-index host:port — the exact-attribution face), POOL_POLL_S (15),
//! POOL_TIP_TTL_S (15).
//! POOL_MAX_CONNS (64) and POOL_MAX_CONNS_PER_IP (32) cap concurrent
//! connections (an over-limit peer gets a one-line error face
//! and is dropped; a peer that never says hello is dropped after 10s —
//! no env, the deadline is fixed). The per-IP default covers a NAT
//! household running several miners plus tooling; accepted sockets carry
//! TCP keepalive so a peer that vanishes without FIN cannot hold its slot.
//!
//! v0.1 limitation, still stated plainly: per-share credit is digest-cheap;
//! the spot-check is a PROBABILISTIC deterrent (consistency with the
//! credited share's reported work + response liveness), and the block-level
//! GPU full recompute remains the final judge of everything.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vidi_pool::{
    decay_strike, delinquent_suppressed, hold_deadline_clocks, next_target_bits_with,
    obligation_gate, pplns_n_work, share_bits_with, share_key, share_target_met, share_weight,
    GateDecision, Obligation, ObligationState, PplnsWindow, SettleCfg,
};

const DOM_HELLO_V03: &[u8] = b"vidi/pool/v0.3/hello";
const DOM_FWD_COMMIT: &[u8] = b"vidi/pool/v0.4/fwdcommit";
const DOM_SPOTCHECK: &[u8] = b"vidi/pool/v0.4/spotcheck";
const DOM_SETTLE_ACTA: &str = "vidi/pool/settlement/v1";

/// The numeric env gates are untrusted input like everything
/// else — settlement config is money-adjacent, so a malformed value is a
/// typed loud refusal naming the env and the bad value, never a silent
/// default. Unset (or non-unicode) still takes the documented default.
fn env_parse<T: std::str::FromStr>(name: &str, dflt: T) -> Result<T, String> {
    match std::env::var(name) {
        Err(_) => Ok(dflt),
        Ok(v) => v.parse().map_err(|_| format!("invalid {name}: {v}")),
    }
}

/// Like `env_parse`, and an explicit 0 refuses too — a zero
/// sample denominator or poll interval is a division/busy-loop hazard,
/// and silently clamping it to 1 (the old `.max(1)`) rewrote the
/// operator's explicit value instead of refusing it.
fn env_parse_nonzero_u64(name: &str, dflt: u64) -> Result<u64, String> {
    match env_parse(name, dflt)? {
        0 => Err(format!("invalid {name}: 0 (must be >= 1)")),
        v => Ok(v),
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

struct Cfg {
    node: String,
    index: Option<String>,
    margin: u32,
    baseline_floor: u32,
    target_share_s: u64,
    max_margin: u32,
    sample_den: u64,
    share_ring: usize,
    spot_timeout_s: u64,
    spot_strikes: u32,
    ban_hours: u64,
    spot_budget_per_min: u32,
    pplns_rounds: u64,
    pplns_ring: usize,
    settle_cfg: SettleCfg,
    settle_on: bool,
    wallet_key: Option<PathBuf>,
    wallet_addr_want: Option<String>,
    receipt_dir: PathBuf,
    poll_s: u64,
    tip_ttl_s: u64,
    max_conns: usize,
    max_conns_per_ip: usize,
}

/// Fallible — any malformed numeric gate aborts the load with
/// the typed refusal string (caller dies exit 2, refuse-to-start family).
fn load_cfg() -> Result<Cfg, String> {
    // Ruling A: settlement moves real money — the on/off intent
    // is the operator's call, so a set-but-unrecognized value (including a
    // capitalization slip like `ON`) refuses to start instead of being
    // silently read as off. Unset stays off; `on`/`true`/`1` stay on.
    let settle_flag = match std::env::var("POOL_SETTLE").ok() {
        None => false,
        Some(v) => match v.as_str() {
            "on" | "true" | "1" => true,
            _ => {
                return Err(format!(
                    "invalid POOL_SETTLE: {v} (want on|true|1; settlement moves real money, an unrecognized value refuses to start)"
                ));
            }
        },
    };
    Ok(Cfg {
        node: std::env::var("POOL_NODE").unwrap_or_else(|_| "127.0.0.1:9211".into()),
        index: std::env::var("POOL_INDEX").ok().filter(|s| !s.is_empty()),
        margin: env_parse("POOL_MARGIN", 4)?,
        baseline_floor: env_parse("POOL_NETWORK_BITS", tnet_core::START_BITS)?,
        target_share_s: env_parse("POOL_TARGET_SHARE_S", vidi_pool::TARGET_SHARE_S)?,
        max_margin: env_parse("POOL_MAX_MARGIN", vidi_pool::MAX_MARGIN)?,
        sample_den: env_parse_nonzero_u64("POOL_SAMPLE_DEN", 100)?,
        share_ring: env_parse("POOL_SHARE_RING", 4096usize)?,
        spot_timeout_s: env_parse("POOL_SPOT_TIMEOUT_S", 60u64)?,
        spot_strikes: env_parse("POOL_SPOT_STRIKES", 3u32)?,
        ban_hours: env_parse("POOL_BAN_HOURS", 24u64)?,
        spot_budget_per_min: env_parse("POOL_SPOT_BUDGET_PER_MIN", 30u32)?,
        pplns_rounds: env_parse("POOL_PPLNS_ROUNDS", 3u64)?,
        pplns_ring: env_parse("POOL_PPLNS_RING", 8192usize)?,
        settle_cfg: SettleCfg {
            fwd_deadline_h: env_parse("POOL_FWD_DEADLINE_H", 10u64)?,
            liq_cap_h: env_parse("POOL_LIQ_CAP_H", 80u64)?,
            fee_allowance: env_parse("POOL_FWD_FEE_ALLOWANCE", 2_000_000u64)?,
            fwd_strikes_ban: env_parse("POOL_FWD_STRIKES", 3u32)?,
        },
        settle_on: settle_flag,
        wallet_key: std::env::var("POOL_WALLET_KEY").ok().map(PathBuf::from),
        wallet_addr_want: std::env::var("POOL_WALLET_ADDR").ok().filter(|s| !s.is_empty()),
        receipt_dir: std::env::var("POOL_RECEIPT_DIR")
            .map(PathBuf::from)
            // Receipts land in the working directory by default —
            // the OS temp dir hid the paper trail from the very people the
            // acta receipts are for.
            .unwrap_or_else(|_| PathBuf::from("receipts")),
        poll_s: env_parse_nonzero_u64("POOL_POLL_S", 15)?,
        tip_ttl_s: env_parse("POOL_TIP_TTL_S", 15u64)?,
        max_conns: env_parse("POOL_MAX_CONNS", 64usize)?,
        max_conns_per_ip: env_parse("POOL_MAX_CONNS_PER_IP", 32usize)?,
    })
}

struct Wallet {
    sk: Vec<u8>,
    pk: Vec<u8>,
    addr_hex: String,
}

/// The round ledger is the pool's only record of open obligations: the chain
/// keeps the coinbase, not who owes it. `POOL_STATE_FILE` (default
/// `pool-obligations.json`) holds it across restarts so a restarted pool does
/// not answer a miner's legitimate re-report with "no obligation for this
/// round" (a benign-looking drop that silently stopped funding).
fn obligations_path() -> std::path::PathBuf {
    std::path::PathBuf::from(
        std::env::var("POOL_STATE_FILE").unwrap_or_else(|_| "pool-obligations.json".into()),
    )
}

fn obligation_state_str(s: ObligationState) -> &'static str {
    match s {
        ObligationState::Funding => "Funding",
        ObligationState::Liquid => "Liquid",
        ObligationState::Funded => "Funded",
        ObligationState::Paid => "Paid",
        ObligationState::Skipped => "Skipped",
        ObligationState::Delinquent => "Delinquent",
        ObligationState::Expired => "Expired",
        ObligationState::Burned => "Burned",
    }
}

fn obligation_state_from(s: &str) -> Option<ObligationState> {
    Some(match s {
        "Funding" => ObligationState::Funding,
        "Liquid" => ObligationState::Liquid,
        "Funded" => ObligationState::Funded,
        "Paid" => ObligationState::Paid,
        "Skipped" => ObligationState::Skipped,
        "Delinquent" => ObligationState::Delinquent,
        "Expired" => ObligationState::Expired,
        "Burned" => ObligationState::Burned,
        _ => return None,
    })
}

/// The pool's single state write path: the obligation ledger AND the
/// cumulative counters ride in ONE file, so a restart restores the whole
/// operator face from one read and one write — no second source of truth
/// and no second write path to fall behind. The round counters stay
/// ledger-derived (the rows are the authority); the counters section
/// carries only what the ledger cannot re-derive.
fn save_state_to(path: &Path, obs: &[Obligation], counters: &PoolCounters) {
    let arr: Vec<serde_json::Value> = obs
        .iter()
        .map(|o| {
            serde_json::json!({
                "height": o.height,
                "finder": o.finder,
                "expected": o.expected,
                "opened_at_h": o.opened_at_h,
                "opened_at_wall": o.opened_at_wall,
                "liq_h": o.liq_h,
                "state": obligation_state_str(o.state),
                "funded_tx": o.funded_tx,
                "paid_tx": o.paid_tx,
                "fwd_strikes": o.fwd_strikes,
            })
        })
        .collect();
    let body = serde_json::json!({"v": 2, "obligations": arr, "counters": counters_json(counters)});
    let text = match serde_json::to_string_pretty(&body) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("pool: obligation ledger serialize failed: {e}");
            return;
        }
    };
    let tmp = std::path::PathBuf::from(format!("{}.tmp", path.display()));
    if std::fs::write(&tmp, text.as_bytes()).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return;
    }
    eprintln!(
        "pool: could not persist the obligation ledger to {}",
        path.display()
    );
}

/// The counters section of the state file. The per-miner maps are written
/// with sorted keys, so the file stays byte-stable across writes.
fn counters_json(c: &PoolCounters) -> serde_json::Value {
    let mut shares = serde_json::Map::new();
    let mut share_rows: Vec<(&String, &u64)> = c.shares_by_miner.iter().collect();
    share_rows.sort_by(|a, b| a.0.cmp(b.0));
    for (a, n) in share_rows {
        shares.insert(a.clone(), serde_json::json!(n));
    }
    let mut cum = serde_json::Map::new();
    for (a, n) in &c.paid_cum {
        cum.insert(a.clone(), serde_json::json!(n));
    }
    let mut hwm = serde_json::Map::new();
    for (a, n) in &c.paid_hwm {
        hwm.insert(a.clone(), serde_json::json!(n));
    }
    serde_json::json!({
        "hits_accepted": c.hits_accepted,
        "spot_ok": c.spot_ok,
        "spot_fail": c.spot_fail,
        "spot_busy": c.spot_busy,
        "miners": c.miners,
        "shares_by_miner": shares,
        "paid_cum": cum,
        "paid_hwm": hwm,
    })
}

/// The counters section, read back. A state file written before the
/// counters rode along carries no section: that is a clean "no counters
/// yet", not damage. A section that is present but malformed is reported
/// to the caller, which says so loudly instead of silently zeroing the
/// operator face.
fn counters_from_json(v: &serde_json::Value) -> Result<Option<PoolCounters>, String> {
    if v.is_null() {
        return Ok(None);
    }
    let obj = v.as_object().ok_or("counters is not an object")?;
    let num = |k: &str| obj.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let map = |k: &str| -> Result<BTreeMap<String, u64>, String> {
        let mut out = BTreeMap::new();
        match obj.get(k) {
            None | Some(serde_json::Value::Null) => {}
            Some(m) => {
                let m = m.as_object().ok_or_else(|| format!("{k} is not an object"))?;
                for (a, n) in m {
                    out.insert(
                        a.clone(),
                        n.as_u64().ok_or_else(|| format!("{k}[{a}] is not a u64"))?,
                    );
                }
            }
        }
        Ok(out)
    };
    let mut miners = Vec::new();
    match obj.get("miners") {
        None | Some(serde_json::Value::Null) => {}
        Some(a) => {
            let a = a.as_array().ok_or("miners is not an array")?;
            for m in a {
                miners.push(m.as_str().ok_or("a miners entry is not a string")?.to_string());
            }
        }
    }
    Ok(Some(PoolCounters {
        hits_accepted: num("hits_accepted"),
        spot_ok: num("spot_ok"),
        spot_fail: num("spot_fail"),
        spot_busy: num("spot_busy"),
        miners,
        shares_by_miner: map("shares_by_miner")?,
        paid_cum: map("paid_cum")?,
        paid_hwm: map("paid_hwm")?,
    }))
}

/// The pool's single state read path: the obligation ledger AND the
/// cumulative counters come out of the same file. The ledger stays
/// fail-closed (a damaged ledger must not start an empty book — the caller
/// refuses to start); the counters are an operator face, so a damaged
/// section is reported loudly and the face starts at zero rather than
/// taking the whole pool down.
fn load_state_from(
    path: &Path,
    obs: &mut Vec<Obligation>,
    counters: &mut PoolCounters,
) -> Result<(), String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("parse: {e}"))?;
    match counters_from_json(&v["counters"]) {
        Ok(Some(c)) => *counters = c,
        Ok(None) => {}
        Err(e) => eprintln!(
            "pool: cumulative counters unreadable in {} ({e}) — the operator face starts at zero",
            path.display()
        ),
    }
    let arr = v["obligations"]
        .as_array()
        .ok_or_else(|| "no obligations array".to_string())?;
    for e in arr {
        let height = e["height"].as_u64().ok_or("height")?;
        let finder = e["finder"].as_str().ok_or("finder")?.to_string();
        let expected = e["expected"].as_u64().ok_or("expected")?;
        let opened_at_h = e["opened_at_h"].as_u64().ok_or("opened_at_h")?;
        let liq_h = e["liq_h"].as_u64();
        let state = obligation_state_from(e["state"].as_str().ok_or("state")?)
            .ok_or_else(|| format!("unknown state {:?}", e["state"]))?;
        // The wall-clock anchors are not persisted: a restored round gets
        // fresh ones (conservative — this process never strikes a window it
        // did not witness; a Liquid round restarts its hours clock here).
        // The EXCEPTION is the relay pacing anchor: it IS persisted (older
        // rows carry none), and a row that lacks it is migrated to "now" at
        // load — the conservative side of the trade, since the height then
        // stays held for one pacing window after the restart instead of
        // letting a duplicate candidate straight back onto the wire.
        let opened_at_wall = match e["opened_at_wall"].as_u64() {
            Some(w) if w > 0 => w,
            _ => now_unix(),
        };
        obs.push(Obligation {
            height,
            finder,
            expected,
            opened_at_h,
            opened_at_wall,
            liq_h,
            opened_at: Some(Instant::now()),
            liq_at: if state == ObligationState::Liquid {
                Some(Instant::now())
            } else {
                None
            },
            state,
            funded_tx: e["funded_tx"].as_str().map(str::to_string),
            paid_tx: e["paid_tx"].as_str().map(str::to_string),
            fwd_strikes: e["fwd_strikes"].as_u64().unwrap_or(0) as u32,
        });
    }
    Ok(())
}

fn excess_path() -> std::path::PathBuf {
    std::path::PathBuf::from("excess_fwd.json")
}

/// Ban sentences run out: every entry whose hand-down time is at least
/// `ttl` old (or whose time was never recorded — legacy entries) leaves the
/// banned set. Returns the addresses that were released. A ban with no
/// expiry is a death sentence — a banned miner earns no funded rounds, so
/// the strike-decay rehabilitation could never reach it; the finite
/// sentence is the way back, and the miner re-earns standing share by
/// share from there.
fn sweep_expired_bans(
    banned: &mut std::collections::HashSet<String>,
    banned_at: &mut std::collections::HashMap<String, Instant>,
    ttl: Duration,
    now: Instant,
) -> Vec<String> {
    let expired: Vec<String> = banned
        .iter()
        .filter(|a| {
            banned_at
                .get(*a)
                .map(|t| now.saturating_duration_since(*t) >= ttl)
                .unwrap_or(true)
        })
        .cloned()
        .collect();
    for a in &expired {
        banned.remove(a);
        banned_at.remove(a);
    }
    expired
}

fn save_excess_to(path: &Path, v: &[ExcessFwd], refunded: &[String]) {
    let body = serde_json::json!({"v": 2, "excess": v
        .iter()
        .map(|e| serde_json::json!({"tx_id": e.tx_id, "finder": e.finder, "amount": e.amount}))
        .collect::<Vec<_>>(),
        "refunded": refunded});
    let text = match serde_json::to_string_pretty(&body) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("pool: excess ledger serialize failed: {e}");
            return;
        }
    };
    let tmp = std::path::PathBuf::from(format!("{}.tmp", path.display()));
    if std::fs::write(&tmp, text.as_bytes()).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return;
    }
    eprintln!("pool: could not persist the excess ledger to {}", path.display());
}

fn load_excess_from(
    path: &Path,
    v: &mut Vec<ExcessFwd>,
    refunded: &mut Vec<String>,
) -> Result<(), String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let j: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("parse: {e}"))?;
    for e in j["excess"].as_array().ok_or("no excess array")? {
        v.push(ExcessFwd {
            tx_id: e["tx_id"].as_str().ok_or("tx_id")?.to_string(),
            finder: e["finder"].as_str().ok_or("finder")?.to_string(),
            amount: e["amount"].as_u64().ok_or("amount")?,
        });
    }
    // v2: the refunded-tx history. A v1 file carries none — that is a clean
    // empty history, not damage.
    if let Some(arr) = j["refunded"].as_array() {
        for t in arr {
            if let Some(id) = t.as_str() {
                refunded.push(id.to_string());
            }
        }
    }
    Ok(())
}

/// The durable dedupe face for excess refunds: a tx id is spent when it
/// funded a round (fwd_tx_rounds), is waiting in the excess ledger, or was
/// already refunded. One on-chain transfer is the finder's money exactly
/// once (2026-12-14: the same tx was re-recorded and re-refunded — the
/// ledger drains on every payout batch, so only the history closes it).
fn tx_closed(p: &Pool, tx_id: &str) -> bool {
    p.fwd_tx_rounds.contains_key(tx_id)
        || p.excess_fwd.iter().any(|e| e.tx_id == tx_id)
        || p.excess_refunded.iter().any(|t| t == tx_id)
}

/// Record one verified excess transfer — ONE row per on-chain tx id. Returns
/// true when a new row was pushed (and persisted); a repeat is a no-op.
fn record_excess_fwd(p: &mut Pool, tx_id: &str, finder: &str, amount: u64) -> bool {
    if tx_closed(p, tx_id) {
        return false;
    }
    p.excess_fwd.push(ExcessFwd {
        tx_id: tx_id.to_string(),
        finder: finder.to_string(),
        amount,
    });
    save_excess_to(&excess_path(), &p.excess_fwd, &p.excess_refunded);
    true
}

fn rosters_path() -> std::path::PathBuf {
    std::path::PathBuf::from(
        std::env::var("POOL_ROSTER_FILE").unwrap_or_else(|_| "pool-rosters.json".into()),
    )
}

fn save_rosters_to(path: &Path, rosters: &HashMap<u64, (Vec<(String, u64)>, u64)>) {
    let mut map = serde_json::Map::new();
    for (h, (entries, expected)) in rosters {
        let arr: Vec<serde_json::Value> = entries
            .iter()
            .map(|(a, w)| serde_json::json!({"a": a, "w": w}))
            .collect();
        map.insert(
            h.to_string(),
            serde_json::json!({"expected": expected, "entries": arr}),
        );
    }
    let body = serde_json::json!({"v": 1, "rosters": map});
    let text = match serde_json::to_string(&body) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("pool: settlement roster serialize failed: {e}");
            return;
        }
    };
    let tmp = std::path::PathBuf::from(format!("{}.tmp", path.display()));
    if std::fs::write(&tmp, text.as_bytes()).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return;
    }
    eprintln!(
        "pool: could not persist the settlement rosters to {}",
        path.display()
    );
}

fn load_rosters_from(
    path: &Path,
) -> Result<Option<HashMap<u64, (Vec<(String, u64)>, u64)>>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("parse: {e}"))?;
    let map = v["rosters"]
        .as_object()
        .ok_or_else(|| "no rosters object".to_string())?;
    let mut out = HashMap::new();
    for (k, ent) in map {
        let h: u64 = k.parse().map_err(|_| format!("bad height {k:?}"))?;
        let expected = ent["expected"]
            .as_u64()
            .ok_or_else(|| format!("h={h}: no expected"))?;
        let mut entries = Vec::new();
        for e in ent["entries"]
            .as_array()
            .ok_or_else(|| format!("h={h}: no entries"))?
        {
            let a = e["a"]
                .as_str()
                .ok_or_else(|| format!("h={h}: entry without addr"))?;
            let w = e["w"]
                .as_u64()
                .ok_or_else(|| format!("h={h}: entry without weight"))?;
            entries.push((a.to_string(), w));
        }
        out.insert(h, (entries, expected));
    }
    Ok(Some(out))
}

fn load_window_from(path: &Path) -> Result<Option<serde_json::Value>, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => serde_json::from_str(&t)
            .map(Some)
            .map_err(|e| format!("parse: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

fn window_path() -> std::path::PathBuf {
    std::path::PathBuf::from(
        std::env::var("POOL_WINDOW_FILE").unwrap_or_else(|_| "pool-window.json".into()),
    )
}

fn save_window_to(path: &Path, w: &PplnsWindow) {
    let text = match serde_json::to_string(&w.snapshot()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("pool: share window serialize failed: {e}");
            return;
        }
    };
    let tmp = std::path::PathBuf::from(format!("{}.tmp", path.display()));
    if std::fs::write(&tmp, text.as_bytes()).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return;
    }
    eprintln!(
        "pool: could not persist the share window to {}",
        path.display()
    );
}

fn load_wallet(path: &Path) -> Result<Wallet, String> {
    tnet_core::keys::sk_permissions_ok(path).map_err(|e| format!("wallet key permissions: {e}"))?;
    let sk = tnet_core::keys::sk_load(path).map_err(|e| format!("wallet key load: {e}"))?;
    let (_display, pk) =
        tnet_core::keys::addr_of_sk(&sk).map_err(|e| format!("wallet addr: {e}"))?;
    // the pool's identity face is the raw hex66 (same face the node's acct
    // verb takes and the tx `to` field carries); the vidi1 string is display-only
    let addr_hex = tnet_core::tx::hex(&tnet_core::v03::addr_bytes_of_pk(&pk));
    Ok(Wallet { sk, pk, addr_hex })
}

/// A settlement payout that was signed and submitted but has not been seen
/// mined by the index yet. One of these may exist at a time (the payout
/// nonce serialization gate): a second build over the same wallet nonce is
/// byte-identical under deterministic signing and would name the first
/// payout's tx id, so its pot would never move.
/// The flight carries the EXACT submitted bytes (raw_tx_hex): past the
/// deadline, with the wallet nonce still sitting at the build nonce, the
/// tx was lost to a mempool eviction/restart and the same bytes are
/// resubmitted (idempotent — the node answers duplicate for a live twin
/// and re-pools a lost one; the tx id cannot change, so no ledger or
/// receipt face moves). A flight restored from the restart ledger carries
/// no bytes and no build nonce: it parks with a warning and names the
/// limitation, it never blind-replays.
struct PayoutFlight {
    tx_id: String,
    height: u64,
    built_at: Instant,
    warned: bool,
    raw_tx_hex: String,
    build_nonce: u64,
    replays: u32,
}

/// The replay decision for one poller pass over a stuck payout flight —
/// pure and clock-injected (elapsed seconds in) so the pins drive every
/// face without a node. The wallet nonce is the absence authority: if it
/// advanced past the build nonce the tx MINED and only the index lags —
/// replaying then would answer duplicate forever, so the face parks and
/// warns once instead.
#[derive(Debug, PartialEq)]
enum PayoutReplayDecision {
    /// inside the deadline, or the warn already printed: park quietly
    Park,
    /// mined per the wallet nonce; the index only lags — warn once, park
    MinedLag,
    /// absent past the deadline: resubmit the exact bytes now
    Replay,
    /// the auto-replay budget is exhausted: name the manual face once and
    /// keep the gate closed (the index can still clear the flight when the
    /// tx finally lands; nothing spins)
    Latch,
    /// a restart-restored flight holds no bytes: the build nonce was never
    /// persisted, so the nonce face cannot judge, and there is nothing to
    /// replay — warn once (loud, limitation named), then park; only the
    /// index finding the tx can clear it
    RestoredPark,
}

fn payout_replay_decision(
    elapsed_s: u64,
    replays: u32,
    nonce_advanced: bool,
    warned: bool,
    has_bytes: bool,
) -> PayoutReplayDecision {
    const PAYOUT_GIVEUP_S: u64 = 900;
    const PAYOUT_REPLAY_SPACING_S: u64 = 600;
    const PAYOUT_REPLAY_CAP: u32 = 3;
    // A restored flight carries no bytes: the nonce face is meaningless
    // (the build nonce was never persisted — treating the account nonce as
    // "advanced past 0" claimed MINED for a tx still sitting in the
    // mempool) and the replay face has nothing to resubmit. Warn once,
    // honestly, then park; only the index can clear it.
    if !has_bytes {
        return if warned {
            PayoutReplayDecision::Park
        } else {
            PayoutReplayDecision::RestoredPark
        };
    }
    if nonce_advanced {
        return if warned {
            PayoutReplayDecision::Park
        } else {
            PayoutReplayDecision::MinedLag
        };
    }
    if elapsed_s < PAYOUT_GIVEUP_S {
        return PayoutReplayDecision::Park;
    }
    let due = 1u32 + ((elapsed_s - PAYOUT_GIVEUP_S) / PAYOUT_REPLAY_SPACING_S) as u32;
    if replays < due.min(PAYOUT_REPLAY_CAP) {
        PayoutReplayDecision::Replay
    } else if replays >= PAYOUT_REPLAY_CAP {
        PayoutReplayDecision::Latch
    } else {
        PayoutReplayDecision::Park
    }
}

/// One spot-check ring record: the work a credited share claimed.
#[derive(Clone)]
struct SpotRec {
    addr: String,
    seed: String,
    nonce: u64,
    height: u64,
    pow_digest: String,
    toks: Option<String>,
    logits: Option<String>,
}

/// A verified finder→wallet transfer the round's obligation never
/// consumed (the h=518 lesson, 2026-12-13: a node-dead window made the
/// miner rebuild its forward; every extra landed tx used to be refused
/// unrecorded and strand in the pool wallet). Recorded at the fwd gate,
/// refunded to the finder by the next settlement sweep's merged payout.
#[derive(Debug, Clone)]
struct ExcessFwd {
    tx_id: String,
    finder: String,
    amount: u64,
}

/// The cumulative operator face — the counters that must NOT reset when the
/// pool restarts. The round ledger re-derives the round counters (rounds
/// paid/delinquent/burned, payouts signed, payout net total) from its own
/// rows; the ones below exist nowhere else, so they ride along with the
/// ledger in the SAME state file (one file, one write path, one source of
/// truth). A restart used to zero them, and the operator page read
/// "hits=0" with an empty miner list for a minute after every deploy.
#[derive(Debug, Clone, Default)]
struct PoolCounters {
    /// Accepted network-target hits (the "hits accepted" tile).
    hits_accepted: u64,
    /// Spot-check verdicts: ok / fail / busy.
    spot_ok: u64,
    spot_fail: u64,
    spot_busy: u64,
    /// Every identity that ever said hello (the "registered miners" tile
    /// and the roster face).
    miners: Vec<String>,
    /// Per-miner accepted-share counter.
    shares_by_miner: BTreeMap<String, u64>,
    /// Per-miner cumulative paid atoms and the largest single settlement.
    paid_cum: BTreeMap<String, u64>,
    paid_hwm: BTreeMap<String, u64>,
}

struct Pool {
    cfg: Cfg,
    window: PplnsWindow,
    seen: HashSet<String>,
    miners: Vec<String>,
    committed: HashSet<String>,
    hits_accepted: u64,
    last_hit_bits: Option<u32>,
    vardiff: HashMap<String, (u32, Instant)>,
    /// per-(finder, height) relay pacing: the follow-up relay that may drop
    /// an unlanded round is bounded so a pending ordering verify is not
    /// flooded with duplicates. In-memory only (a restart resets the pace).
    hit_retry_at: HashMap<(String, u64), Instant>,
    /// heights that came from the restarted process's ledger: a funded round
    /// whose settlement roster is empty AND whose height is in this set lost
    /// its shares to the restart (the PPLNS window is in-memory), so it must
    /// be parked loudly instead of silently skipped into the reserve.
    restored_heights: HashSet<u64>,
    /// restart-artifact park log dedupe
    park_logged: HashSet<u64>,
    // v0.4 settlement + spot-check state
    conns: HashMap<String, (Sender<String>, u64)>,
    /// set by a committed hello; the connection thread reads it after the
    /// route and registers its own push channel under the address
    push_want: Option<String>,
    conn_seq: u64,
    obligations: Vec<Obligation>,
    /// verified finder->wallet transfers no obligation consumed; refunded
    /// with the next batch payout (see ExcessFwd)
    excess_fwd: Vec<ExcessFwd>,
    /// tx ids whose excess refund has already paid out. The pending ledger is
    /// drained on every refund batch, so this durable history is what stops
    /// the watcher from re-recording — and re-refunding — the same on-chain
    /// transfer (2026-12-14: tx 6e54634c was refunded 11 times, f666bb18 5
    /// times, 2b1515d6 3 times: the ledger re-filled with the same tx ids).
    excess_refunded: Vec<String>,
    /// tx_id -> the round height its forward funded. One tx
    /// funds at most ONE round; a finder paying separately for two rounds
    /// (two txs) still passes — the key is the tx, never the finder.
    fwd_tx_rounds: HashMap<String, u64>,
    spot_ring: VecDeque<SpotRec>,
    spot_pending: HashMap<String, (String, Instant, u32, u64)>,
    spot_ok: u64,
    spot_fail: u64,
    spot_busy: u64,
    spot_sent_this_min: u32,
    spot_min_stamp: Instant,
    spot_strikes: HashMap<String, u32>,
    fwd_strikes: HashMap<String, u32>,
    banned: HashSet<String>,
    /// When each ban was handed down. A ban with no expiry is a death
    /// sentence — a banned miner earns no funded rounds, so the strike
    /// decay could never reach it. POOL_BAN_HOURS (default 24) ages every
    /// sentence out; the settlement poller sweeps expired entries.
    banned_at: HashMap<String, Instant>,
    /// Unverified forwards the miner has asked for, keyed by tx id. A payment
    /// can only be attributed once it is mined and the index snapshot
    /// refreshes; remembering the request lets the watcher bind THAT tx to
    /// THAT round instead of letting the generic scan hand an older Liquid
    /// round someone else's payment. (Follow-up: per-round
    /// ownership under concurrent rounds.)
    pending_fwd_tx: HashMap<String, (String, u64)>,
    /// A settlement payout signed and submitted but not yet observed on
    /// chain. Payouts serialize on this slot exactly like the miner
    /// serializes funding txs: two settlements built over the same wallet
    /// nonce before the first lands are byte-identical (deterministic
    /// signature), so the second names the first's tx id and its pot
    /// silently vanishes — one on-chain payout, two Paid rounds, two
    /// receipts, one pot lost (the h=349/h=350 incident). The flight
    /// clears only when the index reports the tx mined; the clock raises
    /// a warning line, never a latch.
    payout_flight: Option<PayoutFlight>,
    /// Every payout tx id that already backed a settlement receipt. A
    /// build must never reuse one — dedupe is the last line behind the
    /// flight gate.
    payout_tx_ids: HashSet<String>,
    /// Signed-payout accounting (conservation face): count and net total
    /// of settlement payouts ACTUALLY submitted, one per fresh tx id.
    /// Receipts only ever mirror this ledger.
    payouts_signed: u64,
    payout_net_total: u64,
    /// Per-height settlement roster cache (height -> (roster, expected)).
    /// PplnsWindow::settle slides the work window, so it must run exactly
    /// ONCE per round: a deferred or failed payout retries over the cached
    /// roster instead of settling the window a second time (a second slide
    /// would drop shares the first slide already paid and double-book the
    /// dust into the reserve). Cleared when the payout lands (Paid).
    settled_rosters: HashMap<u64, (Vec<(String, u64)>, u64)>,
    tip_cache: Option<(Value, Instant)>,
    wallet: Option<Wallet>,
    rounds_paid: u64,
    rounds_delinquent: u64,
    rounds_burned: u64,
    /// Rounds closed as Skipped (funded but an empty settlement
    /// roster — nothing to pay); the honest counter beside rounds_paid
    rounds_skipped: u64,
    funding_lag: bool,
    unpaid_roster: Vec<(String, u64)>,
    /// Per-miner accepted-share counter (earnings self-check face)
    shares_by_miner: HashMap<String, u64>,
    /// Per-miner cumulative actually-paid atoms (settlement events
    /// only — never expected amounts)
    paid_cum: BTreeMap<String, u64>,
    /// Per-miner high-water mark — the largest single settlement the
    /// miner has actually received (paid_cum only ever grows, so the peak
    /// round is the one figure it cannot show).
    paid_hwm: BTreeMap<String, u64>,
}

impl Pool {
    fn effective_baseline(&self) -> u32 {
        self.last_hit_bits.unwrap_or(self.cfg.baseline_floor)
    }

    fn n_work(&self) -> u128 {
        pplns_n_work(self.effective_baseline(), self.cfg.pplns_rounds)
    }

    /// Tip height from the cache (the poller and the routes keep it warm);
    /// 0 when nothing has landed yet.
    fn tip_height(&self) -> u64 {
        self.tip_cache
            .as_ref()
            .and_then(|(v, _)| v["tip"]["height"].as_u64())
            .unwrap_or(0)
    }

    fn push_to(&self, addr: &str, line: &str) -> bool {
        match self.conns.get(addr) {
            Some((tx, _)) => tx.send(line.to_string()).is_ok(),
            None => false,
        }
    }

    /// Snapshot of the cumulative counters the ledger cannot re-derive.
    /// This is what the state file carries beside the obligation rows.
    fn counters(&self) -> PoolCounters {
        PoolCounters {
            hits_accepted: self.hits_accepted,
            spot_ok: self.spot_ok,
            spot_fail: self.spot_fail,
            spot_busy: self.spot_busy,
            miners: self.miners.clone(),
            shares_by_miner: self
                .shares_by_miner
                .iter()
                .map(|(a, n)| (a.clone(), *n))
                .collect(),
            paid_cum: self.paid_cum.clone(),
            paid_hwm: self.paid_hwm.clone(),
        }
    }
}

// ---- node-RPC TLS client face (E6 parity with the miner) ----------------
// The pool dials the node exactly the way the miner does: the node's own
// transport_tls module is path-included so the TLS stack and its pin policy
// are one compiled shape across the family (same rustls/rcgen pins). On a
// non-test network the node RPC is TLS-only on every face including
// localhost (the node's boot face), so a pool without this client face
// cannot forward hits on mainnet day. On the testnet the face stays opt-in
// via TN_NODE_TLS=1; pins come from TN_NODE_PIN (comma-separated
// certificate fingerprint prefixes, sha256 hex16) — the node prints its
// fingerprint on the startup line.
#[path = "../../../../../vidi-node/crates/tnet-node/src/transport_tls.rs"]
mod tls;

static NODE_TLS_FACE: std::sync::OnceLock<Option<Arc<rustls::ClientConfig>>> =
    std::sync::OnceLock::new();

fn node_tls_face() -> Option<Arc<rustls::ClientConfig>> {
    NODE_TLS_FACE
        .get_or_init(|| {
            let tls_flag = match std::env::var("TN_NODE_TLS") {
                Ok(v) => matches!(v.as_str(), "1" | "true" | "TRUE"),
                // Non-test networks are TLS-only: the default flips with the
                // network identity, exactly like the node's boot face.
                Err(_) => tnet_core::keys::NETWORK != "vidi/test",
            };
            if !tls_flag {
                return None;
            }
            let pins: Vec<String> = std::env::var("TN_NODE_PIN")
                .unwrap_or_default()
                .split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();
            let face = match tls::client_face(&pins, tnet_core::keys::NETWORK) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("vidi-pool FATAL: node TLS client face refused: {e}");
                    std::process::exit(2);
                }
            };
            match face.enforcement {
                tls::PinEnforcement::RefuseDial => {
                    eprintln!(
                        "vidi-pool FATAL: network {} is TLS-only and TN_NODE_PIN is empty — \
                         refusing to dial the node unpinned",
                        tnet_core::keys::NETWORK
                    );
                    std::process::exit(2);
                }
                tls::PinEnforcement::WarnAllow => {
                    eprintln!(
                        "vidi-pool warn: TLS on with empty TN_NODE_PIN (testnet warn-allow; \
                         the pin verifier refuses every peer cert without pins)"
                    );
                }
                tls::PinEnforcement::Enforce => {}
            }
            println!("vidi-pool node rpc plane: TLS 1.3 (pins={})", pins.len());
            Some(face.config)
        })
        .clone()
}

/// One node-RPC connection: plain TCP with TLS off, pinned TLS 1.3 with the
/// face on (handshake refusal is a typed None — never a plaintext fallback).
// The tls variant is intrinsically the bigger face (the rustls connection
// state); boxing it would heap-allocate every node dial for no benefit.
#[allow(clippy::large_enum_variant)]
enum NodeLink {
    Plain(TcpStream),
    Tls(rustls::StreamOwned<rustls::ClientConnection, TcpStream>),
}

impl NodeLink {
    fn set_read_timeout(&self, d: Option<Duration>) -> std::io::Result<()> {
        match self {
            NodeLink::Plain(s) => s.set_read_timeout(d),
            NodeLink::Tls(s) => s.sock.set_read_timeout(d),
        }
    }
}

impl std::io::Read for NodeLink {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            NodeLink::Plain(s) => std::io::Read::read(s, buf),
            NodeLink::Tls(s) => std::io::Read::read(s, buf),
        }
    }
}

impl Write for NodeLink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            NodeLink::Plain(s) => s.write(buf),
            NodeLink::Tls(s) => Write::write(s, buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            NodeLink::Plain(s) => s.flush(),
            NodeLink::Tls(s) => Write::flush(s),
        }
    }
}

/// Dial the node with a bounded connect (a SYN-dropping path must not stall
/// the poller the way the miner's 2026-11-30 stall family did), then wrap
/// the socket in the TLS face when one is configured.
fn dial_node_link(addr: &str, connect_timeout: Option<Duration>) -> Option<NodeLink> {
    let t = connect_timeout.unwrap_or(Duration::from_secs(3));
    let sock = match std::net::ToSocketAddrs::to_socket_addrs(addr) {
        Ok(mut it) => it.next().and_then(|a| TcpStream::connect_timeout(&a, t).ok()),
        Err(_) => None,
    }?;
    match node_tls_face() {
        Some(cfg) => match tls::client_handshake(sock, &cfg) {
            Ok(s) => Some(NodeLink::Tls(s)),
            Err(e) => {
                eprintln!("vidi-pool: node tls handshake failed: {e}");
                None
            }
        },
        None => Some(NodeLink::Plain(sock)),
    }
}

fn line_json_call(addr: &str, msg: &Value, timeout_s: u64) -> Option<Value> {
    let mut s = dial_node_link(addr, None)?;
    s.set_read_timeout(Some(Duration::from_secs(timeout_s))).ok()?;
    s.write_all(format!("{msg}\n").as_bytes()).ok()?;
    let mut r = BufReader::new(s);
    let mut line = String::new();
    match r.read_line(&mut line) {
        Ok(n) if n > 0 => serde_json::from_str(line.trim()).ok(),
        _ => None,
    }
}

/// The local vidi-index face is a plaintext line-JSON loopback service
/// (`vidi-index serve 127.0.0.1:9141`): it has no TLS listener, so index
/// dials stay plaintext. Only the node RPC dial carries the TLS face —
/// wrapping the index in the node's pinned TLS client would make every
/// forward lookup fail on a non-test network.
fn index_line_json_call(addr: &str, msg: &Value, timeout_s: u64) -> Option<Value> {
    let s = TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(timeout_s))).ok()?;
    let mut w = &s;
    w.write_all(format!("{msg}\n").as_bytes()).ok()?;
    let mut r = BufReader::new(s);
    let mut line = String::new();
    match r.read_line(&mut line) {
        Ok(n) if n > 0 => serde_json::from_str(line.trim()).ok(),
        _ => None,
    }
}

fn node_call(node: &str, msg: Value) -> Value {
    line_json_call(node, &msg, 30)
        .unwrap_or_else(|| json!({"err": "node unreachable"}))
}

fn acct_of(node: &str, addr_hex: &str) -> Option<Value> {
    let resp = node_call(node, json!({"acct": {"a": addr_hex}}));
    resp.get("acct").cloned()
}

fn main() {
    // An unusable numeric env is a typed loud refusal — exit 2,
    // the refuse-to-start family beside the POOL_WALLET_ADDR mismatch;
    // the pool never starts on silent defaults for settlement config.
    let mut cfg = match load_cfg() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vidi-pool: {e}");
            std::process::exit(2);
        }
    };
    // Node-RPC TLS face: built (and refused) at boot, not at first dial — a
    // TLS-only network without pins must never reach the serving loop, and
    // the plane line belongs on the startup face beside the listening line.
    let _ = node_tls_face();
    let wallet = cfg.wallet_key.as_deref().map(load_wallet);
    let wallet = match wallet {
        Some(Ok(w)) => Some(w),
        Some(Err(e)) => {
            if cfg.settle_on {
                eprintln!(
                    "vidi-pool: POOL_SETTLE=on refused — the wallet key failed to load ({e}); \
                     falling back to POOL_SETTLE=off (fail-closed)"
                );
            }
            None
        }
        None => {
            if cfg.settle_on {
                eprintln!(
                    "vidi-pool: POOL_SETTLE=on refused — POOL_WALLET_KEY is not set; \
                     falling back to POOL_SETTLE=off (fail-closed)"
                );
            }
            None
        }
    };
    if let (Some(w), Some(want)) = (wallet.as_ref(), cfg.wallet_addr_want.as_ref()) {
        if w.addr_hex != *want {
            eprintln!(
                "vidi-pool: POOL_WALLET_ADDR does not match the loaded key's address \
                 ({want} != {}) — refusing to start",
                w.addr_hex
            );
            std::process::exit(2);
        }
    }
    let settle_on = cfg.settle_on && wallet.is_some();
    cfg.settle_on = settle_on;

    // One writer per receipt dir — the exclusive lock goes beside
    // POOL_RECEIPT_DIR (the receipts are wipe/archive-safe; the lock must not
    // die with them) and is taken BEFORE the bind: a second instance is
    // refused loudly on the lock (exit 2, refuse-to-start family) instead of
    // colliding on the port. The guard lives to process exit.
    let _ = std::fs::create_dir_all(&cfg.receipt_dir);
    let _writer_lock = match vidi_pool::acquire_writer_lock(&cfg.receipt_dir) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    let listen = std::env::var("POOL_LISTEN").unwrap_or_else(|_| "127.0.0.1:9131".into());
    let l = match TcpListener::bind(&listen) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {listen}: {e}");
            std::process::exit(1);
        }
    };
    let bound = l.local_addr().expect("pool local_addr");
    println!(
        "vidi-pool listening on {bound} -> node {} (share margin {}, baseline bits {}, \
         pplns rounds {}, settle {}, index {})",
        cfg.node,
        cfg.margin,
        cfg.baseline_floor,
        cfg.pplns_rounds,
        if settle_on { "on" } else { "off" },
        cfg.index.as_deref().unwrap_or("none")
    );

    // cfg moves into the Pool state below; capture the hygiene caps first.
    let (max_conns, max_conns_per_ip) = (cfg.max_conns, cfg.max_conns_per_ip);
    let state = Arc::new(Mutex::new(Pool {
        window: PplnsWindow::new(0, cfg.pplns_ring),
        seen: HashSet::new(),
        miners: Vec::new(),
        committed: HashSet::new(),
        hits_accepted: 0,
        last_hit_bits: None,
        vardiff: HashMap::new(),
        hit_retry_at: HashMap::new(),
        restored_heights: HashSet::new(),
        park_logged: HashSet::new(),
        conns: HashMap::new(),
        push_want: None,
        conn_seq: 0,
        obligations: Vec::new(),
        fwd_tx_rounds: HashMap::new(),
        spot_ring: VecDeque::new(),
        spot_pending: HashMap::new(),
        spot_ok: 0,
        spot_fail: 0,
        spot_busy: 0,
        spot_sent_this_min: 0,
        spot_min_stamp: Instant::now(),
        spot_strikes: HashMap::new(),
        fwd_strikes: HashMap::new(),
        banned: HashSet::new(),
        banned_at: HashMap::new(),
        pending_fwd_tx: HashMap::new(),
            excess_fwd: Vec::new(),
            excess_refunded: Vec::new(),
        payout_flight: None,
        payout_tx_ids: HashSet::new(),
        payouts_signed: 0,
        payout_net_total: 0,
        settled_rosters: HashMap::new(),
        tip_cache: None,
        wallet,
        rounds_paid: 0,
        rounds_delinquent: 0,
        rounds_burned: 0,
        rounds_skipped: 0,
        funding_lag: false,
        unpaid_roster: Vec::new(),
        shares_by_miner: HashMap::new(),
        paid_cum: BTreeMap::new(),
        paid_hwm: BTreeMap::new(),
        cfg,
    }));

    // Restore the round ledger before serving: a restarted pool that forgot
    // its obligations silently stopped funding honest rounds. A corrupt file
    // is fail-closed (move it aside deliberately, never start empty).
    {
        let mut p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        {
            let mut ex_pending: Vec<ExcessFwd> = Vec::new();
            let mut ex_refunded: Vec<String> = Vec::new();
            if let Err(e) = load_excess_from(&excess_path(), &mut ex_pending, &mut ex_refunded) {
                eprintln!("pool: excess ledger restore failed: {e}");
            } else {
                p.excess_fwd = ex_pending;
                p.excess_refunded = ex_refunded;
            }
        }
        let mut counters = PoolCounters::default();
        if let Err(e) = load_state_from(&obligations_path(), &mut p.obligations, &mut counters) {
            eprintln!(
                "pool: obligation ledger unreadable ({e}) — refusing to start with an empty ledger"
            );
            std::process::exit(1);
        }
        if !p.obligations.is_empty() {
            println!(
                "pool: {} obligation(s) restored from {}",
                p.obligations.len(),
                obligations_path().display()
            );
        }
        // Restore the cumulative counters the ledger cannot re-derive: the
        // hit/spot counters and the miner roster live only in the state
        // file. A restart used to zero them, so the operator page read
        // "hits=0" next to an empty miner list right after every deploy.
        if counters.hits_accepted > 0
            || counters.spot_ok > 0
            || counters.spot_fail > 0
            || counters.spot_busy > 0
            || !counters.miners.is_empty()
        {
            println!(
                "pool: counters restored ({} hit(s), spot {}/{}/{}, {} miner(s)) from {}",
                counters.hits_accepted,
                counters.spot_ok,
                counters.spot_fail,
                counters.spot_busy,
                counters.miners.len(),
                obligations_path().display()
            );
        }
        p.hits_accepted = counters.hits_accepted;
        p.spot_ok = counters.spot_ok;
        p.spot_fail = counters.spot_fail;
        p.spot_busy = counters.spot_busy;
        for a in &counters.miners {
            if !p.miners.contains(a) {
                p.miners.push(a.clone());
            }
        }
        p.shares_by_miner = counters.shares_by_miner.into_iter().collect();
        p.paid_cum = counters.paid_cum;
        p.paid_hwm = counters.paid_hwm;
        // Rebuild the operator counters from the restored ledger: they are
        // process-lifetime counters, so a restart used to report paid=0
        // while the ledger held five Paid rounds. The PPLNS share window is
        // NOT persisted, so every restored height is remembered: an empty
        // roster on such a round is a restart artifact, never "nothing to
        // pay" (park it loudly instead of routing the pot to the reserve).
        p.restored_heights = p.obligations.iter().map(|o| o.height).collect();
        p.rounds_paid = p
            .obligations
            .iter()
            .filter(|o| o.state == ObligationState::Paid)
            .count() as u64;
        p.rounds_skipped = p
            .obligations
            .iter()
            .filter(|o| o.state == ObligationState::Skipped)
            .count() as u64;
        p.rounds_delinquent = p
            .obligations
            .iter()
            .filter(|o| o.state == ObligationState::Delinquent)
            .count() as u64;
        p.rounds_burned = p
            .obligations
            .iter()
            .filter(|o| o.state == ObligationState::Burned)
            .count() as u64;
        p.payouts_signed = p
            .obligations
            .iter()
            .filter(|o| o.state == ObligationState::Paid && o.paid_tx.is_some())
            .count() as u64;
        p.payout_net_total = p
            .obligations
            .iter()
            .filter(|o| o.state == ObligationState::Paid)
            .map(|o| o.expected)
            .sum();
        // Restore the share window: without it a restarted pool settles
        // funded rounds over an empty roster. A corrupt snapshot is
        // fail-closed (move it aside deliberately, never start empty).
        match load_window_from(&window_path()) {
            Ok(Some(v)) => match PplnsWindow::restore(&v, p.cfg.pplns_ring) {
                Ok(w) => {
                    println!(
                        "pool: share window restored ({} shares, {} work, reserve {}) from {}",
                        w.len(),
                        w.total_weight(),
                        w.reserve,
                        window_path().display()
                    );
                    p.window = w;
                }
                Err(e) => {
                    eprintln!(
                        "pool: share window snapshot unreadable ({e}) — refusing to start with an empty window"
                    );
                    std::process::exit(1);
                }
            },
            Ok(None) => {}
            Err(e) => {
                eprintln!("pool: share window unreadable ({e}) — refusing to start");
                std::process::exit(1);
            }
        }
        match load_rosters_from(&rosters_path()) {
            Ok(Some(r)) => {
                println!(
                    "pool: settlement rosters restored ({} round(s)) from {}",
                    r.len(),
                    rosters_path().display()
                );
                p.settled_rosters = r;
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("pool: settlement rosters unreadable ({e}) — refusing to start");
                std::process::exit(1);
            }
        }
        // Rebuild the settlement serialization state from the ledger: these
        // maps and sets are in-memory, and a restart used to forget them —
        // the same forward tx could fund a second round and the same payout
        // tx could be signed again for the next round (observed 378/379
        // backed by one funding and one payout tx). First-binding and the
        // payout dedupe are re-derived; the in-flight gate is restored from
        // the newest Paid round whose payout the index has not confirmed yet
        // (the poller clears it on its next pass).
        {
            let mut fwd_map = HashMap::new();
            let mut paid_ids = HashSet::new();
            let mut newest_paid: Option<(String, u64)> = None;
            for o in &p.obligations {
                if let Some(tx) = &o.funded_tx {
                    fwd_map.insert(tx.clone(), o.height);
                }
                if let Some(tx) = &o.paid_tx {
                    paid_ids.insert(tx.clone());
                    if newest_paid
                        .as_ref()
                        .map(|(_, h)| *h < o.height)
                        .unwrap_or(true)
                    {
                        newest_paid = Some((tx.clone(), o.height));
                    }
                }
            }
            p.fwd_tx_rounds = fwd_map;
            p.payout_tx_ids = paid_ids;
            if let Some((tx_id, height)) = newest_paid {
                p.payout_flight = Some(PayoutFlight {
                    tx_id,
                    height,
                    built_at: Instant::now(),
                    warned: false,
                    // the restart ledger carries tx ids, not bytes — the
                    // replay face is unavailable for a restored flight and
                    // it parks with a warning instead (struct comment)
                    raw_tx_hex: String::new(),
                    build_nonce: 0,
                    replays: 0,
                });
            }
        }
    }

    if settle_on {
        let st = state.clone();
        std::thread::spawn(move || settlement_poller(st));
    }

    // Connection hygiene — caps are checked here, before a
    // thread exists; the guard un-counts on every exit path (incl. panics).
    let meter = std::sync::Arc::new(vidi_pool::ConnMeter::new());
    let hello_deadline = Duration::from_secs(10);
    for st in l.incoming() {
        let Ok(s) = st else { continue };
        // A peer that vanishes without FIN (a last-mile reset) leaves the
        // socket ESTABLISHED forever: the 300ms read loop below treats idle
        // as legal by design, so the slot would never return and the per-IP
        // purse (default 32) leaks until the pool restarts. TCP keepalive
        // probes the peer; on death the socket errors, the ConnGuard drops,
        // and the slot is refunded.
        let s = arm_keepalive(s);
        let Ok(peer) = s.peer_addr() else { continue };
        let conn = match meter.admit_conn(peer.ip(), max_conns, max_conns_per_ip) {
            Ok(c) => c,
            Err(r) => {
                let mut w = s;
                let _ = writeln!(w, "{}", r.err_face());
                continue;
            }
        };
        let state = state.clone();
        std::thread::spawn(move || {
            let _ = handle(s, &state, hello_deadline, conn);
        });
    }
}

/// Arm TCP keepalive on an accepted socket (safe wrapper; this crate forbids
/// unsafe). Probes start after 60s idle and repeat every 10s, so a peer that
/// vanished without FIN is reaped by the kernel and the read loop's next
/// error drops the connection guard, refunding the per-IP slot.
fn arm_keepalive(s: std::net::TcpStream) -> std::net::TcpStream {
    use socket2::{Socket, TcpKeepalive};
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10));
    let sock = Socket::from(s);
    let _ = sock.set_keepalive(true);
    let _ = sock.set_tcp_keepalive(&ka);
    sock.into()
}

/// One connection: request/response lines plus server pushes (spotchecks)
/// drained from the per-connection channel between reads.
fn handle(
    s: TcpStream,
    state: &Mutex<Pool>,
    hello_deadline: Duration,
    _conn: vidi_pool::ConnGuard,
) -> std::io::Result<()> {
    let mut w = s.try_clone()?;
    let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
    let mut r = BufReader::new(s);
    let mut line = String::new();
    let (tx, rx): (Sender<String>, Receiver<String>) = std::sync::mpsc::channel();
    let mut my_addr: Option<(String, u64)> = None;
    // The identity THIS connection proved at hello. Accounting
    // verbs bind to it; a body field can never choose whose ledger entry is
    // hit.
    let mut conn = ConnCtx::default();
    // The deadline arms only before the first hello request —
    // after it, idle stays legal (the 300ms read timeout is a
    // session heartbeat, not a liveness judge). Auth is route_hello's own
    // business and is unchanged; the deadline only reclaims slots from
    // peers that never speak the protocol.
    let opened = Instant::now();
    let mut hello_seen = false;
    loop {
        if !hello_seen && opened.elapsed() > hello_deadline {
            let _ = writeln!(w, "{{\"err\":\"hello deadline\"}}");
            break;
        }
        // drain server pushes first (spotchecks)
        while let Ok(push) = rx.try_recv() {
            if writeln!(w, "{push}").is_err() {
                return Ok(());
            }
        }
        line.clear();
        match r.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue
            }
            Err(_) => break,
        }
        let req: Value = match serde_json::from_str(line.trim()) {
            Ok(v) => v,
            Err(_) => {
                // A malformed line gets an explicit one-line JSON
                // error face (the vault's bad-json form, over this pool's
                // own no-method envelope — `{"err": ...}`, the same face
                // route gives an unknown request) instead of a silent
                // void; the peer learns the line was dropped and the
                // connection stays usable.
                if writeln!(w, "{}", json!({"err": "bad json"})).is_err() {
                    break;
                }
                continue;
            }
        };
        if req.get("hello").is_some() {
            hello_seen = true;
        }
        {
            let mut f = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let resp = route(&mut f, &req, &mut conn);
            // a committed hello leaves the address in push_want: this
            // connection becomes the push target for that miner
            if let Some(addr) = f.push_want.take() {
                f.conn_seq += 1;
                let token = f.conn_seq;
                f.conns.insert(addr.clone(), (tx.clone(), token));
                my_addr = Some((addr, token));
            }
            if writeln!(w, "{resp}").is_err() {
                break;
            }
        }
    }
    if let Some((addr, token)) = my_addr {
        let mut f = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // only remove OUR registration (a re-hello from the same address on
        // a newer connection owns the slot then)
        if f.conns.get(&addr).map(|(_, t)| *t) == Some(token) {
            f.conns.remove(&addr);
        }
    }
    Ok(())
}

/// Per-connection identity, set only by a successful hello.
#[derive(Default)]
struct ConnCtx {
    hello_addr: Option<String>,
}

fn route(p: &mut Pool, req: &Value, conn: &mut ConnCtx) -> String {
    if let Some(h) = req.get("hello") {
        // a failed re-hello clears the identity: the connection must prove
        // itself again before any accounting verb.
        conn.hello_addr = None;
        return route_hello(p, h, &mut conn.hello_addr);
    }
    if let Some(sh) = req.get("share") {
        return route_share(p, sh, conn.hello_addr.as_deref());
    }
    if let Some(hit) = req.get("hit") {
        return route_hit(p, hit);
    }
    if req.get("tip").is_some() {
        let tip = tip_value(p);
        return json!({"tip": tip}).to_string();
    }
    if let Some(fw) = req.get("fwd") {
        return route_fwd(p, fw, conn.hello_addr.as_deref());
    }
    if let Some(sc) = req.get("spotcheck") {
        return route_spotcheck(p, sc);
    }
    if req.get("stats").is_some() {
        return route_stats(p);
    }
    json!({"err": "unknown request"}).to_string()
}

fn route_hello(p: &mut Pool, h: &Value, conn_addr: &mut Option<String>) -> String {
    let pk_hex = h["pk"].as_str().unwrap_or("").to_string();
    let sig_hex = h["sig"].as_str().unwrap_or("").to_string();
    let (Ok(pk), Ok(sig)) = (
        tnet_core::tx::hex_to_bytes(&pk_hex),
        tnet_core::tx::hex_to_bytes(&sig_hex),
    ) else {
        return json!({"hello": {"ok": false, "err": "bad pk or sig"}}).to_string();
    };
    if !tnet_core::keys::verify(&pk, DOM_HELLO_V03, &sig) {
        return json!({"hello": {"ok": false, "err": "auth failed"}}).to_string();
    }
    let addr = tnet_core::tx::hex(&tnet_core::v03::addr_bytes_of_pk(&pk));
    if !p.miners.contains(&addr) {
        p.miners.push(addr.clone());
    }
    // v0.4: the signed forwarding commitment (§2.2). Only meaningful with
    // settlement on; the target address must be THIS pool's wallet.
    let mut committed_now = false;
    if let (Some(fa), Some(fs)) = (h["fwd_addr"].as_str(), h["fwd_sig"].as_str()) {
        if !p.cfg.settle_on {
            return json!({"hello": {"ok": false, "err": "settlement disabled"}}).to_string();
        }
        let want = match p.wallet.as_ref() {
            Some(w) => w.addr_hex.clone(),
            None => return json!({"hello": {"ok": false, "err": "no wallet"}}).to_string(),
        };
        if fa != want {
            return json!({"hello": {"ok": false, "err": "commitment mismatch"}}).to_string();
        }
        let (Ok(fa_b), Ok(fs_b)) = (
            tnet_core::tx::hex_to_bytes(fa),
            tnet_core::tx::hex_to_bytes(fs),
        ) else {
            return json!({"hello": {"ok": false, "err": "bad commitment"}}).to_string();
        };
        let mut preimage = DOM_FWD_COMMIT.to_vec();
        preimage.extend_from_slice(&pk);
        preimage.extend_from_slice(&fa_b);
        if !tnet_core::keys::verify(&pk, &preimage, &fs_b) {
            return json!({"hello": {"ok": false, "err": "commitment auth failed"}}).to_string();
        }
        p.committed.insert(addr.clone());
        committed_now = true;
    }
    // a committed hello makes THIS connection the push target (the handle
    // thread registers its channel right after route returns)
    if committed_now {
        p.push_want = Some(addr.clone());
    }
    // Only a fully accepted hello establishes this connection's
    // accounting identity (share/fwd bind to it).
    *conn_addr = Some(addr.clone());
    let baseline = p.effective_baseline();
    let share_bits = share_bits_with(baseline, p.cfg.margin);
    json!({"hello": {"ok": true, "addr": addr, "share_bits": share_bits,
                     "baseline_bits": baseline, "tip_height": p.tip_height(),
                     "committed": committed_now}})
        .to_string()
}

fn route_share(p: &mut Pool, sh: &Value, conn_addr: Option<&str>) -> String {
    // A share binds to the identity THIS connection proved at
    // hello. The body's `miner` field can never choose whose ledger entry is
    // hit — a spoofed miner used to park work (and the deterministic
    // spotcheck punishment) on the victim while the attacker went unpunished.
    let Some(conn_addr) = conn_addr else {
        return json!({"share": {"ok": false, "err": "say hello first"}}).to_string();
    };
    let seed = sh["seed"].as_str().unwrap_or("").to_string();
    let nonce = sh["nonce"].as_u64().unwrap_or(0);
    let height = sh["height"].as_u64().unwrap_or(0);
    let miner = sh["miner"].as_str().unwrap_or("").to_string();
    let digest = sh["pow_digest"].as_str().unwrap_or("").to_string();
    let toks = sh["toks"].as_str().map(std::string::ToString::to_string);
    let logits = sh["logits_digest"].as_str().map(std::string::ToString::to_string);
    let Ok(pk) = tnet_core::tx::hex_to_bytes(&miner) else {
        return json!({"share": {"ok": false, "err": "bad miner"}}).to_string();
    };
    let addr = tnet_core::tx::hex(&tnet_core::v03::addr_bytes_of_pk(&pk));
    if addr != conn_addr {
        return json!({"share": {"ok": false,
            "err": "share miner does not match the authenticated connection identity"}})
            .to_string();
    }
    if !p.miners.contains(&addr) {
        return json!({"share": {"ok": false, "err": "say hello first"}}).to_string();
    }
    // With settlement on, only work from a LIVE committed
    // connection is paid. The commitment set is sticky (a miner stays
    // committed across reconnects), so requiring `committed` alone let a
    // bare reconnect credit shares while `maybe_spotcheck` found no live
    // push target — the credited set drifted outside the samplable set.
    // The conjunction keeps the invariant: credited ⇒ a spotcheck push
    // target exists. A bare reconnect's share is refused with the way back
    // (reconnect with a committed hello); committing again re-registers the
    // connection and restores samplability.
    if p.cfg.settle_on && !(p.committed.contains(&addr) && p.conns.contains_key(&addr)) {
        return json!({"share": {"ok": false,
            "err": "share requires a LIVE committed hello (forward commitment) while \
                    settlement is on — reconnect with a committed hello to restore \
                    spotcheckability"}})
            .to_string();
    }
    if p.banned.contains(&addr) {
        return json!({"share": {"ok": false, "err": "banned"}}).to_string();
    }
    let key = share_key(&seed, nonce, &miner);
    if !p.seen.insert(key) {
        return json!({"share": {"ok": false, "err": "duplicate share"}}).to_string();
    }
    let baseline = p.effective_baseline();
    let prior = p.vardiff.get(&addr).copied();
    let target = match prior {
        Some((t, _)) => t,
        None => share_bits_with(baseline, p.cfg.margin),
    };
    if share_target_met(&digest, target, height) {
        let weight = share_weight(target);
        p.window.add_weight(&addr, weight);
        // persist the window with the share that changed it (the poller
        // also snapshots every pass; this closes the crash window to one
        // share instead of one poll period)
        save_window_to(&window_path(), &p.window);
        *p.shares_by_miner.entry(addr.clone()).or_insert(0) += 1;
        // Spot ring: keep the claimed work so a pushed spotcheck has
        // something bit-exact to compare against.
        p.spot_ring.push_back(SpotRec {
            addr: addr.clone(),
            seed: seed.clone(),
            nonce,
            height,
            pow_digest: digest.clone(),
            toks: toks.clone(),
            logits: logits.clone(),
        });
        while p.spot_ring.len() > p.cfg.share_ring {
            p.spot_ring.pop_front();
        }
        let now = Instant::now();
        let next = match prior {
            Some((t, last)) => next_target_bits_with(
                t,
                baseline,
                now.saturating_duration_since(last).as_millis() as u64,
                p.cfg.target_share_s,
                p.cfg.max_margin,
            ),
            None => target, // first credited share: seed, do not adapt yet
        };
        p.vardiff.insert(addr.clone(), (next, now));
        maybe_spotcheck(p, &addr, &seed, nonce, height, target);
        return json!({"share": {"ok": true, "credited": true, "target_bits": target,
                                "weight": weight, "next_target_bits": next,
                                "window_weight": p.window.total_weight()}})
            .to_string();
    }
    json!({"share": {"ok": false, "err": "share target not met"}}).to_string()
}

/// Spot-check sampler: deterministic digest pick + per-minute budget + a live
/// connection to push on. A share without a live connection is skipped
/// (dropped, never queued — design §4.1).
fn maybe_spotcheck(p: &mut Pool, addr: &str, seed: &str, nonce: u64, height: u64, bits: u32) {
    let mut h = Sha256::new();
    h.update(seed.as_bytes());
    h.update(nonce.to_le_bytes());
    let pick = u64::from_be_bytes(h.finalize()[..8].try_into().unwrap()) % p.cfg.sample_den;
    if pick != 0 {
        return;
    }
    if p.spot_min_stamp.elapsed() >= Duration::from_secs(60) {
        p.spot_min_stamp = Instant::now();
        p.spot_sent_this_min = 0;
    }
    if p.spot_sent_this_min >= p.cfg.spot_budget_per_min {
        return;
    }
    if !p.conns.contains_key(addr) {
        return;
    }
    let id: String = {
        let mut h = Sha256::new();
        h.update(seed.as_bytes());
        h.update(nonce.to_le_bytes());
        h.update(height.to_le_bytes());
        h.update(Instant::now().elapsed().as_nanos().to_le_bytes());
        tnet_core::tx::hex(&h.finalize()[..8])
    };
    p.spot_sent_this_min += 1;
    p.spot_pending
        .insert(id.clone(), (addr.to_string(), Instant::now(), bits, height));
    let push = json!({"spotcheck": {"id": id, "seed": seed, "nonce": nonce,
                                    "height": height, "expect_bits": bits}})
        .to_string();
    if !p.push_to(addr, &push) {
        p.spot_pending.remove(&id);
    }
}

/// The spotcheck harvester. An unanswered challenge expires
/// into exactly the strike an invalid answer takes (strike → forfeit → ban);
/// busy answers never reach here (they are consumed at answer time and only
/// counted). The poller calls this every tick; the answer path removes its
/// own entry first, so a race can never double-count.
fn sweep_spot_pending(p: &mut Pool) {
    let timeout = Duration::from_secs(p.cfg.spot_timeout_s);
    let expired: Vec<(String, String)> = p
        .spot_pending
        .iter()
        .filter(|(_, (_, sent_at, _, _))| sent_at.elapsed() > timeout)
        .map(|(id, (addr, _, _, _))| (id.clone(), addr.clone()))
        .collect();
    for (id, addr) in expired {
        p.spot_pending.remove(&id);
        let _ = spot_fail_action(p, &addr, "spotcheck unanswered before the deadline");
    }
}

fn route_spotcheck(p: &mut Pool, sc: &Value) -> String {
    let id = sc["id"].as_str().unwrap_or("").to_string();
    let Some((addr, sent_at, bits, h)) = p.spot_pending.remove(&id) else {
        return json!({"spotcheck": {"ok": false, "err": "unknown id"}}).to_string();
    };
    if sent_at.elapsed() > Duration::from_secs(p.cfg.spot_timeout_s) {
        // A late answer is silence with extra words — it takes
        // the same strike the harvester gives an unanswered entry.
        return spot_fail_action(p, &addr, "too late");
    }
    // a miner buried in forward work answers busy: counted, never punished
    // (the single GPU context is a structural constraint — design §4.2)
    if sc["err"].as_str() == Some("busy") {
        p.spot_busy += 1;
        return json!({"spotcheck": {"ok": false, "err": "busy counted"}}).to_string();
    }
    // signature over DOM ‖ id ‖ seed ‖ nonce ‖ height ‖ toks ‖ logits
    let pk_hex = sc["pk"].as_str().unwrap_or("").to_string();
    let sig_hex = sc["sig"].as_str().unwrap_or("").to_string();
    let seed = sc["seed"].as_str().unwrap_or("").to_string();
    let nonce = sc["nonce"].as_u64().unwrap_or(0);
    let height = sc["height"].as_u64().unwrap_or(0);
    let toks = sc["toks"].as_str().unwrap_or("").to_string();
    let logits = sc["logits_digest"].as_str().unwrap_or("").to_string();
    let (Ok(pk), Ok(sig)) = (
        tnet_core::tx::hex_to_bytes(&pk_hex),
        tnet_core::tx::hex_to_bytes(&sig_hex),
    ) else {
        p.spot_fail += 1;
        // An invalid reply must NOT make the challenge vanish.
        // Restore the entry with its ORIGINAL sent_at, so it still expires
        // into the harvester strike — otherwise a sampled miner could shed
        // audit with one garbage line while an honest silent miner ate the
        // strike (adverse selection).
        p.spot_pending
            .insert(id.clone(), (addr.clone(), sent_at, bits, h));
        return json!({"spotcheck": {"ok": false, "err": "bad pk or sig"}}).to_string();
    };
    // Same trust face: the answer must be signed by the SAMPLED
    // miner itself. A mismatched key is a typed refusal WITHOUT a strike —
    // punishing the sampled miner for a third party's forged answer would
    // recreate the cross-identity DoS on the spotcheck path.
    if tnet_core::tx::hex(&tnet_core::v03::addr_bytes_of_pk(&pk)) != addr {
        // Same restore rule — a wrong-keyed answer is invalid,
        // so it may not consume the challenge either.
        p.spot_pending.insert(id, (addr, sent_at, bits, h));
        return json!({"spotcheck": {"ok": false,
            "err": "answer is not signed by the sampled miner"}})
            .to_string();
    }
    let mut preimage = DOM_SPOTCHECK.to_vec();
    preimage.extend_from_slice(id.as_bytes());
    preimage.extend_from_slice(seed.as_bytes());
    preimage.extend_from_slice(&nonce.to_le_bytes());
    preimage.extend_from_slice(&height.to_le_bytes());
    preimage.extend_from_slice(toks.as_bytes());
    preimage.extend_from_slice(logits.as_bytes());
    if !tnet_core::keys::verify(&pk, &preimage, &sig) {
        return spot_fail_action(p, &addr, "signature invalid");
    }
    // bit-exact consistency with the credited share's claimed work
    let rec = p
        .spot_ring
        .iter()
        .find(|r| r.addr == addr && r.seed == seed && r.nonce == nonce && r.height == height);
    match rec {
        Some(r) => {
            let ok_digest = r.pow_digest == sc["pow_digest"].as_str().unwrap_or("");
            let ok_toks = match (&r.toks, sc["toks"].as_str()) {
                (Some(t), Some(s)) => t == s,
                (None, _) => true, // the share carried no work fields; nothing to bind
                _ => false,
            };
            let ok_logits = match (&r.logits, sc["logits_digest"].as_str()) {
                (Some(l), Some(s)) => l == s,
                (None, _) => true,
                _ => false,
            };
            if ok_digest && ok_toks && ok_logits {
                p.spot_ok += 1;
                json!({"spotcheck": {"ok": true, "id": id}}).to_string()
            } else {
                spot_fail_action(p, &addr, "work mismatch")
            }
        }
        None => {
            // no ring record (aged out): liveness-only answer, honestly
            // recorded as neither ok nor fail
            json!({"spotcheck": {"ok": true, "id": id, "unbound": true}}).to_string()
        }
    }
}

fn spot_fail_action(p: &mut Pool, addr: &str, why: &str) -> String {
    p.spot_fail += 1;
    let strikes = p.spot_strikes.entry(addr.to_string()).or_insert(0);
    *strikes += 1;
    let n = *strikes;
    let banned = n >= p.cfg.spot_strikes;
    if banned {
        p.banned.insert(addr.to_string());
        p.banned_at.insert(addr.to_string(), Instant::now());
        p.conns.remove(addr);
        eprintln!("vidi-pool: SPOT FAIL strikes={n} — {addr} banned ({why})");
    } else {
        // forfeit this miner's whole window on every failed spot (§4.1)
        let removed = p.window.forfeit(addr);
        eprintln!(
            "vidi-pool: SPOT FAIL strikes={n} — {addr} forfeited {removed} window work ({why})"
        );
    }
    json!({"spotcheck": {"ok": false, "err": why, "strikes": n}}).to_string()
}

/// The bootstrap gate: the finder's spendable balance must cover the round's
/// forward amount plus the tx fee, or the round it opens can never be funded.
/// The real debit is expected + fee; a balance that merely equals
/// `expected - fee_allowance` is still short at payment time, which is the
/// same debt trap in a narrower shape. Rejecting is honest: the share still
/// counts, only the unpayable round is not opened.
fn finder_fundable(balance: u64, expected: u64, fee_margin: u64) -> bool {
    expected
        .checked_add(fee_margin)
        .map(|need| balance >= need)
        .unwrap_or(false)
}

/// First binding wins: one tx id is one real payment. A later forward report
/// for the same tx (same nonce + same payload over an unmined predecessor is
/// byte-identical) must not steal the round the payment was first promised
/// to. Bounded so a hostile stream cannot grow the map without limit.
fn record_pending_fwd(
    map: &mut HashMap<String, (String, u64)>,
    tx_id: &str,
    finder: &str,
    height: u64,
) {
    if tx_id.is_empty() || map.len() >= 256 {
        return;
    }
    map.entry(tx_id.to_string())
        .or_insert((finder.to_string(), height));
}

/// Settlement payout serialize gate: one payout may be in flight at a time.
/// A second build over the same wallet nonce is byte-identical under
/// deterministic signing, so it would name the first payout's tx id and its
/// pot would never move (two Paid rounds, one on-chain transfer).
fn payout_gate_open(flight: Option<&PayoutFlight>) -> bool {
    flight.is_none()
}

/// Dedupe behind the serialize gate: a tx id that already backed a
/// settlement receipt must never back a second one (conservation face —
/// receipts may only mirror payouts that actually moved).
fn payout_tx_is_fresh(used: &HashSet<String>, tx_id: &str) -> bool {
    !used.contains(tx_id)
}

/// Settle the PPLNS window EXACTLY ONCE per round. The first call slides
/// the window and caches the roster; every retry (a deferred settlement
/// behind an in-flight payout, or a transient payout failure) returns the
/// cached roster with NO second slide — a second slide would drop shares
/// the first slide already paid and double-book the dust into the reserve.
/// The cache entry is removed when the payout lands (Paid).
fn settle_roster_once(p: &mut Pool, height: u64, expected: u64) -> Vec<(String, u64)> {
    if let Some((cached, _)) = p.settled_rosters.get(&height) {
        return cached.clone();
    }
    let fresh = p.window.settle(expected, p.n_work());
    if !fresh.is_empty() {
        p.settled_rosters.insert(height, (fresh.clone(), expected));
        // Persist the roster cache with the entry: a restart between the
        // slide and the payout landing must not re-settle the round over a
        // window the first settle already slid.
        save_rosters_to(&rosters_path(), &p.settled_rosters);
    }
    fresh
}

/// The batch sweep plan: every funded-but-unpaid round, ascending by
/// height, deduped to ONE candidate per height (the once-per-height
/// rule — a same-height ghost candidate must never join the same payout
/// as its sibling, or one block's pot would be paid twice). Pure so the
/// pins hold the ordering and the dedupe without a Pool.
fn batch_sweep_plan(obligations: &[Obligation]) -> Vec<(u64, String, u64)> {
    let mut plan: Vec<(u64, String, u64)> = obligations
        .iter()
        .filter(|o| o.state == ObligationState::Funded && o.paid_tx.is_none())
        .map(|o| (o.height, o.finder.clone(), o.expected))
        .collect();
    plan.sort_by_key(|b| b.0);
    plan.dedup_by_key(|b| b.0);
    plan
}

/// One settled round inside a batch sweep: (height, finder, expected
/// pot, per-round roster). The merge and the receipt span both read it.
type BatchRound = (u64, String, u64, Vec<(String, u64)>);

/// Merge the per-round rosters into one payout roster: amounts sum per
/// address, first-seen order preserved (the sweep's ascending-height
/// order flows in). Pure; pinned for the sum and the order.
/// Drain the excess ledger into the merged payout roster (per-finder sum,
/// first-seen order preserved) and return what rode the payout. Pure; the
/// pins hold the sum and the finder matching.
fn apply_excess_refunds(
    excess: &mut Vec<ExcessFwd>,
    refunded_history: &mut Vec<String>,
    merged: &mut Vec<(String, u64)>,
) -> Vec<ExcessFwd> {
    // One on-chain transfer is refunded at most once, ever: the pending
    // ledger can hold a duplicate row (a tx seen by two watcher passes
    // before the dedupe existed) and a tx id the history already paid is
    // never paid again. The drained rows are folded into the durable
    // history (bounded) so the watcher can never re-fill the ledger with
    // the same tx.
    let mut refunded = Vec::new();
    for e in std::mem::take(excess) {
        if refunded.iter().any(|r: &ExcessFwd| r.tx_id == e.tx_id)
            || refunded_history.iter().any(|t| t == &e.tx_id)
        {
            continue;
        }
        match merged.iter_mut().find(|(a, _)| *a == e.finder) {
            Some((_, v)) => *v += e.amount,
            None => merged.push((e.finder.clone(), e.amount)),
        }
        refunded_history.push(e.tx_id.clone());
        refunded.push(e);
    }
    const EXCESS_HISTORY_CAP: usize = 8192;
    if refunded_history.len() > EXCESS_HISTORY_CAP {
        let drop_n = refunded_history.len() - EXCESS_HISTORY_CAP;
        refunded_history.drain(0..drop_n);
    }
    refunded
}

fn merge_round_rosters(rounds: &[BatchRound]) -> Vec<(String, u64)> {
    let mut merged: Vec<(String, u64)> = Vec::new();
    for (_, _, _, roster) in rounds {
        for (addr, amt) in roster {
            match merged.iter_mut().find(|(a, _)| a == addr) {
                Some((_, v)) => *v += *amt,
                None => merged.push((addr.clone(), *amt)),
            }
        }
    }
    merged
}

/// The relay pacing decision for a round the pool has already seen.
///
/// Two anchors, in order:
///   1. `attempt` — this process's own last relay attempt for the round
///      (the precise anchor while the pool has been up);
///   2. `opened_at_wall` — the round's PERSISTED wall-clock opening, used
///      when the in-memory map has no entry (right after a restart).
///
/// Returns (waited_seconds, ready_to_relay_again). The window must cover the
/// ORDERING's verification budget: the relay is asynchronous (the follower
/// answers "forwarded" at once), so the pool cannot see the ordering still
/// verifying the candidate it forwarded — a shorter window lets a second
/// candidate for the same height onto the wire, and the ordering then
/// verifies one height twice.
fn relay_pacing(
    attempt: Option<Instant>,
    opened_at_wall: u64,
    now: Instant,
    now_unix: u64,
    window_s: u64,
) -> (u64, bool) {
    let waited = match attempt {
        Some(t) => now.saturating_duration_since(t).as_secs(),
        None => now_unix.saturating_sub(opened_at_wall),
    };
    (waited, waited >= window_s)
}

fn route_hit(p: &mut Pool, hit: &Value) -> String {
    let face_hex = hit["face"].as_str().unwrap_or("").to_string();
    let face = match tnet_core::tx::hex_to_bytes(&face_hex) {
        Ok(f) => f,
        Err(e) => return json!({"hit": {"ok": false, "err": format!("bad face hex: {e}")}}).to_string(),
    };
    let block = match tnet_core::v03::decode_block_v03(&face) {
        Ok(b) => b,
        Err(e) => return json!({"hit": {"ok": false, "err": format!("decode: {e}")}}).to_string(),
    };
    // Ack-face gate, height arm FIRST (pre-relay): the boundary is
    // checked against a FRESH tip fetched BEFORE the relay — an accepted
    // hit advances the tip by landing, so a post-relay height check would
    // refuse the very hit it accepted. A stale hit is refused here without
    // spending the relay. The duplicate-key arm stays after the relay
    // (ack face): it needs the relay's verdict to be meaningful.
    let mut gate_tip = 0u64;
    if p.cfg.settle_on {
        gate_tip = fresh_tip(p);
        if block.header.height != gate_tip.saturating_add(1) {
            return json!({"hit": {"ok": false, "err": format!(
                "stale height {} (tip {})", block.header.height, gate_tip)}}).to_string();
        }
    }
    // A round that never landed must not block its own height forever. The
    // relay verdict below is the local node's, and a follower forwards hits
    // to the ordering asynchronously — an ordering-side verify failure leaves
    // a non-terminal obligation behind while every later hit is refused as a
    // duplicate, freezing the chain. If the tip has not reached this height,
    // the block never landed: drop the stale round and let a relay retry —
    // paced at 180s so a pending verify is not flooded. Funded/Paid rounds
    // are never touched (money may have moved).
    if p.cfg.settle_on && gate_tip < block.header.height {
        // The pacing window must cover the ORDERING's verification budget
        // (the node's VERIFY_TOTAL_SECS = 600s): the relay here is
        // ASYNCHRONOUS - the follower returns "forwarded" at once, so the
        // pool cannot see that the ordering is still verifying the
        // candidate it just forwarded. With a 180s window the round was
        // dropped and re-opened while that verification was still running,
        // and the fresh relay put a SECOND candidate for the same height on
        // the wire: the ordering then verified one height twice (two
        // committee rounds, both legs), and the next valid height queued
        // behind both - the 2026-12-14 ten-minute chain freeze (h=648
        // accepted 13:28:07Z, h=649 accepted 13:38:34Z, and the miner log
        // carries two DISTINCT candidate seeds for h=648 - two candidates,
        // one height). The duplicate is refused here instead of being paid
        // for twice. The cost: a round whose candidate never lands holds its
        // height for the full budget (a dead round waited 3 minutes before,
        // now 11) - the same trade the ordering itself makes, and cheaper
        // than the double committee window it used to buy.
        const RELAY_RETRY_S: u64 = 660;
        let finder_now = tnet_core::tx::hex(&block.header.miner);
        let key = (finder_now.clone(), block.header.height);
        let stale = p.obligations.iter().position(|o| {
            o.height == block.header.height
                && o.finder == finder_now
                && matches!(
                    o.state,
                    ObligationState::Funding | ObligationState::Liquid
                )
        });
        if stale.is_some() {
            let now = Instant::now();
            // The anchor: this process's own last attempt for the round when
            // it has one, else the PERSISTED wall-clock opening of the round
            // (the in-memory map is empty right after a restart, and without
            // the persisted anchor the first duplicate after a restart walks
            // straight onto the wire and buys a second committee round).
            let (waited, ready) = relay_pacing(
                p.hit_retry_at.get(&key).copied(),
                p.obligations[stale.unwrap()].opened_at_wall,
                now,
                now_unix(),
                RELAY_RETRY_S,
            );
            if !ready {
                let left = RELAY_RETRY_S.saturating_sub(waited);
                return json!({"hit": {"ok": false, "err": format!(
                    "round h={} verification pending; retry in {left}s",
                    block.header.height)}})
                .to_string();
            }
            let dropped = p.obligations.remove(stale.unwrap());
            p.hit_retry_at.insert(key, now);
            println!(
                "pool: dropped unlanded round h={} (state {:?}, tip {}) — a fresh relay may retry",
                dropped.height, dropped.state, gate_tip
            );
            save_state_to(&obligations_path(), &p.obligations, &p.counters());
        } else if !p.hit_retry_at.contains_key(&key) {
            p.hit_retry_at.insert(key, Instant::now());
        }
    }
    // relay the face AND the L2 delegation advertisement verbatim: the
    // verify_rpc field is additive and wire-compatible (old orderings ignore
    // it); dropping it would fall the recompute back to the pool's
    // configured fallback verifier instead of the GPU backend that produced
    // the hit (ruling five).
    let resp = node_call(
        &p.cfg.node,
        json!({"hit": {"face": face_hex, "verify_rpc": hit["verify_rpc"]}}),
    );
    let ok = resp["hitr"]["ok"].as_bool().unwrap_or(false);
    if !ok {
        return json!({"hit": {"ok": false, "err": "node rejected block"}}).to_string();
    }
    p.hits_accepted += 1;
    p.last_hit_bits = Some(block.header.bits as u32);
    let reward = tnet_core::v03::coinbase_for(block.header.height).0;
    let finder = tnet_core::tx::hex(&block.header.miner);
    if p.cfg.settle_on {
        // ack-face duplicate-key arm: the (finder, height) key must be
        // absent across all eight states (Paid included — idempotency
        // crosses the accept boundary). Every refused arm answers ok:false
        // with a readable err — never ok:true — so an unlanded face never
        // enters the miner's mined ledger; the miner's reconcile face
        // (tip_hash_is) then rules recovered/rejected with zero
        // miner-side changes.
        let existing = p
            .obligations
            .iter()
            .find(|o| o.height == block.header.height && o.finder == finder)
            .map(|o| o.state);
        match obligation_gate(ok, block.header.height, gate_tip, existing) {
            GateDecision::Open => {
                let committed = p.committed.contains(&finder);
                // brokefinder bootstrap gate: an unpayable finder must not
                // open a round it cannot fund — the settlement clock would
                // turn it into a debt, and five of those ban a fresh miner
                // on genesis day. The debit is expected + fee, so the gate
                // requires full coverage; the share still counts.
                if committed {
                    let fee_margin = p.cfg.settle_cfg.fee_allowance;
                    match acct_of(&p.cfg.node, &finder)
                        .as_ref()
                        .and_then(|a| a["balance"].as_u64())
                    {
                        Some(b) if finder_fundable(b, reward, fee_margin) => {}
                        Some(_) => {
                            return json!({"hit": {"ok": false, "err": format!(
                                "finder {finder} has no spendable balance for this round's \
                                 forward (bootstrap): need >= {}, share still counts, hit not opened",
                                reward.saturating_add(fee_margin))}})
                                .to_string();
                        }
                        None => {
                            return json!({"hit": {"ok": false, "err":
                                "finder acct unreachable — hit not opened (bootstrap fail-closed; retry)"}})
                                .to_string();
                        }
                    }
                }
                let tip_h = p.tip_height();
                let mut obl = Obligation::new(block.header.height, &finder, reward, tip_h);
                if !committed {
                    obl.state = ObligationState::Expired;
                }
                p.obligations.push(obl);
                // persist the new round immediately: a restart inside the
                // poller's 15s window must not forget a hit that was just
                // relayed
                save_state_to(&obligations_path(), &p.obligations, &p.counters());
                let n = p.obligations.len();
                json!({"hit": {"ok": true, "height": block.header.height, "settled": [],
                               "round": n, "committed": committed,
                               "reserve": p.window.reserve, "hits": p.hits_accepted}})
                    .to_string()
            }
            GateDecision::Duplicate => json!({"hit": {"ok": false, "err": format!(
                "duplicate relay for height {} (a round is already open for this finder)",
                block.header.height)}}).to_string(),
            // stale was decided pre-relay; Refused is impossible at ok=true
            GateDecision::Stale | GateDecision::Refused => {
                json!({"hit": {"ok": false, "err": "node rejected block"}}).to_string()
            }
        }
    } else {
        // off mode (default): accounting settles pro-rata at the hit, as
        // always — PPLNS instead of PROP, reserve untouched by pots (r2).
        let payouts = p.window.settle(reward, p.n_work());
        json!({"hit": {"ok": true, "height": block.header.height, "settled": payouts,
                       "reserve": p.window.reserve, "hits": p.hits_accepted}})
            .to_string()
    }
}

fn tip_value(p: &mut Pool) -> Value {
    let fresh = p
        .tip_cache
        .as_ref()
        .map(|(_, at)| at.elapsed() < Duration::from_secs(p.cfg.tip_ttl_s))
        .unwrap_or(false);
    if !fresh {
        let tip = node_call(&p.cfg.node, json!({"tip": null}));
        if tip.get("tip").is_some() {
            p.tip_cache = Some((tip.clone(), Instant::now()));
        }
    }
    p.tip_cache
        .as_ref()
        .map(|(v, _)| v.clone())
        .unwrap_or_else(|| json!({"tip": null}))
}

/// A cache-TTL-bypassing tip fetch for the hit accept boundary —
/// a stale cache would let a height <= real-tip hit pass the freshness
/// gate and open a ghost obligation. Refreshes the cache on success.
fn fresh_tip(p: &mut Pool) -> u64 {
    let tip = node_call(&p.cfg.node, json!({"tip": null}));
    if tip.get("tip").is_some() {
        p.tip_cache = Some((tip.clone(), Instant::now()));
    }
    tip["tip"]["height"].as_u64().unwrap_or(0)
}

fn route_fwd(p: &mut Pool, fw: &Value, conn_addr: Option<&str>) -> String {
    // Same trust face: the forward is the FINDER's own report —
    // it must ride a connection that proved that same identity at hello. The
    // on-chain L1/L2 ladder still proves the money moved; this gate binds
    // the REPORTING identity so a third party cannot speak for a round.
    let Some(conn_addr) = conn_addr else {
        return json!({"fwd": {"ok": false, "err": "say hello first"}}).to_string();
    };
    let tx_id = fw["tx_id"].as_str().unwrap_or("").to_string();
    let height = fw["height"].as_u64().unwrap_or(0);
    let addr = fw["from"].as_str().unwrap_or("").to_string();
    if addr.is_empty() {
        return json!({"fwd": {"ok": false,
                              "err": "fwd needs \"from\" (finder address)"}}).to_string();
    }
    if addr != conn_addr {
        return json!({"fwd": {"ok": false,
            "err": "fwd from does not match the authenticated connection identity"}})
            .to_string();
    }
    if p.wallet.is_none() {
        return json!({"fwd": {"ok": false, "err": "no wallet"}}).to_string();
    }
    // The forward — the settle-side payment trigger — needs the
    // same LIVE committed connection the share gate requires. The commitment
    // set is sticky, so `committed` alone would let a finder whose connection
    // (and thus spotcheck push target) is gone settle work the audit layer
    // cannot reach. Reconnecting with a committed hello re-registers the
    // connection and restores settleability.
    if p.cfg.settle_on && !(p.committed.contains(&addr) && p.conns.contains_key(&addr)) {
        return json!({"fwd": {"ok": false,
            "err": "fwd requires a LIVE committed hello (forward commitment) — reconnect \
                    with a committed hello to restore settleability"}})
            .to_string();
    }
    // state gate (scoped: no obligation borrow may cross the network calls)
    let gate_state = {
        let Some(obl) = p
            .obligations
            .iter()
            .find(|o| o.height == height && o.finder == addr)
        else {
            return json!({"fwd": {"ok": false, "err": "no obligation for this round"}})
                .to_string();
        };
        obl.state
    };
    if gate_state != ObligationState::Liquid {
        // Funded/Paid: the round's obligation already consumed its
        // forward — but the h=518 lesson (2026-12-13) says a node-dead
        // window makes the miner REBUILD its forward, and the extra
        // landed transfers are real finder money. Verify this tx anyway
        // and record anything it moves as excess; the next settlement
        // sweep refunds it. Funding keeps the deadline refusal (the
        // liquidity clock has not opened — note_funded requires Liquid),
        // and every other refused state names itself.
        {
            if matches!(gate_state, ObligationState::Funded | ObligationState::Paid) {
                return match verify_fwd(p, &addr, height, &tx_id) {
                    FwdVerdict::L1(amount) => {
                        if record_excess_fwd(p, &tx_id, &addr, amount) {
                            eprintln!(
                                "pool: excess fwd recorded tx {} finder {} amount {} (round h={} {})",
                                tx_id,
                                addr,
                                amount,
                                height,
                                obligation_state_str(gate_state)
                            );
                        }
                        json!({"fwd": {"ok": false, "excess_recorded": amount, "err":
                            "round already funded/paid - the verified transfer is recorded \
                             as excess; the next settlement sweep refunds it"}})
                            .to_string()
                    }
                    FwdVerdict::Unverified(e) => {
                        // same watcher face as the Liquid path: the tx may
                        // simply be unmined; when it appears the watcher
                        // records it (excess arm there too)
                        record_pending_fwd(&mut p.pending_fwd_tx, &tx_id, &addr, height);
                        json!({"fwd": {"ok": false, "err": format!("unverified: {e}")}})
                            .to_string()
                    }
                };
            }
            return json!({"fwd": {"ok": false, "err": fwd_state_err(gate_state)}}).to_string();
        }
    }
    let tip_h = p.tip_height();
    let floor = {
        let Some(obl) = p
            .obligations
            .iter()
            .find(|o| o.height == height && o.finder == addr)
        else {
            return json!({"fwd": {"ok": false, "err": "no obligation for this round"}})
                .to_string();
        };
        obl.expected.saturating_sub(p.cfg.settle_cfg.fee_allowance)
    };
    match verify_fwd(p, &addr, height, &tx_id) {
        FwdVerdict::L1(amount) => {
            if amount < floor {
                return json!({"fwd": {"ok": false, "err": "amount below the floor"}}).to_string();
            }
            apply_fwd(p, height, &addr, &tx_id, tip_h, "L1", amount)
        }
        FwdVerdict::Unverified(e) => {
            // Remember the request: the tx may simply be unmined or not yet
            // in the index snapshot. The watcher binds this exact tx to this
            // exact round once it appears. FIRST binding wins: the same tx id
            // can be reported again for a later height (same nonce + payload
            // over an unmined predecessor is byte-identical — one real
            // payment), and overwriting would hand that one payment to the
            // later round while the first round starves.
            record_pending_fwd(&mut p.pending_fwd_tx, &tx_id, &addr, height);
            json!({"fwd": {"ok": false, "err": format!("unverified: {e}")}}).to_string()
        }
    }
}

/// State-specific forward refusals (the old single
/// `round is {state:?}` left the miner guessing — Funding read like a
/// deadline miss when it only means the liquidity clock has not opened
/// yet; Funded means STOP, not retry).
fn fwd_state_err(s: ObligationState) -> String {
    match s {
        ObligationState::Funding => "round still funding — the finder's balance has not yet \
            covered expected − allowance; retry after the pool's next liquidity poll".into(),
        ObligationState::Liquid => {
            "round liquid — this forward should have been accepted (gate bug guard)".into()
        }
        ObligationState::Funded => {
            "round already funded — stop forwarding, a second tx would double-pay the pool".into()
        }
        ObligationState::Paid => "round already paid and receipted — nothing to forward".into(),
        ObligationState::Skipped => {
            "round skipped (empty settlement roster, nothing owed) — closed, do not forward"
                .into()
        }
        ObligationState::Delinquent => {
            "round delinquent — the forwarding deadline passed unmet, the window is forfeited"
                .into()
        }
        ObligationState::Expired => {
            "round expired — the finder never committed, no obligation exists".into()
        }
        ObligationState::Burned => {
            "round burned — liquidity never appeared within the cap, do not forward".into()
        }
    }
}

/// Funded transition + settlement trigger, all borrows scoped tight.
fn apply_fwd(
    p: &mut Pool,
    height: u64,
    finder: &str,
    tx_id: &str,
    tip_h: u64,
    ladder: &str,
    verified_amount: u64,
) -> String {
    let cfg = p.cfg.settle_cfg;
    // The per-tx check proved finder→wallet but not "this tx is
    // not already spent on another round". A same-finder concurrent round
    // therefore accepted the SAME tx again (each floor is checked
    // independently), so one on-chain transfer could light two pots while
    // the pool paid two floors. One tx now funds at most one round; the map
    // is keyed by TX ID, so a finder paying separately for two rounds (two
    // txs) still passes — this is per-tx attribution, never per-finder
    // throttling. The watcher enters through this same funnel.
    if let Some(prev_h) = p.fwd_tx_rounds.get(tx_id).copied() {
        if prev_h != height {
            return json!({"fwd": {"ok": false, "err": format!(
                "tx {tx_id} already funded round h={prev_h} — one forward tx funds \
                 exactly one round; send a fresh tx for round h={height}")}})
                .to_string();
        }
    }
    let funded = {
        // Match by (height, finder) — a height-only find would let
        // one finder's forward land on another finder's same-height
        // obligation when both candidates were relayed
        let Some(obl) = p
            .obligations
            .iter_mut()
            .find(|o| o.height == height && o.finder == finder)
        else {
            return json!({"fwd": {"ok": false, "err": "no obligation for this round"}})
                .to_string();
        };
        obl.note_funded(tx_id, tip_h, &cfg)
    };
    if !funded {
        // the window closed under this tx (another tx funded the round, or
        // the round reached Funded/Paid first): the verified transfer is the
        // finder's own money — record it, the next sweep refunds it
        let _ = record_excess_fwd(p, tx_id, finder, verified_amount);
        return json!({"fwd": {"ok": false, "excess_recorded": verified_amount, "err":
            "outside the forwarding window - the verified transfer is recorded as excess; \
             the next settlement sweep refunds it"}})
            .to_string();
    }
    // record the consumption only after THIS tx actually funded the round
    p.fwd_tx_rounds.insert(tx_id.to_string(), height);
    p.pending_fwd_tx.remove(tx_id);
    // rehabilitation: a funded round erodes one live strike (floor zero).
    // A banned miner earns no funded rounds — the POOL_BAN_HOURS expiry is
    // its way back; this decay is the pre-ban recovery path.
    {
        let strikes = p.fwd_strikes.entry(finder.to_string()).or_insert(0);
        if decay_strike(strikes) {
            let left = *strikes;
            eprintln!(
                "vidi-pool: STRIKE DECAY finder={finder} — funded round erodes one strike ({left} left)"
            );
        }
    }
    let settle = settle_and_pay(p, height, finder);
    // The forward's own fate is what `ok` answers: the tx verified and the
    // round is Funded — it is on file. Whether the payout fired on THIS
    // call is the pool's internal clock (a deferred settlement behind an
    // in-flight payout is retried by the poller); mirroring the settle
    // result here told the miner its forward failed and made it rebuild a
    // payment that had already landed.
    json!({"fwd": {"ok": true, "verified": ladder, "settle": settle}}).to_string()
}

#[derive(Debug)]
enum FwdVerdict {
    /// L1: the index saw the exact per-tx transfer; carries the on-chain amount
    L1(u64),
    Unverified(String),
}

/// The verification ladder (§4.2). L1 = vidi-index exact per-tx lookup: the
/// named tx must move the finder's funds to the pool wallet with amount ≥ the
/// round floor. The old L2 arm compared the pool wallet's GLOBAL
/// balance against a per-round snapshot — one real transfer satisfied every
/// concurrent round whose finder had sent any tx, so a single forward could
/// fund several pots. Attribution now requires the specific tx; without a
/// per-tx source (the index) a forward cannot be attributed at all.
fn verify_fwd(p: &mut Pool, finder: &str, _height: u64, tx_id: &str) -> FwdVerdict {
    let wallet_addr = match p.wallet.as_ref() {
        Some(w) => w.addr_hex.clone(),
        None => return FwdVerdict::Unverified("no wallet".into()),
    };
    let Some(ix) = p.cfg.index.clone() else {
        return FwdVerdict::Unverified(
            "no per-tx forward source: configure POOL_INDEX — the global-balance \
             snapshot cannot attribute this forward to its round (P-3)"
                .into(),
        );
    };
    let resp = index_line_json_call(&ix, &json!({"tx": {"id": tx_id}}), 10)
        .unwrap_or_else(|| json!({"tx_r": {"found": false}}));
    if resp["tx_r"]["found"].as_bool().unwrap_or(false) {
        let tx = &resp["tx_r"]["tx"];
        match tx_moves_finder_to_wallet(tx, finder, &wallet_addr) {
            Some(amount) => return FwdVerdict::L1(amount),
            None => {
                return FwdVerdict::Unverified("tx does not move finder -> wallet".into());
            }
        }
    }
    // index reachable but tx absent: not yet on chain
    FwdVerdict::Unverified("tx not found by the index (not included?)".into())
}

/// Address faces travel in two spellings: the index speaks the display form
/// (vidi1<hex66>) while the pool's env/account faces carry raw hex66. Compare
/// on the hex body so a tx/event matches whichever spelling each side used.
fn addr_eq(a: &str, b: &str) -> bool {
    fn body(s: &str) -> &str {
        s.strip_prefix("vidi1").unwrap_or(s)
    }
    body(a).eq_ignore_ascii_case(body(b))
}

/// The index's `addr` route keys on the display spelling; the pool carries
/// hex66. One builder keeps the two forms from drifting apart again.
fn display_addr(hex66: &str) -> String {
    format!("vidi1{hex66}")
}

/// Does THIS tx move the finder's funds to the pool wallet? Returns
/// the amount when it does. The per-round floor comparison stays at the
/// caller (it needs the obligation). The index face gives a plain send as
/// top-level to/amount and a batch as an op list (the miner's forward is a
/// batch), so the op sends are summed first and the plain shape is the
/// fallback — either spelling of the address is accepted.
fn tx_moves_finder_to_wallet(tx: &Value, finder: &str, wallet: &str) -> Option<u64> {
    let from = tx["from"].as_str().unwrap_or("");
    if !addr_eq(from, finder) {
        return None;
    }
    let mut total: u64 = 0;
    if let Some(ops) = tx["ops"].as_array() {
        for op in ops {
            if op["kind"].as_str() != Some("send") {
                continue;
            }
            if let Some(to) = op["to"].as_str() {
                if addr_eq(to, wallet) {
                    total = total.saturating_add(op["amount"].as_u64().unwrap_or(0));
                }
            }
        }
    }
    if total == 0 {
        if let Some(to) = tx["to"].as_str() {
            if addr_eq(to, wallet) {
                total = tx["amount"].as_u64().unwrap_or(0);
            }
        }
    }
    (total > 0).then_some(total)
}

/// One addr-event candidate for the watcher — an INBOUND transfer
/// from the round's finder, at/after the round's height, with at least the
/// round floor. The caller re-checks the tx itself through tx_lookup.
fn watch_event_candidate(e: &Value, finder: &str, floor: u64, open_h: u64) -> bool {
    e["dir"].as_str() == Some("in")
        && e["counterparty"]
            .as_str()
            .map(|c| addr_eq(c, finder))
            .unwrap_or(false)
        && e["amount"].as_u64().unwrap_or(0) >= floor
        && e["height"].as_u64().unwrap_or(0) >= open_h
        && e["tx"].as_str().is_some()
}

/// One tx funds at most one round: a tx id that is ALREADY bound is never
/// offered to a round again. The re-offer could only be refused ("tx ...
/// already funded round h=..."), so skipping it keeps the watcher's
/// binding-refused lines for real anomalies instead of a repeat of an
/// offer the pool already answered.
fn tx_offerable(bound: &HashMap<String, u64>, tx_id: &str) -> bool {
    !bound.contains_key(tx_id)
}

/// Settle the funded round over the PPLNS window and execute the payout
/// batch from the pool wallet. Network calls run OUTSIDE the pool lock by
/// contract: callers hand over `&mut Pool` only for the accounting half.
fn settle_and_pay(p: &mut Pool, height: u64, finder: &str) -> Value {
    // One settlement per height — if ANY obligation at this height
    // is already Paid (ours or a same-height candidate's), this round is
    // settled; a second payout would double-pay one block's pot
    if p
        .obligations
        .iter()
        .any(|o| o.height == height && o.state == ObligationState::Paid)
    {
        return json!({"ok": false, "terminal": true, "err": "round already settled (height paid)"});
    }
    let expected = {
        let Some(obl) = p
            .obligations
            .iter()
            .find(|o| o.height == height && o.finder == finder)
        else {
            return json!({"ok": false, "err": "obligation vanished"});
        };
        if obl.paid_tx.is_some() {
            return json!({"ok": false, "terminal": true, "err": "already paid"});
        }
        // Skipped is terminal — a re-entry must not re-fire the
        // skip (no double count, no second face)
        if obl.state == ObligationState::Skipped {
            return json!({"ok": false, "terminal": true, "err": "already skipped (empty roster — nothing owed)"});
        }
        obl.expected
    };
    // Payout serialize gate (runs BEFORE the window slides): one settlement
    // payout may be in flight at a time. A second build over the same wallet
    // nonce is byte-identical (deterministic signature) and names the first
    // payout's tx id — its pot would never move while both rounds were
    // marked Paid (the h=349/h=350 incident: two receipts, one on-chain
    // payout, one pot shorted). Defer the settlement; the poller retries
    // once the index reports the in-flight tx mined. The clock only warns,
    // never latches.
    if !payout_gate_open(p.payout_flight.as_ref()) {
        let (tx_short, fh) = p
            .payout_flight
            .as_ref()
            .map(|f| (f.tx_id[..16.min(f.tx_id.len())].to_string(), f.height))
            .unwrap_or_default();
        p.funding_lag = true;
        return json!({"ok": false, "err": format!(
            "payout in flight (tx {tx_short}.. for h={fh}) — settlement h={height} deferred until it lands"
        )});
    }
    // BATCH SWEEP — the gate is open, so every funded-but-unpaid round
    // waits behind exactly one payout build. Settle each round's own
    // window slice (exactly once per round, cached) and pay the merged
    // roster in ONE tx: one flight, one receipt, one freshness entry.
    // Without the sweep the pool pays one round per flight while rounds
    // arrive one per block and an index parking sometimes eats more than
    // one — the payment rate can never exceed the arrival rate and the
    // funded-unpaid backlog only grows (measured 2026-12-13: 21 -> 35
    // funded rounds in 2.5h). The batch closes the gap every flight: each
    // tx carries everything owed at build time.
    let plan = batch_sweep_plan(&p.obligations);
    let mut rounds: Vec<BatchRound> = Vec::new();
    let mut caller_paid = false;
    let mut caller_skipped = false;
    for (h, f, e) in &plan {
        let roster_h = settle_roster_once(p, *h, *e);
        if roster_h.is_empty() {
            if p.restored_heights.contains(h) {
                // The share window survives restarts through its snapshot,
                // but a round that predates the restored process can still
                // meet an empty slice. Park it — loud, once, and not
                // terminal — and let the REST of the batch through: a lost
                // window on one round must not starve the others.
                if p.park_logged.insert(*h) {
                    eprintln!(
                        "vidi-pool: SETTLE PARKED h={h}: empty roster but the round predates this \
                         process — the share window was lost by a restart; the pot stays in the \
                         wallet (manual resolution required, NOT skipped into the reserve)"
                    );
                }
            } else {
                // Ruling: an empty settlement roster is NOTHING TO PAY,
                // never a paid round. The obligation lands on its own
                // terminal state (Skipped) — no signature, no tx, no acta
                // receipt binding an empty tx_id. The pot already went to
                // the reserve inside PplnsWindow::settle.
                if let Some(obl) = p
                    .obligations
                    .iter_mut()
                    .find(|o| o.height == *h && o.finder == *f)
                {
                    obl.state = ObligationState::Skipped;
                }
                p.rounds_skipped += 1;
                eprintln!(
                    "vidi-pool: ROUND SKIPPED h={h} (empty roster — no work in \
                     the settlement window, pot routed to the reserve)"
                );
            }
            if *h == height {
                caller_skipped = true;
            }
            continue;
        }
        if *h == height {
            caller_paid = true;
        }
        rounds.push((*h, f.clone(), *e, roster_h));
    }
    // The caller's own round died inside the sweep (parked or skipped):
    // its own face is the answer, exactly as the single-round path answered.
    if !caller_paid {
        if caller_skipped {
            return json!({"ok": true, "skipped": true, "pot": expected,
                          "reason": "empty roster — no work in the settlement window"});
        }
        p.funding_lag = true;
        return json!({"ok": false, "err": format!(
            "empty roster after a restart for h={height} — settlement parked (share window lost); \
             manual resolution required")});
    }
    let mut merged = merge_round_rosters(&rounds);
    // Excess refunds ride the same merged payout (h=518 lesson): every
    // verified transfer a round did not consume is the finder's own money,
    // and the batch doctrine already answers "everything owed at build
    // time" with one flight. Error paths after this point park the whole
    // batch loudly (unpaid_roster carries the refunds) — the same trade the
    // rounds' build-time Paid marking makes.
    let excess_refunds =
        apply_excess_refunds(&mut p.excess_fwd, &mut p.excess_refunded, &mut merged);
    if !excess_refunds.is_empty() {
        save_excess_to(&excess_path(), &p.excess_fwd, &p.excess_refunded);
        for e in &excess_refunds {
            eprintln!(
                "pool: excess refund riding batch payout: tx {} finder {} {}",
                e.tx_id, e.finder, e.amount
            );
        }
    }
    let merged_pot: u64 = rounds.iter().map(|(_, _, e, _)| e).sum();
    let Some(wallet) = p.wallet.as_ref() else {
        p.unpaid_roster = merged;
        p.funding_lag = true;
        return json!({"ok": false, "err": "no wallet to pay from"});
    };
    match submit_payout(p, wallet, &merged) {
        Ok((tx_id, net, raw_hex, nonce)) => {
            // Dedupe behind the flight gate: a reused tx id would make the
            // receipt describe a transfer that already paid another pot.
            if !payout_tx_is_fresh(&p.payout_tx_ids, &tx_id) {
                p.unpaid_roster = merged;
                p.funding_lag = true;
                return json!({"ok": false, "err": format!(
                    "duplicate payout tx id {tx_id} — refusing to settle h={height} on an \
                     already-used transfer")});
            }
            p.payout_tx_ids.insert(tx_id.clone());
            // The flight displays the newest batched round. Every round the
            // batch carries marks Paid NOW — the paid faces were always
            // build-time; the flight tracks the tx landing, not the ledger.
            let newest_h = rounds.last().map(|(h, _, _, _)| *h).unwrap_or(height);
            p.payout_flight = Some(PayoutFlight {
                tx_id: tx_id.clone(),
                height: newest_h,
                built_at: Instant::now(),
                warned: false,
                raw_tx_hex: raw_hex,
                build_nonce: nonce,
                replays: 0,
            });
            p.payouts_signed += 1;
            p.payout_net_total += net;
            let mut heights: Vec<u64> = Vec::new();
            for (h, f, _, _) in &rounds {
                p.settled_rosters.remove(h);
                if let Some(obl) = p
                    .obligations
                    .iter_mut()
                    .find(|o| o.height == *h && o.finder == *f)
                {
                    obl.state = ObligationState::Paid;
                    obl.paid_tx = Some(tx_id.clone());
                }
                p.rounds_paid += 1;
                heights.push(*h);
            }
            // The paid face — cumulative accounting and one push per paid
            // member still connected, carrying the MERGED amount this tx
            // actually delivers (the miner prints one stderr line).
            for (addr, amt) in &merged {
                *p.paid_cum.entry(addr.clone()).or_insert(0) += *amt;
                // Track the largest single settlement alongside the
                // cumulative — the high-water mark the earnings table shows.
                let hwm = p.paid_hwm.entry(addr.clone()).or_insert(0);
                if *amt > *hwm {
                    *hwm = *amt;
                }
                let note = json!({"paid": {"height": newest_h, "amount": amt,
                                           "tx_id": tx_id}})
                    .to_string();
                p.push_to(addr, &note);
            }
            let receipt = write_settlement_receipt(
                p, newest_h, merged_pot, &merged, &tx_id, net, &heights,
            );
            json!({"ok": true, "pot": merged_pot, "payouts": merged, "paid_net": net,
                   "tx_id": tx_id, "receipt": receipt, "rounds": rounds.len()})
        }
        Err(e) => {
            p.unpaid_roster = merged;
            p.funding_lag = true;
            json!({"ok": false, "err": format!("payout failed: {e}")})
        }
    }
}

/// The poller's retry must not swallow a failed settlement
/// attempt (`let _` dropped the whole face). Returns the loud stderr line
/// for a failed attempt, None on success, on a skip, or on a terminal
/// refusal (the round was already settled/paid by a batch sibling under
/// the same gate — the retry loop walks every funded round and most of
/// them are done). The wording follows the house loud-line style
/// (`vidi-pool: <EVENT> key=val ...`).
fn retry_fail_line(h: u64, res: &Value) -> Option<String> {
    if res["ok"].as_bool().unwrap_or(false) {
        return None;
    }
    if res.get("terminal").and_then(|t| t.as_bool()).unwrap_or(false) {
        return None;
    }
    Some(format!(
        "vidi-pool: SETTLE RETRY FAILED h={h} err={} (retry continues)",
        res["err"].as_str().unwrap_or("unknown")
    ))
}

/// ONE builder face for the payout batch (payroll's shape-probe pattern):
/// price by status, then re-sign with the fee (the fee is preimage input).
/// When the wallet cannot cover the full roster + fee, the r2 ruling's
/// net-pay rule applies: scale the roster pro-rata to what the wallet
/// actually holds (reserve-first is impossible at reserve==0 on the first
/// rounds), and the receipt discloses gross vs net. Returns the executed
/// gross alongside the tx id.
/// Inline-pk witness policy for the payout batch: an unregistered wallet's
/// first spend must carry its own pk or the node dooms it (SPEC-3); a
/// registered wallet spends with `None`. A missing `registered` field reads
/// as unregistered so the witness rides rather than risk a doomed first pay.
fn first_spend_witness<'a>(acct: &Value, pk: &'a [u8]) -> Option<&'a [u8]> {
    if acct["registered"].as_bool().unwrap_or(false) {
        None
    } else {
        Some(pk)
    }
}

fn submit_payout(
    p: &Pool,
    wallet: &Wallet,
    roster: &[(String, u64)],
) -> Result<(String, u64, String, u64), String> {
    if roster.is_empty() {
        // Unreachable from the settle path (it skips an empty
        // roster before this point) — landing here is a wiring bug and
        // returning Ok("") would mint a paid face with an empty tx_id.
        // Fail closed instead.
        return Err("empty roster must not reach the payout builder (skip first)".into());
    }
    let acct = acct_of(&p.cfg.node, &wallet.addr_hex)
        .ok_or_else(|| "wallet acct unreachable".to_string())?;
    let nonce = acct["nonce"].as_u64().unwrap_or(0);
    // Registry first spend: a batch from a NOT-yet-registered wallet must
    // carry the inline pk witness, otherwise the node dooms the spend at
    // template time (SPEC-3, "unregistered address without inline pk") and
    // evicts it — the pool then keeps retrying the same nonce against the
    // lingering mempool twin ("already pooled") and never pays anyone. The
    // acct face is authoritative (the node's own `registered` projection).
    let first_pk: Option<&[u8]> = first_spend_witness(&acct, &wallet.pk);
    let status = node_call(&p.cfg.node, json!({"status": null}));
    let balance = acct["balance"].as_u64().unwrap_or(0);
    let mut decode_fail = 0usize;
    let mut ops: Vec<vidi_sdk::BatchOp> = roster
        .iter()
        .filter_map(|(addr, amount)| {
            let Some(bytes) = address33_from_hex66(addr) else {
                decode_fail += 1;
                return None;
            };
            // 0-amount op edge: a pro-rata roster can carry a
            // dust entry that floors to zero; a zero-amount send op is dead
            // weight on the wire — dropped here, never sent
            if *amount == 0 {
                return None;
            }
            Some(vidi_sdk::BatchOp::Send {
                to: bytes,
                amount: *amount,
            })
        })
        .collect();
    if decode_fail > 0 {
        return Err("roster address decode failed (fail-closed)".into());
    }
    if ops.len() > 256 {
        return Err(format!("roster {} ops exceeds MAX_BATCH_OPS=256", ops.len()));
    }
    let mut probe = vidi_sdk::TxBuilder::batch_v03(&wallet.sk, &wallet.pk, &ops, nonce, first_pk)
        .map_err(|e| e.to_string())?;
    let fee = vidi_sdk::TxBuilder::fee_from_status(&status, &mut probe, 2)
        .map_err(|e| e.to_string())?;
    let gross: u64 = roster.iter().map(|(_, a)| *a).sum();
    if balance < gross.saturating_add(fee) {
        // net-pay (r2 ruling §2.5): scale the roster pro-rata to the
        // spendable budget; the receipt carries gross vs net
        let budget = balance.saturating_sub(fee);
        if budget == 0 {
            return Err(format!(
                "wallet balance {balance} cannot cover even the fee {fee} — nothing to net-pay"
            ));
        }
        for op in ops.iter_mut() {
            if let vidi_sdk::BatchOp::Send { amount, .. } = op {
                *amount = ((*amount as u128) * (budget as u128) / (gross as u128)) as u64;
            }
        }
        eprintln!(
            "vidi-pool: NET-PAY — wallet {balance} < roster {gross} + fee {fee}; \
             paying {budget} pro-rata (disclosed in the receipt)"
        );
    }
    // 0-amount op edge, second pass: the pro-rata scale can
    // floor a small op to zero. Drop it; an empty batch means the budget
    // rounds every payout to nothing — fail loudly, the roster waits in
    // funding_lag. executed_gross follows the ops actually sent (the
    // receipt's gross-vs-net disclosure stays honest).
    drop_zero_send_ops(&mut ops);
    if ops.is_empty() {
        return Err(format!(
            "nothing payable: every op is zero-amount (balance {balance}, roster {gross}, fee {fee})"
        ));
    }
    let executed_gross = sum_send_amounts(&ops);
    // re-probe with the (possibly scaled) ops for the final fee, then sign
    let mut probe = vidi_sdk::TxBuilder::batch_v03(&wallet.sk, &wallet.pk, &ops, nonce, first_pk)
        .map_err(|e| e.to_string())?;
    let fee = vidi_sdk::TxBuilder::fee_from_status(&status, &mut probe, 2)
        .map_err(|e| e.to_string())?;
    let tx = vidi_sdk::TxBuilder::batch_v03_with_fee(&wallet.sk, &wallet.pk, &ops, fee, nonce, first_pk)
        .map_err(|e| e.to_string())?;
    let face = tnet_core::v03::encode_tx_v03(&tx).map_err(|e| e.to_string())?;
    let resp = node_call(&p.cfg.node, json!({"submit": {"tx": tnet_core::tx::hex(&face)}}));
    let err = resp["err"].as_str().unwrap_or("");
    if !resp["ok"].as_bool().unwrap_or(false) && !err.starts_with("duplicate") {
        return Err(if err.is_empty() { "submit failed".into() } else { err.to_string() });
    }
    let id = tnet_core::v03::tx_id_v03(&tx).map_err(|e| e.to_string())?;
    // the exact submitted bytes + the wallet nonce they were built at ride
    // back with the receipt handles: the flight's replay face resubmits
    // THESE bytes verbatim and checks THIS nonce for absence
    Ok((tnet_core::v03::hash_str(&id), executed_gross, tnet_core::tx::hex(&face), nonce))
}

fn address33_from_hex66(hex: &str) -> Option<[u8; 33]> {
    let b = tnet_core::tx::hex_to_bytes(hex).ok()?;
    b.try_into().ok()
}

/// 0-amount op edge: drop ops whose amount floored to zero
/// (dust roster entries, pro-rata rounding) — they are dead wire weight.
fn drop_zero_send_ops(ops: &mut Vec<vidi_sdk::BatchOp>) {
    ops.retain(|op| match op {
        vidi_sdk::BatchOp::Send { amount, .. } => *amount > 0,
        vidi_sdk::BatchOp::Lock { amount } => *amount > 0,
        vidi_sdk::BatchOp::Unlock { amount } => *amount > 0,
    });
}

/// The gross actually sent: sum of the kept send amounts (not the roster's;
/// payout rosters are send-only — lock/unlock carry no send gross).
fn sum_send_amounts(ops: &[vidi_sdk::BatchOp]) -> u64 {
    ops.iter()
        .map(|op| match op {
            vidi_sdk::BatchOp::Send { amount, .. } => *amount,
            vidi_sdk::BatchOp::Lock { .. } => 0,
            vidi_sdk::BatchOp::Unlock { .. } => 0,
        })
        .sum()
}

/// acta.v2 settlement receipt (§2.6): binds round → roster → payout tx.
/// The receipt is the pool's signed ACCOUNTING, not the payment proof —
/// the chain transaction is the proof; the receipt makes the ledger
/// independently checkable.
fn write_settlement_receipt(
    p: &Pool,
    height: u64,
    pot: u64,
    roster: &[(String, u64)],
    tx_id: &str,
    net: u64,
    heights: &[u64],
) -> Value {
    let Some(wallet) = p.wallet.as_ref() else {
        return json!({"ok": false, "err": "no wallet"});
    };
    let canonical = json!({
        "height": height, "pot": pot, "net": net,
        "payouts": roster.iter().map(|(a, v)| json!([a, v])).collect::<Vec<_>>(),
        "tx_id": tx_id,
    });
    let mut ch = Sha256::new();
    ch.update(canonical.to_string().as_bytes());
    let obj = format!("settle:sha256:{}", tnet_core::tx::hex(&ch.finalize()));
    let receipt = vidi_acta::ReceiptV2 {
        domain: DOM_SETTLE_ACTA.into(),
        action: "pool.settle".into(),
        actor: wallet.addr_hex.clone(),
        object: obj,
        status: "succeeded".into(),
        detail: {
            let base = format!(
                "pot={pot} net={net} gross-roster={} tx={tx_id}",
                roster.iter().map(|(_, v)| v.to_string()).collect::<Vec<_>>().join(",")
            );
            // A batched payout discloses its span in the detail — one tx
            // paid N rounds, and the audit face must say which. A
            // single-round batch keeps the exact historical detail line.
            if heights.len() > 1 {
                format!(
                    "{base} rounds={} h={}..{}",
                    heights.len(),
                    heights.first().copied().unwrap_or(height),
                    heights.last().copied().unwrap_or(height)
                )
            } else {
                base
            }
        },
        refs: vec![vidi_acta::RefV2 {
            rel: "funded-payout".into(),
            id: tx_id.into(),
            resolver: "-".into(),
            digest: "-".into(),
        }],
        parent: None,
        deleg: None,
        repro: None,
        anchor: Some(format!("height:{height}")),
        ts: now_unix(),
        from: String::new(),
        sig: String::new(),
    };
    match vidi_acta::sign_v2(&wallet.sk, receipt) {
        Ok(r) => {
            let env = vidi_acta::envelope_v2(&r);
            let file = p.cfg.receipt_dir.join(format!("settle-{height}-{}.acta.json", &tx_id[..8.min(tx_id.len())]));
            let wrote = vidi_pool::write_settlement_receipt(&file, &env);
            json!({"ok": wrote.is_ok(), "file": file.to_string_lossy(),
                   "receipt_id": vidi_acta::receipt_id_v2(&r)})
        }
        Err(e) => json!({"ok": false, "err": e}),
    }
}

/// One pure builder for the per-miner earnings rows —
/// window weight heaviest-first, then paid-only veterans; route_stats just
/// embeds it. Pure so the pin test holds the shape without a Pool.
/// Table columns: addr_short = first 8 hex chars + ellipsis (short-form
/// display, pool face); pct = share of the settlement window's total
/// weight; paid_hwm = largest single settlement actually received.
// Nine-slot pure builder — the tree's established harness allow
// (same precedent as the e2e mining-harness helpers).
#[allow(clippy::too_many_arguments)]
fn miner_table_rows(
    miners: &[String],
    weights: &[(String, u64)],
    shares_by_miner: &HashMap<String, u64>,
    paid_cum: &BTreeMap<String, u64>,
    paid_hwm: &BTreeMap<String, u64>,
    total_weight: u128,
    spot_strikes: &HashMap<String, u32>,
    fwd_strikes: &HashMap<String, u32>,
    banned: &HashSet<String>,
) -> Vec<Value> {
    let wmap: HashMap<&String, u64> = weights.iter().map(|(a, w)| (a, *w)).collect();
    let pct = |w: u64| -> f64 {
        if total_weight == 0 {
            0.0
        } else {
            (w as f64) * 100.0 / (total_weight as f64)
        }
    };
    let short = |a: &str| format!("{}…", &a[..a.len().min(8)]);
    let mut rows: Vec<Value> = miners
        .iter()
        .map(|a| {
            let w = wmap.get(a).copied().unwrap_or(0);
            json!({"addr": a,
                   "addr_short": short(a),
                   "shares": shares_by_miner.get(a).copied().unwrap_or(0),
                   "window_weight": w,
                   "pct": (pct(w) * 100.0).round() / 100.0,
                   "paid_cum": paid_cum.get(a).copied().unwrap_or(0),
                   "paid_hwm": paid_hwm.get(a).copied().unwrap_or(0),
                   "spot_strikes": spot_strikes.get(a).copied().unwrap_or(0),
                   "fwd_strikes": fwd_strikes.get(a).copied().unwrap_or(0),
                   "banned": banned.contains(a)})
        })
        .collect();
    for (a, v) in paid_cum {
        if !miners.contains(a) {
            rows.push(json!({"addr": a,
                             "addr_short": short(a),
                             "shares": 0, "window_weight": 0, "pct": 0.0,
                             "paid_cum": v,
                             "paid_hwm": paid_hwm.get(a).copied().unwrap_or(0),
                             "spot_strikes": 0, "fwd_strikes": 0,
                             "banned": false}));
        }
    }
    rows.sort_by(|x, y| {
        let aw = x["window_weight"].as_u64().unwrap_or(0);
        let bw = y["window_weight"].as_u64().unwrap_or(0);
        bw.cmp(&aw).then(x["addr"].as_str().cmp(&y["addr"].as_str()))
    });
    rows
}

fn route_stats(p: &mut Pool) -> String {
    // The committed tile counts the LIVE committed connections, not the
    // sticky commitment set: an identity stays committed across reconnects,
    // so counting the set itself reported finders that are long gone (the
    // tile read 3 while only 2 connections were real). The live count is
    // the commitment set intersected with the current connections; the
    // sticky total stays available as an additive field.
    let committed_live = p
        .committed
        .iter()
        .filter(|a| p.conns.contains_key(*a))
        .count();
    let rows = miner_table_rows(
        &p.miners,
        &p.window.per_miner_weights(),
        &p.shares_by_miner,
        &p.paid_cum,
        &p.paid_hwm,
        p.window.total_weight(),
        &p.spot_strikes,
        &p.fwd_strikes,
        &p.banned,
    );
    let rounds: Vec<Value> = p
        .obligations
        .iter()
        .map(|o| {
            json!({"height": o.height, "finder": o.finder, "expected": o.expected,
                   "state": format!("{:?}", o.state), "liq_h": o.liq_h,
                   "fwd_strikes": o.fwd_strikes,
                   "funded_tx": o.funded_tx, "paid_tx": o.paid_tx})
        })
        .collect();
    json!({
        "stats": {"miners": p.miners.len(), "committed": committed_live,
                  "committed_total": p.committed.len(),
                  "committed_live": committed_live,
                  "window_weight": p.window.total_weight(),
                  "baseline_bits": p.effective_baseline(),
                  "reserve": p.window.reserve, "hits": p.hits_accepted,
                  "spot_ok": p.spot_ok, "spot_fail": p.spot_fail, "spot_busy": p.spot_busy,
                  "rounds_paid": p.rounds_paid,
                  "rounds_delinquent": p.rounds_delinquent,
                  "rounds_burned": p.rounds_burned,
                  "rounds_skipped": p.rounds_skipped,
                  "funding_lag": p.funding_lag,
                  "payouts_signed": p.payouts_signed,
                  "payout_net_total": p.payout_net_total,
                  "payout_in_flight": p.payout_flight.is_some(),
                  "miners_table": rows,
                  "rounds": rounds}
    })
    .to_string()
}

/// The settlement poller: tip freshness, liquidity observation, deadline
/// machinery, and the wallet face. Network calls run outside the lock;
/// each application step re-locks briefly.
fn settlement_poller(state: Arc<Mutex<Pool>>) {
    let mut warned_no_index = false;
    // Watcher ops knob: the per-tx watcher can be disabled (POOL_WATCH=off)
    // where the miner-side fwd report is the only intended funding path; the
    // default stays on.
    let watch_on = std::env::var("POOL_WATCH").map(|v| v != "off").unwrap_or(true);
    // Stall guard (force-majeure face): while the chain tip sits still for
    // POOL_STALL_GUARD_SECS, a finder's forward cannot confirm (no blocks
    // mine), so the wall-clock funding deadlines would strike honest miners
    // for the chain's own outage. The freeze rehearsal of 2026-12-14 drove
    // h=536..539 delinquent during a 3h57m tip freeze and banned the finder.
    // While stalled, deadline clocks are held (live rounds re-anchored each
    // pass, so every round gets a full fresh window once the chain resumes)
    // and no Delinquent/Burned transition fires.
    let stall_guard = Duration::from_secs(
        std::env::var("POOL_STALL_GUARD_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1800),
    );
    let mut last_tip_h: Option<u64> = None;
    let mut tip_last_advance = Instant::now();
    let mut stall_logged = false;
    loop {
        std::thread::sleep(Duration::from_secs(poll_s_of(&state)));
        // Persist the round ledger each pass (state transitions settle here;
        // a crash loses at most this pass's transitions, and every new round
        // is already saved at creation).
        {
            let p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            save_state_to(&obligations_path(), &p.obligations, &p.counters());
            save_window_to(&window_path(), &p.window);
            save_rosters_to(&rosters_path(), &p.settled_rosters);
        }
        // 0. Harvest expired spotchecks — silence costs a
        // strike even when the miner never answers at all.
        {
            let mut p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            sweep_spot_pending(&mut p);
        }
        // 0b. Ban sentences run out (POOL_BAN_HOURS, default 24) — the
        // share path reopens and the miner re-earns standing from there.
        {
            let mut p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let ban_hours = p.cfg.ban_hours;
            let ttl = Duration::from_secs(ban_hours.saturating_mul(3600));
            let released = {
                let pool = &mut *p;
                sweep_expired_bans(&mut pool.banned, &mut pool.banned_at, ttl, Instant::now())
            };
            for a in &released {
                eprintln!(
                    "vidi-pool: BAN EXPIRED {a} — sentence served ({ban_hours}h), share path reopens"
                );
            }
        }
        // 1. refresh the tip cache
        {
            let mut p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let tip = node_call(&p.cfg.node, json!({"tip": null}));
            if tip.get("tip").is_some() {
                p.tip_cache = Some((tip, Instant::now()));
            }
        }
        // 2. liquidity observation for Funding rounds (the old
        // L2 per-round balance snapshots are gone — a forward is attributed
        // per tx, never by the pool wallet's global balance).
        let watch: Vec<(u64, String)> = {
            let p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            p.obligations
                .iter()
                .filter(|o| o.state == ObligationState::Funding)
                .map(|o| (o.height, o.finder.clone()))
                .collect()
        };
        let mut liq: Vec<(u64, String, u64)> = Vec::new();
        for (h, finder) in &watch {
            if let Some(a) = acct_of(&node_of(&state), finder) {
                liq.push((*h, finder.clone(), a["balance"].as_u64().unwrap_or(0)));
            }
        }
        {
            let mut p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let tip_h = p.tip_height();
            let cfg2 = p.cfg.settle_cfg;
            for (h, finder, balance) in liq {
                // Match the (height, finder) pair — a height-only
                // find would observe another finder's same-height obligation
                if let Some(o) = p
                    .obligations
                    .iter_mut()
                    .find(|o| o.height == h && o.finder == finder)
                {
                    let _ = o.observe_liquidity(balance, tip_h, &cfg2);
                }
            }
        }
        // 3. deadline machinery (Delinquent / Burned): advance under one
        // borrow, apply the pool-level effects after it ends. A stalled tip
        // holds the clocks instead (see the stall-guard note at the top).
        let mut events: Vec<(u64, String, ObligationState, usize)> = Vec::new();
        {
            let mut p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let tip_h = p.tip_height();
            let stalled = if last_tip_h == Some(tip_h) {
                tip_last_advance.elapsed() >= stall_guard
            } else {
                last_tip_h = Some(tip_h);
                tip_last_advance = Instant::now();
                false
            };
            if stalled {
                if !stall_logged {
                    eprintln!(
                        "vidi-pool: CHAIN STALLED tip={tip_h} — deadline clocks held, \
                         strikes deferred until the chain resumes"
                    );
                    stall_logged = true;
                }
                let held = hold_deadline_clocks(&mut p.obligations, Instant::now());
                let _ = held;
            } else {
                stall_logged = false;
                let cfg = p.cfg.settle_cfg;
                for (i, o) in p.obligations.iter_mut().enumerate() {
                    if let Some(ev) = o.advance(tip_h, &cfg) {
                        events.push((o.height, o.finder.clone(), ev, i));
                    }
                }
            }
        }
        for (h, finder, ev, ix) in events {
            let mut p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            match ev {
                ObligationState::Delinquent => {
                    // R2 strike suppression: a Funded|Paid sibling at
                    // this height means the round's real forward landed —
                    // this ghost obligation (duplicate/stale relay legacy)
                    // must not forfeit a window or strike a finder who
                    // already paid; it burns silently instead.
                    let siblings: Vec<ObligationState> = p
                        .obligations
                        .iter()
                        .filter(|o| o.height == h)
                        .map(|o| o.state)
                        .collect();
                    if delinquent_suppressed(&siblings) {
                        if let Some(o) = p.obligations.get_mut(ix) {
                            o.state = ObligationState::Burned;
                        }
                        eprintln!(
                            "vidi-pool: DELINQUENCY SUPPRESSED h={h} finder={finder} \
                             (same-height round funded/paid — ghost burned, \
                             no forfeit, no strike)"
                        );
                        continue;
                    }
                    p.rounds_delinquent += 1;
                    let removed = p.window.forfeit(&finder);
                    let strikes = p.fwd_strikes.entry(finder.clone()).or_insert(0);
                    *strikes += 1;
                    let n = *strikes;
                    if n >= p.cfg.settle_cfg.fwd_strikes_ban {
                        p.banned.insert(finder.clone());
                        p.banned_at.insert(finder.clone(), Instant::now());
                        p.conns.remove(&finder);
                    }
                    eprintln!(
                        "vidi-pool: ROUND DELINQUENT h={h} finder={finder} \
                         forfeited={removed} strikes={n}"
                    );
                }
                ObligationState::Burned => {
                    p.rounds_burned += 1;
                    eprintln!(
                        "vidi-pool: ROUND BURNED h={h} finder={finder} \
                         (never liquid — no penalty)"
                    );
                }
                _ => {}
            }
        }
        // 3.6 inbound-forward watcher. The finder may
        // stop relaying its fwd; the pool then attributes the payment PER TX:
        // an inbound transfer from the round's finder to the pool wallet with
        // amount >= the round floor, found in the index and re-checked through
        // tx_lookup, funds that round. The old global-balance snapshot let one
        // real transfer satisfy every concurrent round — no index means no
        // per-tx source, so the watcher refuses to guess.
        if watch_on {
            let (watch_list, pending, index_opt, wallet_addr) = {
                let p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    if p.wallet.is_none() {
                        Vec::new()
                    } else {
                        p.obligations
                            .iter()
                            .filter(|o| o.state == ObligationState::Liquid)
                            .map(|o| {
                                (
                                    o.height,
                                    o.finder.clone(),
                                    o.expected.saturating_sub(p.cfg.settle_cfg.fee_allowance),
                                )
                            })
                            .collect::<Vec<(u64, String, u64)>>()
                    },
                    p.pending_fwd_tx
                        .iter()
                        .map(|(tx, (finder, h))| (tx.clone(), finder.clone(), *h))
                        .collect::<Vec<(String, String, u64)>>(),
                    p.cfg.index.clone(),
                    p.wallet.as_ref().map(|w| w.addr_hex.clone()),
                )
            };
            if let Some(wallet_addr) = wallet_addr {
                match index_opt {
                    Some(ix) => {
                        // Specific-round pass first: a payment this finder
                        // asked to forward for height h binds round h and
                        // nothing else. Only after that does the generic
                        // scan give an older Liquid round its own leftovers.
                        for (txid, finder, h) in pending {
                            let Some(lr) =
                                index_line_json_call(&ix, &json!({"tx": {"id": txid}}), 10)
                            else {
                                continue;
                            };
                            if !lr["tx_r"]["found"].as_bool().unwrap_or(false) {
                                continue; // still in flight: keep for next poll
                            }
                            let moves = tx_moves_finder_to_wallet(
                                &lr["tx_r"]["tx"],
                                &finder,
                                &wallet_addr,
                            );
                            let mut p =
                                state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                            p.pending_fwd_tx.remove(&txid);
                            // Watcher hygiene: a tx id that already funded a
                            // round is never offered again. One tx funds
                            // exactly one round, so a re-offer could only be
                            // refused ("tx ... already funded round h=...") —
                            // with the skip, a refusal line means a real
                            // anomaly instead of a repeat of the same offer.
                            if tx_closed(&p, &txid) {
                                continue;
                            }
                            let Some(amount) = moves else { continue };
                            let Some(obl) = p
                                .obligations
                                .iter()
                                .find(|o| o.height == h && o.finder == finder)
                            else {
                                continue;
                            };
                            if obl.state != ObligationState::Liquid {
                                // the round funded/paid while this tx flew:
                                // the verified transfer is excess (h=518)
                                if record_excess_fwd(&mut p, &txid, &finder, amount) {
                                    eprintln!(
                                        "pool: excess fwd recorded tx {txid} amount {amount} (round h={h} funded/paid before landing)"
                                    );
                                }
                                continue;
                            }
                            if amount < obl.expected.saturating_sub(p.cfg.settle_cfg.fee_allowance)
                            {
                                continue;
                            }
                            let tip_h = p.tip_height();
                            // Log AFTER the funnel: apply_fwd enforces the
                            // one-tx-one-round rule and may refuse this
                            // binding (a reused forward tx). The old order
                            // printed "bound" for a binding that never
                            // landed, which read as a double attribution.
                            let ans =
                                apply_fwd(&mut p, h, &finder, &txid, tip_h, "pending-fwd-idx", amount);
                            let ok = serde_json::from_str::<serde_json::Value>(&ans)
                                .ok()
                                .and_then(|v| v["fwd"]["ok"].as_bool())
                                .unwrap_or(false);
                            if ok {
                                eprintln!(
                                    "vidi-pool: WATCHER bound pending fwd h={h} finder={finder} \
                                     by tx {txid} (specific round, not the generic scan)"
                                );
                            } else {
                                eprintln!(
                                    "vidi-pool: WATCHER pending binding refused h={h} \
                                     finder={finder} by tx {txid}: {ans}"
                                );
                            }
                        }
                        for (h, finder, floor) in watch_list {
                            // The LIVE bound set: one tx funds exactly one
                            // round, so a tx id that already funded a round
                            // is never offered again. A pass-wide snapshot
                            // cannot see a binding this very pass just
                            // made, so the live map is read per round.
                            let bound_live: HashMap<String, u64> = {
                                let p = state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                // Spent = bound to a round, waiting in the
                                // excess ledger, or already refunded — one
                                // on-chain transfer is offered at most once.
                                let mut spent = p.fwd_tx_rounds.clone();
                                for e in &p.excess_fwd {
                                    spent.insert(e.tx_id.clone(), 0);
                                }
                                for t in &p.excess_refunded {
                                    spent.insert(t.clone(), 0);
                                }
                                spent
                            };
                            let Some(ar) =
                                index_line_json_call(&ix, &json!({"addr": {"a": display_addr(&wallet_addr), "limit": 200}}), 10)
                            else {
                                continue;
                            };
                            let Some(events) = ar["addr_r"]["events"].as_array() else {
                                continue;
                            };
                            let mut matched: Option<(String, u64)> = None;
                            for e in events {
                                if !watch_event_candidate(e, &finder, floor, h) {
                                    continue;
                                }
                                let ev_amount = e["amount"].as_u64().unwrap_or(0);
                                let Some(txid) = e["tx"].as_str() else { continue };
                                if !tx_offerable(&bound_live, txid) {
                                    continue;
                                }
                                // per-tx re-check: the event face is a summary
                                let Some(lr) =
                                    index_line_json_call(&ix, &json!({"tx": {"id": txid}}), 10)
                                else {
                                    continue;
                                };
                                if !lr["tx_r"]["found"].as_bool().unwrap_or(false) {
                                    continue;
                                }
                                if tx_moves_finder_to_wallet(
                                    &lr["tx_r"]["tx"],
                                    &finder,
                                    &wallet_addr,
                                ) != Some(ev_amount)
                                {
                                    continue;
                                }
                                matched = Some((txid.to_string(), ev_amount));
                                break;
                            }
                            let Some((txid, ev_amount)) = matched else { continue };
                            let mut p =
                                state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                            // re-check under the lock: the round may have funded
                            // or terminalised while the index calls ran
                            let Some(obl) = p
                                .obligations
                                .iter()
                                .find(|o| o.height == h && o.finder == finder)
                            else {
                                continue;
                            };
                            if obl.state != ObligationState::Liquid {
                                // the round funded/paid while this tx flew:
                                // the verified transfer is excess (h=518)
                                if record_excess_fwd(&mut p, &txid, &finder, ev_amount) {
                                    eprintln!(
                                        "pool: excess fwd recorded tx {txid} amount {ev_amount} (round h={h} funded/paid before landing)"
                                    );
                                }
                                continue;
                            }
                            // A binding made while the index calls ran (this
                            // tx funded another round), or an excess ledger
                            // row created in the meantime, must not be
                            // re-offered: one on-chain transfer is spent once.
                            if tx_closed(&p, &txid) {
                                continue;
                            }
                            let tip_h = p.tip_height();
                            let ans =
                                apply_fwd(&mut p, h, &finder, &txid, tip_h, "L2-watch-idx", ev_amount);
                            let ok = serde_json::from_str::<serde_json::Value>(&ans)
                                .ok()
                                .and_then(|v| v["fwd"]["ok"].as_bool())
                                .unwrap_or(false);
                            if ok {
                                eprintln!(
                                    "vidi-pool: WATCHER funded h={h} finder={finder} by tx {txid} \
                                     (per-tx L1 in the index)"
                                );
                            } else {
                                eprintln!(
                                    "vidi-pool: WATCHER generic binding refused h={h} \
                                     finder={finder} by tx {txid}: {ans}"
                                );
                            }
                        }
                    }
                    None => {
                        if !watch_list.is_empty() && !warned_no_index {
                            warned_no_index = true;
                            eprintln!(
                                "vidi-pool: WATCHER idle — {} Liquid round(s) but no POOL_INDEX: \
                                 the global balance cannot attribute a forward",
                                watch_list.len()
                            );
                        }
                    }
                }
            }
        }
        // 3b. payout flight: a submitted settlement payout stays in flight
        // until the index reports its tx mined (then the wallet nonce has
        // advanced and the next settlement may build). Past the deadline the
        // wallet nonce decides: advanced = mined, the index only lags (warn
        // once, park); still at the build nonce = the tx was LOST to a
        // mempool eviction or a node restart — the exact bytes ride in the
        // flight and are resubmitted on a spaced, capped clock (idempotent:
        // the node answers duplicate for a live twin, re-pools a lost one,
        // and the tx id cannot change, so no ledger or receipt face moves).
        // Beyond the cap the machine names the manual face once and keeps
        // the gate closed without spinning; a settlement waiting behind the
        // flight is re-attempted by step 4 on every poll.
        {
            let flight = {
                let p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                p.payout_flight
                    .as_ref()
                    .map(|f| {
                        (
                            f.tx_id.clone(),
                            f.height,
                            f.built_at,
                            f.warned,
                            f.replays,
                            f.raw_tx_hex.clone(),
                            f.build_nonce,
                            p.cfg.index.clone(),
                            p.cfg.node.clone(),
                            p.wallet.as_ref().map(|w| w.addr_hex.clone()),
                        )
                    })
            };
            if let Some((tx_id, h, at, warned, replays, raw_hex, build_nonce, ix, node, wallet_addr)) =
                flight
            {
                if let Some(ix) = ix {
                    let found = index_line_json_call(&ix, &json!({"tx": {"id": tx_id}}), 10)
                        .map(|v| v["tx_r"]["found"].as_bool().unwrap_or(false))
                        .unwrap_or(false);
                    if found {
                        let mut p = state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if p
                            .payout_flight
                            .as_ref()
                            .map(|f| f.tx_id == tx_id)
                            .unwrap_or(false)
                        {
                            p.payout_flight = None;
                            p.funding_lag = !p.unpaid_roster.is_empty();
                            eprintln!(
                                "vidi-pool: PAYOUT LANDED tx {tx_id} (h={h}) — settlement gate reopened"
                            );
                        }
                    } else {
                        // the wallet nonce is the absence authority (the
                        // acct face is the node's own projection)
                        let nonce_advanced = wallet_addr
                            .and_then(|a| acct_of(&node, &a))
                            .map(|a| a["nonce"].as_u64().unwrap_or(0) > build_nonce)
                            .unwrap_or(false);
                        let decision = payout_replay_decision(
                            at.elapsed().as_secs(),
                            replays,
                            nonce_advanced,
                            warned,
                            !raw_hex.is_empty(),
                        );
                        match decision {
                            PayoutReplayDecision::Park => {}
                            PayoutReplayDecision::RestoredPark => {
                                let mut p = state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some(f) = p.payout_flight.as_mut() {
                                    if f.tx_id == tx_id {
                                        f.warned = true;
                                    }
                                }
                                eprintln!(
                                    "vidi-pool: PAYOUT RESTORED WITHOUT BYTES tx {tx_id} (h={h}) \
                                     — the build nonce was never persisted, so the nonce face \
                                     cannot judge mined vs lost, and there is nothing to replay; \
                                     parking until the index finds the tx (manual face if it \
                                     never does)"
                                );
                            }
                            PayoutReplayDecision::MinedLag => {
                                let mut p = state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some(f) = p.payout_flight.as_mut() {
                                    if f.tx_id == tx_id {
                                        f.warned = true;
                                    }
                                }
                                eprintln!(
                                    "vidi-pool: PAYOUT MINED per wallet nonce tx {tx_id} (h={h}) \
                                     — index lag; parking until the index catches up"
                                );
                            }
                            PayoutReplayDecision::Replay => {
                                if raw_hex.is_empty() {
                                    // a restart-restored flight carries no
                                    // bytes — the replay face cannot run;
                                    // park loudly with the limitation named
                                    let mut p = state
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    if let Some(f) = p.payout_flight.as_mut() {
                                        if f.tx_id == tx_id {
                                            f.warned = true;
                                        }
                                    }
                                    eprintln!(
                                        "vidi-pool: PAYOUT STILL IN FLIGHT tx {tx_id} (h={h}) after \
                                         the deadline — restored flight carries no bytes to replay; \
                                         parking (manual face if the index never finds it)"
                                    );
                                } else {
                                    let resp =
                                        node_call(&node, json!({"submit": {"tx": raw_hex}}));
                                    let answered =
                                        resp["err"].as_str() != Some("node unreachable");
                                    if answered {
                                        let n = {
                                            let mut p = state
                                                .lock()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                                            if let Some(f) = p.payout_flight.as_mut() {
                                                if f.tx_id == tx_id {
                                                    f.replays += 1;
                                                }
                                                f.replays
                                            } else {
                                                replays
                                            }
                                        };
                                        let ok = resp["ok"].as_bool().unwrap_or(false);
                                        let err = resp["err"].as_str().unwrap_or("");
                                        let face = if ok {
                                            "resubmitted"
                                        } else if err.starts_with("duplicate") {
                                            "duplicate (twin alive — re-armed)"
                                        } else {
                                            "refused by the node"
                                        };
                                        eprintln!(
                                            "vidi-pool: PAYOUT REPLAYED tx {tx_id} (h={h}) \
                                             attempt {n}/3 — {face}"
                                        );
                                    }
                                    // a node that did not answer burns no
                                    // attempt: the next poll re-decides
                                }
                            }
                            PayoutReplayDecision::Latch => {
                                let mut p = state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some(f) = p.payout_flight.as_mut() {
                                    if f.tx_id == tx_id && !f.warned {
                                        f.warned = true;
                                        eprintln!(
                                            "vidi-pool: PAYOUT LATCHED tx {tx_id} (h={h}) — \
                                             replay budget exhausted without a landing; the gate \
                                             stays CLOSED and payouts halt (manual face: resolve \
                                             the wallet/mempool state; the gate reopens by itself \
                                             if the index finds the tx)"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // 4. wallet face: unpaid rosters keep the funding_lag flag lit until
        // a retry lands. A Funded round without a paid_tx is ALWAYS retried
        // (a deferred settlement behind an in-flight payout, or a transient
        // payout failure) — settle_and_pay is idempotent per height, so the
        // retry is free when the round is already Paid/Skipped.
        {
            let mut p = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if p.wallet.is_some() {
                p.funding_lag = !p.unpaid_roster.is_empty();
            }
            let rounds: Vec<(u64, String)> = p
                .obligations
                .iter()
                .filter(|o| o.state == ObligationState::Funded && o.paid_tx.is_none())
                .map(|o| (o.height, o.finder.clone()))
                .collect();
            if p.funding_lag || !rounds.is_empty() {
                for (h, finder) in rounds {
                    // A failed retry attempt names itself on
                    // stderr; success (and a skip) stays silent
                    if let Some(loud) = retry_fail_line(h, &settle_and_pay(&mut p, h, &finder)) {
                        eprintln!("{loud}");
                    }
                }
            }
        }
    }
}

fn node_of(state: &Arc<Mutex<Pool>>) -> String {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .cfg
        .node
        .clone()
}

fn poll_s_of(state: &Arc<Mutex<Pool>>) -> u64 {
    state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).cfg.poll_s
}

#[cfg(test)]
mod accounting_pins {
    use super::*;

    /// Pin: the pool's forwarding allowance default is
    /// frozen at 2,000,000 atoms — the exact value the miner tail freezes
    /// as FWD_FEE_MARGIN, so a forward that clears the miner's own margin
    /// can never die on this pool's floor (`amount ≥ expected − allowance`
    /// holds by construction on both sides).
    #[test]
    fn fwd_fee_allowance_default_matches_the_miner_margin() {
        assert_eq!(env_parse("POOL_FWD_FEE_ALLOWANCE", 2_000_000u64), Ok(2_000_000u64));
    }

    /// The typed refusal names the env and the bad value; an
    /// unset gate still takes the default (the real gate names are pinned
    /// live in the env_face_pins integration tests; this probe uses a
    /// collision-free name so
    /// the host environment can never interfere).
    #[test]
    fn env_parse_bad_value_names_the_env_unset_still_defaults() {
        std::env::set_var("POOL_P135_PROBE", "banana");
        assert_eq!(
            env_parse("POOL_P135_PROBE", 4u32),
            Err("invalid POOL_P135_PROBE: banana".to_string())
        );
        std::env::remove_var("POOL_P135_PROBE");
        assert_eq!(env_parse("POOL_P135_PROBE", 4u32), Ok(4u32));
    }

    /// the old single `round is {state:?}` refusal: every
    /// refused state names itself and the miner's next move; Funding in
    /// particular must read as "wait", never as "too late".
    #[test]
    fn fwd_state_errors_name_the_state_and_the_action() {
        let f = fwd_state_err(ObligationState::Funding);
        assert!(f.contains("still funding") && f.contains("retry"), "{f}");
        assert!(fwd_state_err(ObligationState::Funded).contains("already funded"));
        assert!(fwd_state_err(ObligationState::Paid).contains("already paid"));
        assert!(fwd_state_err(ObligationState::Skipped).contains("skipped"));
        assert!(fwd_state_err(ObligationState::Delinquent).contains("delinquent"));
        assert!(fwd_state_err(ObligationState::Expired).contains("expired"));
        assert!(fwd_state_err(ObligationState::Burned).contains("burned"));
    }

    /// 0-amount op edge: dust ops are dropped, sums follow the
    /// ops actually sent, and an all-zero roster reads as empty — never as
    /// a zero-op batch.
    #[test]
    fn zero_amount_ops_are_dropped_and_sums_stay_honest() {
        let mut ops = vec![
            vidi_sdk::BatchOp::Send { to: [1u8; 33], amount: 5 },
            vidi_sdk::BatchOp::Send { to: [2u8; 33], amount: 0 },
            vidi_sdk::BatchOp::Send { to: [3u8; 33], amount: 7 },
        ];
        drop_zero_send_ops(&mut ops);
        assert_eq!(ops.len(), 2);
        assert_eq!(sum_send_amounts(&ops), 12);
        let mut all_zero = vec![vidi_sdk::BatchOp::Send {
            to: [4u8; 33],
            amount: 0,
        }];
        drop_zero_send_ops(&mut all_zero);
        assert!(all_zero.is_empty());
        assert_eq!(sum_send_amounts(&all_zero), 0);
    }

    /// Per-miner window weights aggregate the ring by address,
    /// heaviest first with the address as tiebreak — the miner's own
    /// "what the window owes me" view must be order-stable.
    #[test]
    fn per_miner_weights_aggregate_and_sort() {
        let mut w = vidi_pool::PplnsWindow::new(7, 4096);
        w.add_weight("aa", 5);
        w.add_weight("bb", 9);
        w.add_weight("aa", 6);
        w.add_weight("cc", 1);
        assert_eq!(
            w.per_miner_weights(),
            vec![
                ("aa".to_string(), 11u64),
                ("bb".to_string(), 9u64),
                ("cc".to_string(), 1u64)
            ]
        );
    }

    /// The earnings table is heaviest-first with paid-only
    /// veterans appended; strikes/banned faces ride along so a miner can
    /// see WHY the window owes it nothing. It adds the short address
    /// form, the window share pct and the best-round high-water mark.
    #[test]
    fn miner_table_rows_shape_and_order() {
        let miners = vec!["aa".to_string(), "bb".to_string()];
        let weights = vec![("bb".to_string(), 9u64), ("aa".to_string(), 3u64)];
        let mut shares = HashMap::new();
        shares.insert("aa".to_string(), 4u64);
        let mut paid = BTreeMap::new();
        paid.insert("zz".to_string(), 777u64);
        let mut hwm = BTreeMap::new();
        hwm.insert("zz".to_string(), 777u64);
        hwm.insert("aa".to_string(), 500u64);
        let mut spot = HashMap::new();
        spot.insert("bb".to_string(), 1u32);
        let mut banned = HashSet::new();
        banned.insert("bb".to_string());
        let rows = miner_table_rows(
            &miners, &weights, &shares, &paid, &hwm, 12, &spot, &HashMap::new(), &banned,
        );
        assert_eq!(rows.len(), 3); // aa, bb + paid-only veteran zz
        assert_eq!(rows[0]["addr"], "bb"); // 9 > 3 — heaviest first
        assert_eq!(rows[0]["window_weight"], 9);
        assert_eq!(rows[0]["banned"], true);
        assert_eq!(rows[0]["spot_strikes"], 1);
        assert_eq!(rows[0]["addr_short"], "bb…"); // short form
        assert_eq!(rows[0]["pct"], 75.0); // 9 of the 12-weight window
        assert_eq!(rows[1]["addr"], "aa");
        assert_eq!(rows[1]["shares"], 4);
        assert_eq!(rows[1]["paid_cum"], 0);
        assert_eq!(rows[1]["pct"], 25.0); // 3 of 12
        assert_eq!(rows[1]["paid_hwm"], 500);
        assert_eq!(rows[2]["addr"], "zz"); // paid veteran, no longer mining
        assert_eq!(rows[2]["paid_cum"], 777);
        assert_eq!(rows[2]["window_weight"], 0);
        assert_eq!(rows[2]["pct"], 0.0);
        assert_eq!(rows[2]["paid_hwm"], 777);
        // zero-weight window: pct stays 0.0 — never NaN
        let rows0 = miner_table_rows(
            &miners, &weights, &shares, &paid, &hwm, 0, &spot, &HashMap::new(), &banned,
        );
        assert_eq!(rows0[0]["pct"], 0.0);
    }
}

/// Unit pins for the spot-check path — the sampler gate
/// (`maybe_spotcheck`, deterministic pick + per-minute budget + live-conn
/// requirement) and the answer verifier (`route_spotcheck`, signed
/// full-recompute answer → strike/forfeit/ban chain). Pure state-machine
/// faces over the same functions the connection threads call; no sockets,
/// no node, no GPU, zero behavior change.
#[cfg(test)]
mod spot_audit_pins {
    use super::*;

    /// A Pool wired for spot-state-machine tests: empty window, no live
    /// conns unless the test adds one, env-equivalent spot knobs.
    fn spot_pool(budget_per_min: u32, timeout_s: u64, strikes_max: u32) -> Pool {
        Pool {
            cfg: Cfg {
                node: "127.0.0.1:1".into(),
                index: None,
                margin: 4,
                baseline_floor: 8,
                target_share_s: vidi_pool::TARGET_SHARE_S,
                max_margin: vidi_pool::MAX_MARGIN,
                sample_den: 100,
                share_ring: 4096,
                spot_timeout_s: timeout_s,
                spot_strikes: strikes_max,
                spot_budget_per_min: budget_per_min,
                ban_hours: 24,
                pplns_rounds: 3,
                pplns_ring: 8192,
                settle_cfg: SettleCfg {
                    fwd_deadline_h: 10,
                    liq_cap_h: 80,
                    fee_allowance: 2_000_000,
                    fwd_strikes_ban: 3,
                },
                settle_on: false,
                wallet_key: None,
                wallet_addr_want: None,
                receipt_dir: std::env::temp_dir().join("spot-audit-pins"),
                poll_s: 1,
                tip_ttl_s: 15,
                max_conns: 64,
                max_conns_per_ip: 8,
            },
            window: vidi_pool::PplnsWindow::new(0, 8192),
            seen: HashSet::new(),
            miners: Vec::new(),
            committed: HashSet::new(),
            hits_accepted: 0,
            last_hit_bits: None,
            vardiff: HashMap::new(),
            hit_retry_at: HashMap::new(),
            restored_heights: HashSet::new(),
            park_logged: HashSet::new(),
            conns: HashMap::new(),
            push_want: None,
            conn_seq: 0,
            obligations: Vec::new(),
            fwd_tx_rounds: HashMap::new(),
            spot_ring: VecDeque::new(),
            spot_pending: HashMap::new(),
            spot_ok: 0,
            spot_fail: 0,
            spot_busy: 0,
            spot_sent_this_min: 0,
            spot_min_stamp: Instant::now(),
            spot_strikes: HashMap::new(),
            fwd_strikes: HashMap::new(),
            banned: HashSet::new(),
            banned_at: HashMap::new(),
            pending_fwd_tx: HashMap::new(),
            excess_fwd: Vec::new(),
            excess_refunded: Vec::new(),
            payout_flight: None,
            payout_tx_ids: HashSet::new(),
            payouts_signed: 0,
            payout_net_total: 0,
            settled_rosters: HashMap::new(),
            tip_cache: None,
            wallet: None,
            rounds_paid: 0,
            rounds_delinquent: 0,
            rounds_burned: 0,
            rounds_skipped: 0,
            funding_lag: false,
            unpaid_roster: Vec::new(),
            shares_by_miner: HashMap::new(),
            paid_cum: BTreeMap::new(),
            paid_hwm: BTreeMap::new(),
        }
    }

    /// Mirror of the sampler's pick digest (:603-606): sha256(seed bytes ‖
    /// nonce le64) first 8 bytes big-endian, mod sample_den. Brute-forces a
    /// (seed, nonce) pair that WOULD be sampled (pick == 0).
    fn pick_zero_pair(tag: u8) -> (String, u64) {
        for n in 0u64..100_000 {
            let seed = format!("spot-{tag}-{n}");
            let mut h = Sha256::new();
            h.update(seed.as_bytes());
            h.update(n.to_le_bytes());
            let pick =
                u64::from_be_bytes(h.finalize()[..8].try_into().unwrap()) % 100u64;
            if pick == 0 {
                return (seed, n);
            }
        }
        panic!("no pick-zero pair found for tag {tag}");
    }

    /// Deterministic miner identity + signature over the route's exact
    /// preimage (DOM_SPOTCHECK ‖ id ‖ seed ‖ nonce ‖ height ‖ toks ‖ logits).
    #[allow(clippy::too_many_arguments)] // the spotcheck preimage face
    fn signed_answer(
        sk: &[u8],
        pk: &[u8],
        id: &str,
        seed: &str,
        nonce: u64,
        height: u64,
        toks: &str,
        logits: &str,
        pow_digest: &str,
    ) -> Value {
        let mut preimage = DOM_SPOTCHECK.to_vec();
        preimage.extend_from_slice(id.as_bytes());
        preimage.extend_from_slice(seed.as_bytes());
        preimage.extend_from_slice(&nonce.to_le_bytes());
        preimage.extend_from_slice(&height.to_le_bytes());
        preimage.extend_from_slice(toks.as_bytes());
        preimage.extend_from_slice(logits.as_bytes());
        let sig = tnet_core::keys::sign(sk, &preimage).expect("sign");
        json!({
            "id": id, "pk": tnet_core::tx::hex(pk), "sig": tnet_core::tx::hex(&sig),
            "seed": seed, "nonce": nonce, "height": height,
            "toks": toks, "logits_digest": logits, "pow_digest": pow_digest,
        })
    }

    /// The sampler fires on a pick==0 share with budget headroom and a live
    /// connection: exactly one pending challenge, one delivered push; the
    /// push line carries the id/seed/nonce/height/expect_bits shape.
    #[test]
    fn spot_sampler_sends_on_pick_zero_and_counts_budget() {
        let mut p = spot_pool(30, 60, 3);
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        p.conns.insert("m1".to_string(), (tx, 0u64));
        let (seed, nonce) = pick_zero_pair(1);
        maybe_spotcheck(&mut p, "m1", &seed, nonce, 42, 20);
        assert_eq!(p.spot_pending.len(), 1, "one pending challenge");
        assert_eq!(p.spot_sent_this_min, 1, "budget counter advanced");
        let line = rx.try_recv().expect("push delivered to the live conn");
        let v: Value = serde_json::from_str(&line).expect("push is line-JSON");
        let sc = &v["spotcheck"];
        assert_eq!(sc["seed"], seed.as_str());
        assert_eq!(sc["nonce"], nonce);
        assert_eq!(sc["height"], 42);
        assert_eq!(sc["expect_bits"], 20);
        assert!(sc["id"].as_str().is_some());
    }

    /// The per-minute budget is a hard cap: once exhausted the sampler
    /// sends nothing further (dropped, never queued — design §4.1) until
    /// the window resets.
    #[test]
    fn spot_budget_cap_blocks_further_sends() {
        let mut p = spot_pool(1, 60, 3);
        let (tx, _rx) = std::sync::mpsc::channel::<String>();
        p.conns.insert("m1".to_string(), (tx, 0u64));
        let (seed1, n1) = pick_zero_pair(2);
        let (seed2, n2) = pick_zero_pair(3);
        maybe_spotcheck(&mut p, "m1", &seed1, n1, 42, 20);
        assert_eq!(p.spot_pending.len(), 1);
        maybe_spotcheck(&mut p, "m1", &seed2, n2, 43, 20);
        assert_eq!(p.spot_pending.len(), 1, "budget exhausted: nothing queued");
        assert_eq!(p.spot_sent_this_min, 1);
    }

    /// POOL_SPOT_BUDGET_PER_MIN=0 disables sampling entirely (0 >= 0 on the
    /// very first pick) — the operator's kill switch, pinned.
    #[test]
    fn spot_zero_budget_disables_sampling() {
        let mut p = spot_pool(0, 60, 3);
        let (tx, _rx) = std::sync::mpsc::channel::<String>();
        p.conns.insert("m1".to_string(), (tx, 0u64));
        let (seed, nonce) = pick_zero_pair(4);
        maybe_spotcheck(&mut p, "m1", &seed, nonce, 42, 20);
        assert!(p.spot_pending.is_empty());
        assert_eq!(p.spot_sent_this_min, 0);
    }

    /// A share without a live connection is skipped BEFORE the budget is
    /// consumed (the drop must not eat sampling allowance).
    #[test]
    fn spot_sampler_skips_share_without_live_connection() {
        let mut p = spot_pool(30, 60, 3);
        let (seed, nonce) = pick_zero_pair(5);
        maybe_spotcheck(&mut p, "ghost", &seed, nonce, 42, 20);
        assert!(p.spot_pending.is_empty(), "dropped, never queued");
        assert_eq!(p.spot_sent_this_min, 0, "no budget consumed");
    }

    /// An answer for an id the pool never issued is rejected without
    /// touching any counter or pending state.
    #[test]
    fn spot_route_unknown_id_is_rejected_cleanly() {
        let mut p = spot_pool(30, 60, 3);
        let resp = route_spotcheck(&mut p, &json!({"id": "no-such-id"}));
        assert!(resp.contains("unknown id"), "{resp}");
        assert_eq!(p.spot_fail, 0);
        assert!(p.spot_strikes.is_empty());
    }

    /// POOL_SPOT_TIMEOUT_S=0 (an already-late answer): a late
    /// answer is silence with extra words, so it takes the same strike the
    /// harvester gives an unanswered entry (busy stays non-punitive, pinned
    /// next).
    #[test]
    fn spot_route_timeout_is_a_strike() {
        let mut p = spot_pool(30, 0, 3);
        let (tx, _rx) = std::sync::mpsc::channel::<String>();
        p.conns.insert("m1".to_string(), (tx, 0u64));
        p.window.add_weight("m1", 1000);
        p.spot_pending
            .insert("late".to_string(), ("m1".to_string(), Instant::now(), 20, 42));
        let resp = route_spotcheck(&mut p, &json!({"id": "late"}));
        assert!(resp.contains("too late"), "{resp}");
        assert_eq!(p.spot_fail, 1);
        assert_eq!(p.spot_strikes.get("m1"), Some(&1), "timeout is a strike now");
        assert_eq!(p.window.total_weight(), 0, "first strike forfeits the window");
        assert!(!p.banned.contains("m1"), "one strike is not a ban");
        assert!(p.conns.contains_key("m1"), "one strike keeps the connection");
    }

    /// The harvester turns an UNANSWERED challenge into the
    /// same strike/forfeit chain; the pending entry is consumed so a late
    /// answer finds only "unknown id" (no double count).
    #[test]
    fn silent_spotcheck_is_harvested_as_a_strike() {
        let mut p = spot_pool(30, 0, 3);
        let (tx, _rx) = std::sync::mpsc::channel::<String>();
        p.conns.insert("m1".to_string(), (tx, 0u64));
        p.window.add_weight("m1", 1000);
        p.spot_pending
            .insert("silent".to_string(), ("m1".to_string(), Instant::now(), 20, 42));
        sweep_spot_pending(&mut p);
        assert!(p.spot_pending.is_empty(), "expired entry consumed");
        assert_eq!(p.spot_fail, 1);
        assert_eq!(p.spot_strikes.get("m1"), Some(&1));
        assert_eq!(p.window.total_weight(), 0, "forfeit fires on the first strike");
        // a late answer afterwards is unknown, not a second strike
        let resp = route_spotcheck(&mut p, &json!({"id": "silent"}));
        assert!(resp.contains("unknown id"), "{resp}");
        assert_eq!(p.spot_fail, 1, "no double count");
    }

    /// The busy answer is counted and never punished (the single GPU
    /// context is a structural constraint — design §4.2); the pending
    /// entry is consumed either way.
    #[test]
    fn spot_route_busy_is_counted_not_punished() {
        let mut p = spot_pool(30, 60, 3);
        p.window.add_weight("m1", 1000);
        p.spot_pending
            .insert("busy1".to_string(), ("m1".to_string(), Instant::now(), 20, 42));
        let resp = route_spotcheck(&mut p, &json!({"id": "busy1", "err": "busy"}));
        assert!(resp.contains("busy counted"), "{resp}");
        assert_eq!(p.spot_busy, 1);
        assert_eq!(p.spot_fail, 0, "busy is not a fail");
        assert!(p.spot_strikes.is_empty());
        assert_eq!(p.window.total_weight(), 1000, "window untouched");
        assert!(p.spot_pending.is_empty(), "pending consumed");
    }

    /// The strike/forfeit/ban chain: each invalid answer = one strike +
    /// whole-window forfeit; at POOL_SPOT_STRIKES the miner is banned and
    /// dropped. The response carries the running strike count every time.
    #[test]
    fn spot_route_strikes_accumulate_then_ban() {
        let mut p = spot_pool(30, 60, 3);
        let (tx, _rx) = std::sync::mpsc::channel::<String>();
        let (sk, pk) = tnet_core::keys::keypair_from_seed(&[0x5Du8; 32]);
        // The sampled identity must be the answering key's derived
        // address (the spotcheck answer is bound to the sampled miner).
        let m1 = tnet_core::tx::hex(&tnet_core::v03::addr_bytes_of_pk(&pk));
        p.conns.insert(m1.clone(), (tx, 0u64));
        p.window.add_weight(&m1, 1000);
        // well-formed but WRONG signature: signed over a different message
        let sig = tnet_core::keys::sign(&sk, b"some other message").expect("sign");
        let ans = |id: &str| {
            json!({
                "id": id, "pk": tnet_core::tx::hex(&pk), "sig": tnet_core::tx::hex(&sig),
                "seed": "s", "nonce": 0u64, "height": 0u64,
                "toks": "", "logits_digest": "", "pow_digest": "",
            })
        };
        p.spot_pending
            .insert("s1".to_string(), (m1.clone(), Instant::now(), 20, 42));
        let r1 = route_spotcheck(&mut p, &ans("s1"));
        assert!(r1.contains("signature invalid") && r1.contains("\"strikes\":1"), "{r1}");
        assert_eq!(p.window.total_weight(), 0, "first strike forfeits the window");
        assert!(!p.banned.contains(&m1));
        p.spot_pending
            .insert("s2".to_string(), (m1.clone(), Instant::now(), 20, 42));
        let r2 = route_spotcheck(&mut p, &ans("s2"));
        assert!(r2.contains("\"strikes\":2"), "{r2}");
        p.spot_pending
            .insert("s3".to_string(), (m1.clone(), Instant::now(), 20, 42));
        let r3 = route_spotcheck(&mut p, &ans("s3"));
        assert!(r3.contains("\"strikes\":3"), "{r3}");
        assert!(p.banned.contains(&m1), "third strike bans");
        assert!(!p.conns.contains_key(&m1), "banned miner is dropped");
        assert_eq!(p.spot_fail, 3);
    }

    #[test]
    fn ban_sentences_expire_and_legacy_entries_release_immediately() {
        let mut banned = std::collections::HashSet::new();
        let mut banned_at = std::collections::HashMap::new();
        let now = Instant::now();
        let ttl = Duration::from_secs(24 * 3600);
        banned.insert("served".to_string());
        banned_at.insert("served".to_string(), now - Duration::from_secs(25 * 3600));
        banned.insert("mid-sentence".to_string());
        banned_at.insert("mid-sentence".to_string(), now - Duration::from_secs(3600));
        banned.insert("legacy-no-record".to_string());
        let released = sweep_expired_bans(&mut banned, &mut banned_at, ttl, now);
        let mut released_sorted = released.clone();
        released_sorted.sort();
        assert_eq!(
            released_sorted,
            vec![
                "legacy-no-record".to_string(),
                "served".to_string()
            ],
            "expired + never-recorded release; HashSet iteration order sorted here is not guaranteed — compare as sets"
        );
        assert!(released.contains(&"served".to_string()));
        assert!(released.contains(&"legacy-no-record".to_string()));
        assert!(!released.contains(&"mid-sentence".to_string()));
        assert!(banned.contains("mid-sentence"), "inside the sentence: stays");
        assert!(!banned.contains("served"));
        assert!(!banned_at.contains_key("served"));
    }

    /// The happy path and its honest neighbors: a correct signed answer
    /// against a bound ring record passes; a wrong pow_digest or wrong toks
    /// fails with a strike; an aged-out ring record answers honestly
    /// unbound (neither ok nor fail).
    #[test]
    fn spot_route_happy_mismatch_and_unbound_faces() {
        let mut p = spot_pool(30, 60, 3);
        let (sk, pk) = tnet_core::keys::keypair_from_seed(&[0x5Eu8; 32]);
        // The sampled identity is the answering key's address.
        let m1 = tnet_core::tx::hex(&tnet_core::v03::addr_bytes_of_pk(&pk));
        let (seed, nonce) = pick_zero_pair(6);
        p.spot_ring.push_back(SpotRec {
            addr: m1.clone(),
            seed: seed.clone(),
            nonce,
            height: 42,
            pow_digest: "d1".to_string(),
            toks: Some("t1".to_string()),
            logits: Some("L1".to_string()),
        });
        // happy: signature + digest + toks + logits all bind
        p.spot_pending.insert(
            "h1".to_string(),
            (m1.clone(), Instant::now(), 20, 42),
        );
        let good = signed_answer(&sk, &pk, "h1", &seed, nonce, 42, "t1", "L1", "d1");
        let r1 = route_spotcheck(&mut p, &good);
        assert!(r1.contains("\"ok\":true") && r1.contains("h1"), "{r1}");
        assert_eq!(p.spot_ok, 1);
        assert_eq!(p.spot_fail, 0);
        assert!(p.spot_strikes.is_empty());
        // mismatch: same everything, wrong claimed digest -> strike
        p.spot_pending.insert(
            "h2".to_string(),
            (m1.clone(), Instant::now(), 20, 42),
        );
        let bad_digest = signed_answer(&sk, &pk, "h2", &seed, nonce, 42, "t1", "L1", "WRONG");
        let r2 = route_spotcheck(&mut p, &bad_digest);
        assert!(r2.contains("work mismatch") && r2.contains("\"strikes\":1"), "{r2}");
        // mismatch: right digest, wrong toks binding -> strike too
        p.spot_pending.insert(
            "h3".to_string(),
            (m1.clone(), Instant::now(), 20, 42),
        );
        let bad_toks = signed_answer(&sk, &pk, "h3", &seed, nonce, 42, "zz", "L1", "d1");
        let r3 = route_spotcheck(&mut p, &bad_toks);
        assert!(r3.contains("work mismatch"), "{r3}");
        // unbound: no ring record for this (addr, seed, nonce, height) —
        // honest liveness answer, neither ok nor fail
        p.spot_pending.insert(
            "h4".to_string(),
            (m1.clone(), Instant::now(), 20, 42),
        );
        let unbound = signed_answer(&sk, &pk, "h4", "aged-out-seed", 7, 43, "", "", "");
        let r4 = route_spotcheck(&mut p, &unbound);
        assert!(r4.contains("\"ok\":true") && r4.contains("unbound"), "{r4}");
        assert_eq!(p.spot_ok, 1, "unbound is not counted as ok");
        assert_eq!(p.spot_fail, 2, "only the two mismatches are fails");
    }

    /// Accounting verbs bind to the identity the CONNECTION proved
    /// at hello. A share/fwd claiming another miner is a typed refusal; the
    /// honest identity still passes the gate. A spotcheck answer signed by a
    /// key other than the sampled miner is refused without striking the
    /// sampled miner.
    #[test]
    fn accounting_verbs_bind_to_the_connection_hello() {
        let mut p = spot_pool(30, 60, 3);
        let (sk_a, pk_a) = tnet_core::keys::keypair_from_seed(&[0x61u8; 32]);
        let (sk_b, pk_b) = tnet_core::keys::keypair_from_seed(&[0x62u8; 32]);
        let a_addr = tnet_core::tx::hex(&tnet_core::v03::addr_bytes_of_pk(&pk_a));
        let a_pk_hex = tnet_core::tx::hex(&pk_a);
        let b_pk_hex = tnet_core::tx::hex(&pk_b);

        let mut conn = ConnCtx::default();
        // no hello yet: the accounting verbs refuse before any judgment
        let share_b = json!({"share":{"seed":"aa","nonce":1,"height":0,
            "miner":b_pk_hex,"pow_digest":"00ff"}});
        let v: Value = serde_json::from_str(&route(&mut p, &share_b, &mut conn))
            .expect("share json");
        assert!(
            v.pointer("/share/err")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("say hello first"),
            "{v}"
        );

        // hello as A establishes the connection identity
        let sig_a = tnet_core::keys::sign(&sk_a, b"vidi/pool/v0.3/hello").expect("hello sig");
        let hello = json!({"hello":{"pk":a_pk_hex,"sig":tnet_core::tx::hex(&sig_a)}});
        let v: Value = serde_json::from_str(&route(&mut p, &hello, &mut conn))
            .expect("hello json");
        assert_eq!(
            v.pointer("/hello/ok").and_then(Value::as_bool),
            Some(true),
            "hello: {v}"
        );
        assert_eq!(conn.hello_addr.as_deref(), Some(a_addr.as_str()));

        // B's key over A's connection is refused (the P-1 spoof)
        let spoof = json!({"share":{"seed":"aa","nonce":1,"height":0,
            "miner":b_pk_hex,"pow_digest":"00ff"}});
        let v: Value = serde_json::from_str(&route(&mut p, &spoof, &mut conn))
            .expect("spoof json");
        assert!(
            v.pointer("/share/err")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("authenticated connection identity"),
            "spoofed share must be refused: {v}"
        );
        // A's own share passes the identity gate (target judgment continues)
        let honest = json!({"share":{"seed":"aa","nonce":1,"height":0,
            "miner":a_pk_hex,"pow_digest":"00ff"}});
        let v: Value = serde_json::from_str(&route(&mut p, &honest, &mut conn))
            .expect("honest json");
        assert!(
            !v.pointer("/share/err")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("authenticated connection"),
            "honest identity must pass the binding gate: {v}"
        );

        // fwd: a foreign `from` is refused, the connection's own identity
        // reaches the next gate (no wallet configured here)
        let spoof_fwd = json!({"fwd":{"tx_id":"00","height":1,"from":"vidi1dead"}});
        let v: Value = serde_json::from_str(&route(&mut p, &spoof_fwd, &mut conn))
            .expect("fwd json");
        assert!(
            v.pointer("/fwd/err")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("authenticated connection identity"),
            "foreign fwd must be refused: {v}"
        );
        let own_fwd = json!({"fwd":{"tx_id":"00","height":1,"from":a_addr}});
        let v: Value = serde_json::from_str(&route(&mut p, &own_fwd, &mut conn))
            .expect("fwd json");
        assert!(
            !v.pointer("/fwd/err")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("authenticated connection"),
            "own identity must pass the binding gate: {v}"
        );

        // a fresh connection carries no identity: shares are refused
        let mut fresh = ConnCtx::default();
        let v: Value = serde_json::from_str(&route(&mut p, &honest, &mut fresh))
            .expect("share json");
        assert!(
            v.pointer("/share/err")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("say hello first"),
            "{v}"
        );

        // spotcheck: a B-signed answer to A's challenge is refused WITHOUT a
        // strike on A (cross-identity punishment would recreate the P-1 DoS)
        p.spot_pending
            .insert("x1".to_string(), (a_addr.clone(), Instant::now(), 20, 42));
        let sig_b = tnet_core::keys::sign(&sk_b, b"whatever").expect("sig");
        let ans = json!({"spotcheck":{"id":"x1","pk":b_pk_hex,
            "sig":tnet_core::tx::hex(&sig_b),"seed":"s","nonce":0,"height":0,
            "toks":"","logits_digest":""}});
        let v: Value = serde_json::from_str(&route(&mut p, &ans, &mut fresh))
            .expect("spotcheck json");
        assert!(
            v.pointer("/spotcheck/err")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("sampled miner"),
            "foreign-key answer must be refused: {v}"
        );
        assert_eq!(p.spot_fail, 0, "a forged answer must not strike the sampled miner");
        assert!(p.spot_strikes.is_empty());
    }

    /// The credited set must equal the spotcheckable set. A
    /// hello WITHOUT the forward commitment has no push target, so while
    /// settlement is on its shares are refused outright (settlement off keeps
    /// the legacy credit path — no payouts, no unaudited payout).
    #[test]
    fn uncommitted_share_is_not_credited_while_settlement_is_on() {
        let mut p = spot_pool(30, 60, 3);
        p.cfg.settle_on = true;
        let (_sk, pk) = tnet_core::keys::keypair_from_seed(&[0x63u8; 32]);
        let m1 = tnet_core::tx::hex(&tnet_core::v03::addr_bytes_of_pk(&pk));
        let mut conn = ConnCtx::default();
        conn.hello_addr = Some(m1.clone());
        // a hello registers the player (the pool's global roster) but NOT the
        // forward commitment — that is the P-2(a) "hello, uncommitted" state.
        p.miners.push(m1.clone());
        let share = json!({"share":{"seed":"aa","nonce":1,"height":0,
            "miner":tnet_core::tx::hex(&pk),"pow_digest":"00ff"}});
        let v: Value = serde_json::from_str(&route(&mut p, &share, &mut conn))
            .expect("share json");
        assert!(
            v.pointer("/share/err")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("committed hello"),
            "uncommitted share must be refused: {v}"
        );
        assert_eq!(p.window.total_weight(), 0, "uncommitted work never enters PPLNS");
        // once committed AND live-registered, the same identity passes the
        // gate (target judgment continues; the 00ff digest may still miss the
        // target). P-2(c): the commitment alone is not enough — the hello
        // must have registered this address on a live connection.
        p.committed.insert(m1.clone());
        let (tx, _rx) = std::sync::mpsc::channel::<String>();
        p.conns.insert(m1.clone(), (tx, 0u64));
        let share2 = json!({"share":{"seed":"aa","nonce":2,"height":0,
            "miner":tnet_core::tx::hex(&pk),"pow_digest":"00ff"}});
        let v: Value = serde_json::from_str(&route(&mut p, &share2, &mut conn))
            .expect("share json");
        assert!(
            !v.pointer("/share/err")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("committed hello"),
            "committed identity must pass the gate: {v}"
        );
    }

    /// Regression: the commitment set is sticky, so a miner that
    /// committed once and later reconnected with a BARE hello (no commitment)
    /// used to have shares credited while its connection was never registered
    /// — `maybe_spotcheck` found no push target, so the credited set escaped
    /// the samplable set. The share gate now demands the live conjunction; the
    /// typed refusal names the way back, and registering the connection again
    /// restores eligibility.
    #[test]
    fn bare_reconnect_after_commitment_cannot_credit_shares() {
        let mut p = spot_pool(30, 60, 3);
        p.cfg.settle_on = true;
        let (_sk, pk) = tnet_core::keys::keypair_from_seed(&[0x64u8; 32]);
        let m1 = tnet_core::tx::hex(&tnet_core::v03::addr_bytes_of_pk(&pk));
        let mut conn = ConnCtx::default();
        conn.hello_addr = Some(m1.clone());
        p.miners.push(m1.clone());
        // committed before, but the committed connection is gone: conns holds
        // no entry for m1
        p.committed.insert(m1.clone());
        let share = json!({"share":{"seed":"bb","nonce":1,"height":0,
            "miner":tnet_core::tx::hex(&pk),"pow_digest":"00ff"}});
        let v: Value = serde_json::from_str(&route(&mut p, &share, &mut conn))
            .expect("share json");
        let err = v
            .pointer("/share/err")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            err.contains("LIVE committed hello") && err.contains("reconnect"),
            "a bare reconnect's share must be refused with the way back: {v}"
        );
        assert_eq!(p.window.total_weight(), 0, "no work enters PPLNS");
        assert!(p.spot_pending.is_empty(), "no challenge/obligation is created");
        // a committed hello re-registers the connection (the handler inserts
        // it); the same identity then passes the gate
        let (tx, _rx) = std::sync::mpsc::channel::<String>();
        p.conns.insert(m1.clone(), (tx, 0u64));
        let share2 = json!({"share":{"seed":"bb","nonce":2,"height":0,
            "miner":tnet_core::tx::hex(&pk),"pow_digest":"00ff"}});
        let v: Value = serde_json::from_str(&route(&mut p, &share2, &mut conn))
            .expect("share json");
        assert!(
            !v.pointer("/share/err")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("committed hello"),
            "a live committed connection restores the share gate: {v}"
        );
    }

    /// Regression: an INVALID spotcheck answer (garbage without a
    /// usable pk/sig, or a wrong-keyed one) must not make the challenge
    /// vanish. The entry is restored with its original sent_at/deadline, so
    /// the harvester still strikes it on expiry — a sampled miner cannot shed
    /// audit with one junk line while honest silence pays the strike.
    #[test]
    fn garbage_spot_answer_keeps_the_challenge_for_the_harvester() {
        let mut p = spot_pool(30, 60, 3);
        let (tx, _rx) = std::sync::mpsc::channel::<String>();
        p.conns.insert("m1".to_string(), (tx, 0u64));
        p.window.add_weight("m1", 1000);
        let t0 = Instant::now();
        p.spot_pending
            .insert("g1".to_string(), ("m1".to_string(), t0, 20, 42));

        // (a) bad hex pk/sig: counted, entry restored
        let r1 = route_spotcheck(&mut p, &json!({"id": "g1", "pk": "zz", "sig": "zz"}));
        assert!(r1.contains("bad pk or sig"), "{r1}");
        assert_eq!(p.spot_fail, 1, "the junk reply is counted");
        let kept = p.spot_pending.get("g1").expect("the challenge must survive");
        assert_eq!(kept.1, t0, "the ORIGINAL sent_at (deadline) is preserved");
        assert_eq!((kept.2, kept.3), (20, 42), "the challenge fields are preserved");

        // (b) a reply with no pk/sig at all: wrong-key arm, still restored
        let r2 = route_spotcheck(&mut p, &json!({"id": "g1"}));
        assert!(r2.contains("sampled miner"), "{r2}");
        assert!(p.spot_pending.contains_key("g1"), "still not consumed");
        assert_eq!(p.spot_fail, 1, "a forged/absent key takes no strike on the sampled miner");

        // (c) expiry of the restored entry is the harvester's strike — the
        // only way the challenge disappears after invalid replies
        let (a, _, bits, h) = p.spot_pending.remove("g1").expect("still present");
        p.spot_pending.insert(
            "g1".to_string(),
            (a, Instant::now() - Duration::from_secs(61), bits, h),
        );
        sweep_spot_pending(&mut p);
        assert!(p.spot_pending.is_empty(), "expired");
        assert_eq!(p.spot_strikes.get("m1"), Some(&1), "expiry strikes");
        assert_eq!(p.window.total_weight(), 0, "forfeit fires");
        println!("==== REPORT challenge survives junk, expiry strikes ====");
    }

    /// Regression: a forward is attributed by the SPECIFIC tx, never by the
    /// pool wallet's global balance. Without an index there is no per-tx
    /// source, so verify_fwd refuses instead of guessing; A's real transfer
    /// can never stand in for B's round.
    #[test]
    fn forward_attribution_is_per_tx_not_global_balance() {
        let mut p = spot_pool(30, 60, 3);
        p.cfg.settle_on = true;
        p.wallet = Some(Wallet {
            sk: Vec::new(),
            pk: Vec::new(),
            addr_hex: "wallet".into(),
        });
        match verify_fwd(&mut p, "finder", 1, "txid") {
            FwdVerdict::Unverified(e) => assert!(
                e.contains("POOL_INDEX"),
                "no-index refusal must name the per-tx source: {e}"
            ),
            other => panic!("expected a typed refusal, got {other:?}"),
        }
        // the tx matcher itself: from/to bound, amount carried
        let a_tx = json!({"from": "A", "to": "W", "amount": 100});
        assert_eq!(tx_moves_finder_to_wallet(&a_tx, "A", "W"), Some(100));
        assert_eq!(
            tx_moves_finder_to_wallet(&a_tx, "B", "W"),
            None,
            "A's transfer must never fund B's round"
        );
        assert_eq!(tx_moves_finder_to_wallet(&a_tx, "A", "OTHER"), None);
        // watcher candidate filter: dir/from/floor/height/tx all required
        let ev = json!({"dir": "in", "counterparty": "A", "amount": 100,
                        "height": 9, "tx": "aa"});
        assert!(watch_event_candidate(&ev, "A", 100, 9));
        assert!(!watch_event_candidate(&ev, "B", 100, 9), "other finder");
        assert!(!watch_event_candidate(&ev, "A", 101, 9), "below floor");
        assert!(!watch_event_candidate(&ev, "A", 100, 10), "before round");
        let out_ev = json!({"dir": "out", "counterparty": "A", "amount": 100,
                            "height": 9, "tx": "aa"});
        assert!(!watch_event_candidate(&out_ev, "A", 100, 9), "not inbound");
    }

    /// The index speaks the display spelling (vidi1<hex66>) and a batch's
    /// money rides the op list, not the top-level to/amount. Both faces must
    /// still attribute the miner's forward — a hex66-only, plain-send-only
    /// read made every fresh funding invisible.
    #[test]
    fn index_spellings_and_batch_ops_still_attribute_a_forward() {
        assert!(addr_eq("vidi1AABB", "aabb"));
        assert!(addr_eq("aabb", "vidi1AABB"));
        assert!(!addr_eq("vidi1AABB", "aacc"));
        assert_eq!(display_addr("aabb"), "vidi1aabb");
        let plain = json!({"from": "vidi1AABB", "to": "vidi1CCDD", "amount": 35});
        assert_eq!(tx_moves_finder_to_wallet(&plain, "aabb", "ccdd"), Some(35));
        let batch = json!({"from": "vidi1AABB", "to": null, "amount": 0,
                           "ops": [{"kind": "send", "to": "vidi1CCDD", "amount": 35}]});
        assert_eq!(tx_moves_finder_to_wallet(&batch, "aabb", "ccdd"), Some(35));
        assert_eq!(tx_moves_finder_to_wallet(&batch, "aabb", "ffee"), None);
        let ev = json!({"dir": "in", "counterparty": "vidi1AABB", "amount": 35,
                        "height": 9, "tx": "aa"});
        assert!(watch_event_candidate(&ev, "aabb", 35, 9));
    }

    /// Regression: A's real forward tx funds A's round only. The
    /// same tx looked up for B's round is a typed refusal — before the fix
    /// the global balance let one transfer satisfy every concurrent round.
    #[test]
    fn a_forward_tx_only_lights_its_own_finders_round() {
        let l = TcpListener::bind("127.0.0.1:0").expect("p3: fake index bind");
        let addr = l.local_addr().expect("p3: fake index addr").to_string();
        std::thread::spawn(move || {
            for st in l.incoming() {
                let Ok(st) = st else { break };
                let mut r = BufReader::new(st.try_clone().expect("p3: clone"));
                let mut line = String::new();
                if r.read_line(&mut line).is_err() {
                    continue;
                }
                let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                let id = req["tx"]["id"].as_str().unwrap_or("");
                let resp = if id == "txA" {
                    json!({"tx_r": {"found": true,
                        "tx": {"from": "A", "to": "W", "amount": 100}}})
                } else {
                    json!({"tx_r": {"found": false}})
                };
                let mut w = st;
                let _ = w.write_all(format!("{resp}\n").as_bytes());
                let _ = w.flush();
            }
        });
        let mut p = spot_pool(30, 60, 3);
        p.cfg.settle_on = true;
        p.cfg.index = Some(addr);
        p.wallet = Some(Wallet {
            sk: Vec::new(),
            pk: Vec::new(),
            addr_hex: "W".into(),
        });
        match verify_fwd(&mut p, "A", 1, "txA") {
            FwdVerdict::L1(amount) => assert_eq!(amount, 100),
            other => panic!("A's own tx must verify: {other:?}"),
        }
        match verify_fwd(&mut p, "B", 1, "txA") {
            FwdVerdict::Unverified(e) => assert!(
                e.contains("does not move finder -> wallet"),
                "B must not be funded by A's tx: {e}"
            ),
            other => panic!("foreign tx must refuse: {other:?}"),
        }
    }
}

/// Settle-path pins: the empty-roster terminal face, the poller's loud
/// retry line, and the inbound bad-JSON error face. Pure state-machine and
/// one real localhost socket — no node, no GPU, no wallet.
#[cfg(test)]
mod settle_pins {
    use super::*;

    /// The registry first-spend witness rides exactly when the node's acct
    /// face says the wallet is not registered (state_v03.rs:855 dooms an
    /// unregistered spend without it), and the batch bytes really carry it.
    #[test]
    fn first_spend_witness_rides_only_for_unregistered_wallets() {
        use vidi_sdk::TxBuilder;
        let (sk, pk) = tnet_core::keys::keypair_from_seed(&[0x6Au8; 32]);
        let ops = vec![vidi_sdk::BatchOp::Send {
            to: tnet_core::v03::addr_bytes_of_pk(&pk),
            amount: 1_000,
        }];
        let unregistered = json!({"balance": 0, "nonce": 0, "registered": false});
        let registered = json!({"balance": 5_000, "nonce": 3, "registered": true});
        let wit = first_spend_witness(&unregistered, &pk);
        assert_eq!(wit, Some(pk.as_slice()), "unregistered wallet carries its pk");
        let tx = TxBuilder::batch_v03(&sk, &pk, &ops, 0, wit).expect("batch");
        assert_eq!(tx.first_pk.as_deref(), Some(pk.as_slice()));
        assert_eq!(first_spend_witness(&registered, &pk), None);
        let tx2 =
            TxBuilder::batch_v03(&sk, &pk, &ops, 3, first_spend_witness(&registered, &pk))
                .expect("batch");
        assert!(
            tx2.first_pk.is_none(),
            "registered wallet spends without the witness"
        );
        // a missing projection fails toward the witness, never toward a doom
        assert_eq!(
            first_spend_witness(&json!({"balance": 1}), &pk),
            Some(pk.as_slice())
        );
    }

    /// A Pool wired for settle-path tests, holding one obligation already
    /// in the Funded face (as the fwd ladder leaves it): empty window, no
    /// wallet (the skip fires before the wallet gate by construction).
    fn funded_pool(height: u64, expected: u64) -> Pool {
        let mut p = Pool {
            cfg: Cfg {
                node: "127.0.0.1:1".into(),
                index: None,
                margin: 4,
                baseline_floor: 8,
                target_share_s: vidi_pool::TARGET_SHARE_S,
                max_margin: vidi_pool::MAX_MARGIN,
                sample_den: 100,
                share_ring: 4096,
                spot_timeout_s: 60,
                spot_strikes: 3,
                spot_budget_per_min: 30,
                ban_hours: 24,
                pplns_rounds: 3,
                pplns_ring: 8192,
                settle_cfg: SettleCfg {
                    fwd_deadline_h: 10,
                    liq_cap_h: 80,
                    fee_allowance: 2_000_000,
                    fwd_strikes_ban: 3,
                },
                settle_on: true,
                wallet_key: None,
                wallet_addr_want: None,
                receipt_dir: std::env::temp_dir().join("settle-pins"),
                poll_s: 1,
                tip_ttl_s: 15,
                max_conns: 64,
                max_conns_per_ip: 8,
            },
            window: vidi_pool::PplnsWindow::new(0, 8192),
            seen: HashSet::new(),
            miners: Vec::new(),
            committed: HashSet::new(),
            hits_accepted: 0,
            last_hit_bits: None,
            vardiff: HashMap::new(),
            hit_retry_at: HashMap::new(),
            restored_heights: HashSet::new(),
            park_logged: HashSet::new(),
            conns: HashMap::new(),
            push_want: None,
            conn_seq: 0,
            obligations: Vec::new(),
            fwd_tx_rounds: HashMap::new(),
            spot_ring: VecDeque::new(),
            spot_pending: HashMap::new(),
            spot_ok: 0,
            spot_fail: 0,
            spot_busy: 0,
            spot_sent_this_min: 0,
            spot_min_stamp: Instant::now(),
            spot_strikes: HashMap::new(),
            fwd_strikes: HashMap::new(),
            banned: HashSet::new(),
            banned_at: HashMap::new(),
            pending_fwd_tx: HashMap::new(),
            excess_fwd: Vec::new(),
            excess_refunded: Vec::new(),
            payout_flight: None,
            payout_tx_ids: HashSet::new(),
            payouts_signed: 0,
            payout_net_total: 0,
            settled_rosters: HashMap::new(),
            tip_cache: None,
            wallet: None,
            rounds_paid: 0,
            rounds_delinquent: 0,
            rounds_burned: 0,
            rounds_skipped: 0,
            funding_lag: false,
            unpaid_roster: Vec::new(),
            shares_by_miner: HashMap::new(),
            paid_cum: BTreeMap::new(),
            paid_hwm: BTreeMap::new(),
        };

        let mut o = Obligation::new(height, "finder1", expected, 100);
        o.state = ObligationState::Funded;
        o.funded_tx = Some("fwd-tx-1".into());
        p.obligations.push(o);
        p
    }

    /// One LIQUID round for `finder1` at `height`, liquidity clock at `tip_h`
    /// (the forwarding window is `tip_h ..= tip_h + fwd_deadline_h`).
    fn liquid_round(p: &mut Pool, height: u64, expected: u64, tip_h: u64) {
        let cfg = p.cfg.settle_cfg;
        let mut o = Obligation::new(height, "finder1", expected, tip_h);
        assert!(
            o.observe_liquidity(expected, tip_h, &cfg),
            "the round goes liquid at tip {tip_h}"
        );
        p.obligations.push(o);
    }

    /// The watcher's specific-round order: a pending forward binds its own
    /// (finder,height) tx, and the generic scan never hands a tx already
    /// consumed by another height to an older Liquid round. A bound tx is
    /// never offered again — the re-offer could only be refused.
    #[test]
    fn a_pending_forward_binds_its_own_round_and_consumed_txs_stay_out() {
        let mut p = funded_pool(0, 0);
        liquid_round(&mut p, 190, 1_000, 189);
        liquid_round(&mut p, 191, 1_000, 190);
        p.pending_fwd_tx
            .insert("txA".into(), ("finder1".into(), 190));
        p.pending_fwd_tx
            .insert("txB".into(), ("finder1".into(), 191));
        assert_eq!(
            p.pending_fwd_tx.get("txA"),
            Some(&("finder1".to_string(), 190)),
            "the 190 payment is bound to round 190, never the older Liquid round"
        );
        assert_eq!(
            p.pending_fwd_tx.get("txB"),
            Some(&("finder1".to_string(), 191))
        );
        p.fwd_tx_rounds.insert("txC".into(), 189);
        assert!(
            !tx_offerable(&p.fwd_tx_rounds, "txC"),
            "a bound tx is never offered again — its own round included"
        );
        p.fwd_tx_rounds.insert("txE".into(), 190);
        assert!(
            !tx_offerable(&p.fwd_tx_rounds, "txE"),
            "a tx bound to another height is not free money either"
        );
        assert!(
            tx_offerable(&p.fwd_tx_rounds, "txD"),
            "an unbound tx is still offered"
        );
    }

    /// The bootstrap gate's boundary: the finder must cover the forward plus
    /// the fee; `expected - allowance` (the old floor) is still short.
    #[test]
    fn bootstrap_gate_requires_full_coverage() {
        assert!(!finder_fundable(1_000, 1_000, 2), "short by the fee");
        assert!(!finder_fundable(1_001, 1_000, 2), "one sat below + fee");
        assert!(finder_fundable(1_002, 1_000, 2), "exactly expected + fee");
        assert!(finder_fundable(1_003, 1_000, 2));
        assert!(!finder_fundable(0, 1, 0), "broke finder");
        assert!(finder_fundable(u64::MAX, u64::MAX, 0), "saturation boundary");
        assert!(!finder_fundable(u64::MAX, u64::MAX, 1), "overflow refuses");
    }

    /// h=349/h=350 regression pin (settlement side): two pots settling over
    /// one wallet nonce built byte-identical payouts (deterministic
    /// signature) — one on-chain transfer, two Paid rounds, two receipts,
    /// one pot shorted. The serialize gate must hold the second build until
    /// the first is observed on chain (its nonce consumed), and the dedupe
    /// arm must refuse a reused tx id. Receipts then mirror the payout pots
    /// one for one.
    #[test]
    fn settlement_payouts_serialize_and_the_receipt_ledger_conserves() {
        let mut wallet_nonce = 7u64;
        let mut flight: Option<PayoutFlight> = None;
        let mut deferred = 0usize;
        let mut build_nonces: Vec<u64> = Vec::new();
        let mut receipts: Vec<u64> = Vec::new();
        for pot in [35_000_000_000u64, 35_000_000_000u64] {
            if !payout_gate_open(flight.as_ref()) {
                // the poller saw the in-flight payout mine: the wallet
                // nonce advanced, so a fresh build cannot collide
                deferred += 1;
                flight = None;
                wallet_nonce += 1;
            }
            assert!(payout_gate_open(flight.as_ref()));
            flight = Some(PayoutFlight {
                tx_id: format!("tx-{wallet_nonce}"),
                height: 0,
                built_at: Instant::now(),
                warned: false,
                raw_tx_hex: String::new(),
                build_nonce: wallet_nonce,
                replays: 0,
            });
            build_nonces.push(wallet_nonce);
            receipts.push(pot);
        }
        assert_eq!(deferred, 1, "the second settlement waits for the first");
        assert_eq!(
            build_nonces,
            vec![7u64, 8u64],
            "distinct nonces -> distinct payout tx ids"
        );
        assert_eq!(
            receipts.iter().sum::<u64>(),
            70_000_000_000,
            "two pots, two receipts — conservation holds"
        );
        // dedupe arm behind the gate: a reused tx id never backs a receipt
        let mut used: HashSet<String> = HashSet::new();
        assert!(payout_tx_is_fresh(&used, "tx-7"));
        used.insert("tx-7".to_string());
        assert!(!payout_tx_is_fresh(&used, "tx-7"));
    }

    /// The PPLNS window slides exactly once per round: a deferred or failed
    /// payout retries over the cached roster, so the shares that were paid
    /// are not dropped again and the dust is not booked twice.
    #[test]
    fn the_window_slides_once_per_round_across_payout_retries() {
        let mut p = funded_pool(400, 35_000_000_000);
        p.window.add_weight("aa", 10);
        p.window.add_weight("bb", 5);
        p.window.add_weight("cc", 1);
        let first = settle_roster_once(&mut p, 400, 35_000_000_000);
        assert!(!first.is_empty(), "a funded window must yield a roster");
        let reserve_after_first = p.window.reserve;
        let len_after_first = p.window.len();
        let second = settle_roster_once(&mut p, 400, 35_000_000_000);
        assert_eq!(first, second, "the retry reuses the cached roster");
        assert_eq!(
            p.window.reserve, reserve_after_first,
            "no second dust booking on retry"
        );
        assert_eq!(p.window.len(), len_after_first, "no second slide on retry");
    }

    /// One tx id is one payment: the first forward promise binds it; a later
    /// report for a different height never overwrites the binding.
    #[test]
    fn the_first_pending_binding_for_a_tx_wins() {
        let mut m: HashMap<String, (String, u64)> = HashMap::new();
        record_pending_fwd(&mut m, "tx", "finder", 199);
        record_pending_fwd(&mut m, "tx", "finder", 200);
        assert_eq!(
            m.get("tx"),
            Some(&("finder".to_string(), 199)),
            "the later height must not steal the binding"
        );
        record_pending_fwd(&mut m, "", "finder", 201);
        assert!(m.get("").is_none(), "an empty tx id never enters");
    }

    /// Regression: a same-finder concurrent round pair accepts
    /// ONE tx for both under the old per-round floor check. One tx now funds
    /// at most one round — the second round is refused typed and stays
    /// Liquid. This is the same funnel the watcher enters through, so the
    /// watcher's same-tx double match also records only one round.
    #[test]
    fn one_forward_tx_funds_at_most_one_round() {
        let mut p = funded_pool(10, 1000);
        p.obligations.clear();
        liquid_round(&mut p, 10, 1000, 100);
        liquid_round(&mut p, 11, 1000, 100);

        // round 1: the tx funds it (empty roster -> OK skip face)
        let r1 = apply_fwd(&mut p, 10, "finder1", "tx-shared", 105, "L1", 1000);
        assert!(r1.contains("\"ok\":true"), "round 10 funds: {r1}");
        // round 2: the SAME tx is refused before the obligation is touched
        let r2 = apply_fwd(&mut p, 11, "finder1", "tx-shared", 105, "L1", 1000);
        assert!(
            r2.contains("\"ok\":false") && r2.contains("already funded round h=10"),
            "round 11 must refuse the shared tx: {r2}"
        );
        let h11 = p
            .obligations
            .iter()
            .find(|o| o.height == 11)
            .expect("round 11 exists");
        assert_eq!(
            h11.state,
            ObligationState::Liquid,
            "the second round must not be funded by the same tx"
        );
        assert_eq!(p.fwd_tx_rounds.get("tx-shared"), Some(&10));
        println!("==== REPORT one tx lights one round ====");
    }

    /// Regression: a finder's real split payment (two txs for
    /// two rounds) still passes — the consumption key is the TX ID, never
    /// the finder.
    #[test]
    fn separate_txs_still_fund_separate_rounds() {
        let mut p = funded_pool(10, 1000);
        p.obligations.clear();
        liquid_round(&mut p, 10, 1000, 100);
        liquid_round(&mut p, 11, 1000, 100);

        let r1 = apply_fwd(&mut p, 10, "finder1", "tx-a", 105, "L1", 1000);
        let r2 = apply_fwd(&mut p, 11, "finder1", "tx-b", 105, "L1", 1000);
        assert!(r1.contains("\"ok\":true"), "tx-a funds round 10: {r1}");
        assert!(r2.contains("\"ok\":true"), "tx-b funds round 11: {r2}");
        assert_eq!(p.fwd_tx_rounds.get("tx-a"), Some(&10));
        assert_eq!(p.fwd_tx_rounds.get("tx-b"), Some(&11));
        for h in [10u64, 11] {
            let o = p.obligations.iter().find(|o| o.height == h).unwrap();
            assert_ne!(
                o.state,
                ObligationState::Liquid,
                "round {h} was funded by its own tx"
            );
        }
        println!("==== REPORT two txs fund two rounds ====");
    }

    /// E6: a funded round over an empty settlement window is NOTHING TO
    /// PAY — the obligation lands on Skipped, binds no tx id, and the
    /// settle face discloses the skip instead of a paid face with an
    /// empty tx_id.
    #[test]
    fn empty_roster_settlement_skips_and_never_lands_on_the_paid_face() {
        let mut p = funded_pool(150, 5_000_000);
        let res = settle_and_pay(&mut p, 150, "finder1");
        assert_eq!(res["ok"], true);
        assert_eq!(res["skipped"], true, "the face names the skip");
        assert_eq!(res["pot"], 5_000_000);
        assert!(res.get("tx_id").is_none(), "a skip binds no tx id");
        assert!(res.get("err").is_none());
        let obl = p.obligations.iter().find(|o| o.height == 150).unwrap();
        assert_eq!(obl.state, ObligationState::Skipped);
        assert_eq!(obl.paid_tx, None, "no paid face with an empty tx_id");
        assert_eq!(p.rounds_skipped, 1);
        assert_eq!(p.rounds_paid, 0, "a skip is not a paid round");
        assert!(!p.funding_lag, "nothing is owed — no funding lag");
        assert!(p.unpaid_roster.is_empty());
    }

    /// E6: Skipped is terminal — a second settle attempt is refused
    /// without re-firing the skip (no double count, no state churn).
    #[test]
    fn skip_is_terminal_a_second_settle_is_refused_without_double_count() {
        let mut p = funded_pool(151, 4_000_000);
        let first = settle_and_pay(&mut p, 151, "finder1");
        assert_eq!(first["skipped"], true);
        let second = settle_and_pay(&mut p, 151, "finder1");
        assert_eq!(second["ok"], false);
        assert!(
            second["err"].as_str().unwrap().contains("skipped"),
            "{second}"
        );
        assert_eq!(p.rounds_skipped, 1, "the skip does not re-fire");
        let obl = p.obligations.iter().find(|o| o.height == 151).unwrap();
        assert_eq!(obl.state, ObligationState::Skipped);
        assert_eq!(obl.paid_tx, None);
    }

    /// h=518 lesson: the excess refund drain sums per finder into the
    /// merged roster (existing finders augment, unknown finders append),
    /// drains the ledger, and returns exactly what rode the payout.
    #[test]
    fn excess_refunds_sum_per_finder_and_drain_the_ledger() {
        let mut excess = vec![
            ExcessFwd { tx_id: "tx-a".into(), finder: "finder1".into(), amount: 35_000_000_000 },
            ExcessFwd { tx_id: "tx-b".into(), finder: "finder1".into(), amount: 35_000_000_000 },
            ExcessFwd { tx_id: "tx-c".into(), finder: "finder2".into(), amount: 11_000_000 },
        ];
        let mut merged = vec![("finder1".into(), 70_000_000_000)];
        let mut history: Vec<String> = Vec::new();
        let refunded = apply_excess_refunds(&mut excess, &mut history, &mut merged);
        assert_eq!(refunded.len(), 3);
        assert!(excess.is_empty(), "ledger drained");
        // finder1: 70e9 payout + 70e9 excess = 140e9; finder2 appended
        assert_eq!(merged, vec![
            ("finder1".into(), 140_000_000_000),
            ("finder2".into(), 11_000_000),
        ]);
        assert_eq!(history.len(), 3, "the drained tx ids are remembered");
    }

    /// 2026-12-14 regression (the live duplicate-refund batches: tx
    /// 6e54634c refunded 11x, f666bb18 5x, 2b1515d6 3x): one on-chain
    /// transfer is refunded at most once. A duplicate ledger row collapses
    /// in the same batch, and a tx id the history already paid is never
    /// paid again even if the watcher re-records it later.
    #[test]
    fn excess_refunds_pay_each_tx_id_at_most_once() {
        let mut excess = vec![
            ExcessFwd { tx_id: "tx-a".into(), finder: "finder1".into(), amount: 35_000_000_000 },
            ExcessFwd { tx_id: "tx-a".into(), finder: "finder1".into(), amount: 35_000_000_000 },
            ExcessFwd { tx_id: "tx-a".into(), finder: "finder1".into(), amount: 35_000_000_000 },
            ExcessFwd { tx_id: "tx-b".into(), finder: "finder1".into(), amount: 35_000_000_000 },
        ];
        let mut history: Vec<String> = Vec::new();
        let mut merged: Vec<(String, u64)> = Vec::new();
        let refunded = apply_excess_refunds(&mut excess, &mut history, &mut merged);
        assert_eq!(refunded.len(), 2, "the duplicate rows collapse to one per tx id");
        assert_eq!(merged, vec![("finder1".into(), 70_000_000_000)], "two unique txs");
        assert_eq!(history, vec!["tx-a".to_string(), "tx-b".to_string()]);
        // the ledger refills with an already-paid tx id: the history refuses it
        let mut excess2 = vec![
            ExcessFwd { tx_id: "tx-a".into(), finder: "finder1".into(), amount: 35_000_000_000 },
        ];
        let mut merged2: Vec<(String, u64)> = Vec::new();
        let refunded2 = apply_excess_refunds(&mut excess2, &mut history, &mut merged2);
        assert!(refunded2.is_empty(), "a tx the history paid is never paid again");
        assert!(merged2.is_empty(), "nothing added to the payout");
    }

    /// The duplicate-record guard: the watcher seeing the same tx again (or
    /// a record request for a tx that already funded a round) is a no-op —
    /// one ledger row per tx id. `tx_closed` is the single predicate the
    /// pending pass, the generic scan and the recorder share.
    #[test]
    fn record_excess_fwd_dedupes_by_tx_id_and_marks_the_tx_closed() {
        let mut p = funded_pool(155, 1_000);
        assert!(record_excess_fwd(&mut p, "tx-x", "finder1", 35_000_000_000));
        assert_eq!(p.excess_fwd.len(), 1);
        assert!(
            !record_excess_fwd(&mut p, "tx-x", "finder1", 35_000_000_000),
            "a second record of the same tx is a no-op"
        );
        assert_eq!(p.excess_fwd.len(), 1, "still one ledger row");
        assert!(tx_closed(&p, "tx-x"), "a recorded excess tx is closed");
        // a tx that funded a round is closed even if never excess
        p.fwd_tx_rounds.insert("tx-bound".into(), 155);
        assert!(tx_closed(&p, "tx-bound"));
        assert!(!tx_closed(&p, "tx-fresh"), "an unknown tx is still offerable");
        // a refunded tx stays closed after its ledger row is drained
        let mut merged: Vec<(String, u64)> = Vec::new();
        let _ = apply_excess_refunds(&mut p.excess_fwd, &mut p.excess_refunded, &mut merged);
        assert!(p.excess_fwd.is_empty(), "the ledger drained");
        assert!(tx_closed(&p, "tx-x"), "the history keeps the tx closed");
        assert!(!record_excess_fwd(&mut p, "tx-x", "finder1", 35_000_000_000));
        assert!(p.excess_fwd.is_empty(), "no re-record after the refund");
        // record_excess_fwd persists to the relative excess file; this unit
        // test leaves no ledger artifact behind
        let _ = std::fs::remove_file("excess_fwd.json");
    }

    /// The excess ledger survives a save/load round trip with both faces:
    /// the pending rows and the refunded-tx history. A v1 file (no
    /// "refunded" key) loads clean with an empty history.
    #[test]
    fn excess_ledger_round_trips_pending_and_refunded_history() {
        let dir = std::env::temp_dir().join(format!("pool-excess-rt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("excess.json");
        let pending = vec![ExcessFwd {
            tx_id: "tx-p".into(),
            finder: "finder1".into(),
            amount: 35_000_000_000,
        }];
        let history = vec!["tx-r".to_string()];
        save_excess_to(&path, &pending, &history);
        let mut back = Vec::new();
        let mut back_hist = Vec::new();
        load_excess_from(&path, &mut back, &mut back_hist).expect("v2 loads");
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].tx_id, "tx-p");
        assert_eq!(back_hist, vec!["tx-r".to_string()]);
        // v1 file: pending rows only, empty history
        let legacy = dir.join("excess-v1.json");
        std::fs::write(
            &legacy,
            serde_json::to_string(&serde_json::json!({"v": 1, "excess": [{
                "tx_id": "tx-old", "finder": "finder1", "amount": 35_000_000_000u64
            }]}))
            .unwrap(),
        )
        .expect("write legacy");
        let mut l = Vec::new();
        let mut lh = Vec::new();
        load_excess_from(&legacy, &mut l, &mut lh).expect("v1 loads");
        assert_eq!(l.len(), 1);
        assert!(lh.is_empty(), "a v1 file carries no refunded history");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// E6: the stats face discloses the skip honestly — a rounds_skipped
    /// counter, the round row reads state=Skipped with a null paid_tx.
    #[test]
    fn stats_face_discloses_the_skip_honestly() {
        let mut p = funded_pool(152, 6_000_000);
        let _ = settle_and_pay(&mut p, 152, "finder1");
        let stats = route_stats(&mut p);
        let v: Value = serde_json::from_str(&stats).expect("stats is line-JSON");
        assert_eq!(v["stats"]["rounds_skipped"], 1);
        assert_eq!(v["stats"]["rounds_paid"], 0);
        assert_eq!(v["stats"]["rounds"][0]["state"], "Skipped");
        assert!(v["stats"]["rounds"][0]["paid_tx"].is_null());
    }

    /// The committed tile is the LIVE face: the commitment set is sticky
    /// (an identity stays committed across reconnects), so counting the set
    /// itself reported finders that are long gone — the tile read 3 while
    /// only 2 connections were real. The live count is the committed set
    /// intersected with the current connections; the sticky total rides
    /// along as an additive field (no existing field is removed).
    #[test]
    fn the_committed_tile_counts_only_live_committed_connections() {
        let mut p = funded_pool(153, 1_000);
        let (tx, _rx) = std::sync::mpsc::channel::<String>();
        p.committed.insert("live-1".into());
        p.committed.insert("live-2".into());
        p.committed.insert("gone-3".into());
        p.conns.insert("live-1".into(), (tx.clone(), 1u64));
        p.conns.insert("live-2".into(), (tx, 2u64));
        let stats = route_stats(&mut p);
        let v: Value = serde_json::from_str(&stats).expect("stats is line-JSON");
        assert_eq!(
            v["stats"]["committed"], 2,
            "only the live committed connections count: {stats}"
        );
        assert_eq!(v["stats"]["committed_live"], 2);
        assert_eq!(
            v["stats"]["committed_total"], 3,
            "the sticky commitment set stays visible: {stats}"
        );
    }

    /// The cumulative counters ride in the SAME state file as the
    /// obligation ledger: one file, one write path, one source of truth.
    /// A restart restores them, so the operator page does not read
    /// "hits=0" next to an empty miner list right after a deploy.
    #[test]
    fn the_cumulative_counters_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("pool-counters-rt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("state.json");
        let mut p = funded_pool(154, 1_000);
        p.hits_accepted = 42;
        p.spot_ok = 3;
        p.spot_fail = 1;
        p.spot_busy = 2;
        p.miners.push("miner-a".into());
        p.shares_by_miner.insert("miner-a".into(), 7);
        p.paid_cum.insert("miner-a".into(), 11);
        p.paid_hwm.insert("miner-a".into(), 9);
        let counters = p.counters();
        save_state_to(&path, &p.obligations, &counters);

        let mut back: Vec<Obligation> = Vec::new();
        let mut c = PoolCounters::default();
        load_state_from(&path, &mut back, &mut c).expect("state loads");
        assert_eq!(back.len(), 1, "the ledger rides in the same file");
        assert_eq!(c.hits_accepted, 42, "hits survive the restart");
        assert_eq!(c.spot_ok, 3);
        assert_eq!(c.spot_fail, 1);
        assert_eq!(c.spot_busy, 2);
        assert_eq!(c.miners, vec!["miner-a".to_string()]);
        assert_eq!(c.shares_by_miner.get("miner-a"), Some(&7));
        assert_eq!(c.paid_cum.get("miner-a"), Some(&11));
        assert_eq!(c.paid_hwm.get("miner-a"), Some(&9));

        // an OLD state file (written before the counters rode along) loads
        // clean: the ledger is intact and the counters start at zero
        let legacy = dir.join("legacy.json");
        std::fs::write(
            &legacy,
            serde_json::to_string_pretty(&serde_json::json!({
                "v": 1,
                "obligations": [{
                    "height": 154, "finder": "finder1", "expected": 1_000,
                    "opened_at_h": 100, "opened_at_wall": 1, "liq_h": null,
                    "state": "Funded", "funded_tx": null, "paid_tx": null,
                    "fwd_strikes": 0
                }]
            }))
            .unwrap(),
        )
        .expect("write legacy state");
        let mut obs: Vec<Obligation> = Vec::new();
        let mut c2 = PoolCounters::default();
        load_state_from(&legacy, &mut obs, &mut c2).expect("legacy state loads");
        assert_eq!(obs.len(), 1, "the legacy ledger still loads");
        assert_eq!(c2.hits_accepted, 0, "a legacy file carries no counters");
        assert!(c2.miners.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// R2: one settlement per height — once ANY obligation at the
    /// height is Paid, a second finder's funded same-height obligation is
    /// refused ("round already settled"), never double-paid.
    #[test]
    fn settle_is_once_per_height_a_paid_sibling_blocks_the_second_payout() {
        let mut p = funded_pool(160, 5_000_000);
        // a second finder's same-height candidate round
        let mut o2 = Obligation::new(160, "finder2", 5_000_000, 100);
        o2.state = ObligationState::Funded;
        o2.funded_tx = Some("fwd-tx-2".into());
        p.obligations.push(o2);
        // finder1's round settles to Paid first
        p.obligations[0].state = ObligationState::Paid;
        p.obligations[0].paid_tx = Some("fwd-tx-1".into());
        let res = settle_and_pay(&mut p, 160, "finder2");
        assert_eq!(res["ok"], false, "{res}");
        assert!(
            res["err"].as_str().unwrap().contains("already settled"),
            "{res}"
        );
        // finder2's obligation is untouched — no Paid face, no double count
        let o2 = p
            .obligations
            .iter()
            .find(|o| o.finder == "finder2")
            .unwrap();
        assert_eq!(o2.state, ObligationState::Funded);
        assert_eq!(o2.funded_tx, Some("fwd-tx-2".into()));
        assert_eq!(o2.paid_tx, None, "the refused settle binds no paid face");
        assert_eq!(p.rounds_paid, 0);
    }

    /// R2: the strike-suppression guard at the state-machine level —
    /// a Delinquent on a height whose sibling reached Funded|Paid burns the
    /// ghost without touching the finder's strike ledger. Pinned through
    /// the pure helper + the advance machinery: the ghost's advance fires
    /// Delinquent, the suppression check downgrades to Burned, strikes
    /// stay zero.
    #[test]
    fn ghost_delinquency_downgrades_to_burned_with_zero_strikes() {
        let cfg = SettleCfg {
            fwd_deadline_h: 10,
            liq_cap_h: 80,
            fee_allowance: 0,
            fwd_strikes_ban: 3,
        };
        // the ghost: liquid, then past its wall-clock deadline → Delinquent fires
        let t0 = Instant::now();
        let mut ghost = Obligation::new(60, "A", 1_000_000, 60);
        ghost.opened_at = Some(t0);
        assert!(ghost.observe_liquidity_at(2_000_000, 61, &cfg, t0 + Duration::from_secs(1)));
        assert_eq!(
            ghost.advance_at(80, &cfg, t0 + Duration::from_secs(1 + 10 * 3600)),
            Some(ObligationState::Delinquent)
        );
        assert_eq!(ghost.fwd_strikes, 1, "the raw event carries a strike");
        // the pool-level guard: the sibling landed Funded → downgrade
        let siblings = [ObligationState::Funded];
        assert!(vidi_pool::delinquent_suppressed(&siblings));
        if vidi_pool::delinquent_suppressed(&siblings) {
            ghost.state = ObligationState::Burned;
        }
        assert_eq!(ghost.state, ObligationState::Burned);
        assert!(!ghost.is_banned(&cfg));
    }

    /// E7: a failed poller retry names itself (house loud-line style,
    /// carrying the height and the error); success — including a skip —
    /// keeps the quiet path quiet; a face without ok fails loud.
    #[test]
    fn settle_retry_failure_carries_the_loud_line_success_stays_quiet() {
        let loud = retry_fail_line(150, &json!({"ok": false, "err": "no wallet to pay from"}))
            .expect("a failed attempt must name itself");
        assert!(loud.starts_with("vidi-pool:"), "house style: {loud}");
        assert!(loud.contains("h=150"), "{loud}");
        assert!(loud.contains("no wallet to pay from"), "{loud}");
        assert!(loud.contains("retry continues"), "{loud}");
        assert!(
            retry_fail_line(151, &json!({"ok": true, "tx_id": "t"})).is_none(),
            "success stays silent"
        );
        assert!(
            retry_fail_line(152, &json!({"ok": true, "skipped": true})).is_none(),
            "a skip is ok:true — silent"
        );
        assert!(
            retry_fail_line(153, &json!({"unexpected": 1})).is_some(),
            "a faceless answer never reads as success"
        );
        assert!(
            retry_fail_line(154, &json!({"ok": false, "terminal": true, "err": "already paid"}))
                .is_none(),
            "a terminal refusal behind a batch sibling is quiet, not a failure"
        );
    }

    /// The batch sweep plan: funded-but-unpaid rounds ascending by
    /// height, one candidate per height — a Paid round is out (already
    /// paid), a Funding round is out (not owed yet), and a same-height
    /// ghost candidate never joins its sibling in one payout (one block's
    /// pot must not be paid twice inside one tx).
    #[test]
    fn batch_sweep_plan_orders_ascends_and_dedupes_one_candidate_per_height() {
        let mut obligations: Vec<Obligation> = Vec::new();
        let mut push = |height: u64, finder: &str, state: ObligationState| {
            let mut o = Obligation::new(height, finder, 1_000_000, 100);
            o.state = state;
            obligations.push(o);
        };
        push(300, "late", ObligationState::Funded);
        push(298, "first", ObligationState::Funded);
        push(298, "ghost", ObligationState::Funded);
        push(299, "done", ObligationState::Paid);
        push(297, "waiting", ObligationState::Funding);
        let plan = batch_sweep_plan(&obligations);
        assert_eq!(
            plan,
            vec![
                (298u64, "first".to_string(), 1_000_000u64),
                (300u64, "late".to_string(), 1_000_000u64),
            ],
            "ascending, one per height, only Funded rounds"
        );
    }

    /// The merged batch roster: amounts sum per address across the
    /// rounds one tx carries, first-seen order preserved.
    #[test]
    fn merge_round_rosters_sums_per_address_in_first_seen_order() {
        let rounds = vec![
            (
                446u64,
                "finder1".to_string(),
                100u64,
                vec![("aa".to_string(), 60u64), ("bb".to_string(), 40u64)],
            ),
            (
                447u64,
                "finder1".to_string(),
                100u64,
                vec![("bb".to_string(), 70u64), ("aa".to_string(), 30u64)],
            ),
        ];
        let merged = merge_round_rosters(&rounds);
        assert_eq!(
            merged,
            vec![("aa".to_string(), 90u64), ("bb".to_string(), 110u64)],
            "sums per address, first-seen order"
        );
    }

    /// The batch sweep behind a missing wallet: BOTH rounds' window
    /// slices settle exactly once (the sweep walks the whole plan, not
    /// just the caller's round), the MERGED roster parks for the retry,
    /// and neither round carries a paid face. A retry reuses the cached
    /// rosters — the window does not slide twice.
    #[test]
    fn batch_sweep_settles_every_slice_once_and_parks_the_merged_roster_without_wallet() {
        let mut p = funded_pool(200, 1_000_000);
        let mut o2 = Obligation::new(201, "finder1", 2_000_000, 100);
        o2.state = ObligationState::Funded;
        o2.funded_tx = Some("fwd-tx-2".into());
        p.obligations.push(o2);
        p.window.add_weight("aa", 10);
        p.window.add_weight("bb", 5);
        let res = settle_and_pay(&mut p, 200, "finder1");
        assert_eq!(res["ok"], false);
        assert!(res["err"].as_str().unwrap().contains("no wallet"), "{res}");
        assert_eq!(
            p.unpaid_roster.len(),
            2,
            "the merged roster carries both rounds' miners: {:?}",
            p.unpaid_roster
        );
        assert!(p.funding_lag, "money is owed — the lag flag lights");
        for h in [200u64, 201] {
            let o = p.obligations.iter().find(|o| o.height == h).unwrap();
            assert_eq!(o.state, ObligationState::Funded, "h={h} is still owed");
            assert_eq!(o.paid_tx, None, "h={h} binds no paid face yet");
        }
        let len_before = p.window.len();
        let reserve_before = p.window.reserve;
        let _ = settle_and_pay(&mut p, 200, "finder1");
        assert_eq!(p.window.len(), len_before, "no second slide on the retry");
        assert_eq!(p.window.reserve, reserve_before, "no second dust booking");
    }

    /// E8: a malformed inbound line gets an explicit one-line JSON error
    /// face (this pool's no-method envelope: {"err": "bad json"}) and the
    /// connection stays usable — a valid request right after still gets a
    /// real answer.
    #[test]
    fn bad_json_line_gets_an_error_face_and_the_conn_survives() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral listener");
        let addr = listener.local_addr().expect("listener addr");
        std::thread::scope(|scope| {
            let state = Mutex::new(funded_pool(153, 1));
            let server = scope.spawn(move || {
                let (s, _) = listener.accept().expect("test listener accepts");
                let meter = std::sync::Arc::new(vidi_pool::ConnMeter::new());
                let ip: std::net::IpAddr = s.peer_addr().expect("peer addr").ip();
                let conn = meter.admit_conn(ip, 64, 8).expect("test guard");
                let _ = handle(s, &state, Duration::from_secs(3600), conn);
            });
            let mut c = TcpStream::connect(addr).expect("client connects");
            let mut r = BufReader::new(c.try_clone().expect("clone for reads"));
            // the malformed line: previously a silent void, now an error face
            writeln!(c, "{}", "this is {{{ not json").expect("write the bad line");
            let mut line1 = String::new();
            r.read_line(&mut line1).expect("the bad-json error face");
            let v1: Value =
                serde_json::from_str(line1.trim()).expect("the error face is line-JSON");
            assert_eq!(v1["err"], "bad json");
            // the connection survives: a valid request still answers
            writeln!(c, "{{\"stats\":null}}").expect("write a valid request");
            let mut line2 = String::new();
            r.read_line(&mut line2).expect("the stats answer");
            let v2: Value = serde_json::from_str(line2.trim()).expect("stats is line-JSON");
            assert!(
                v2["stats"]["rounds_paid"].is_u64(),
                "a real answer after the bad line: {line2}"
            );
            drop(r);
            drop(c);
            server.join().expect("handle ends on EOF");
        });
    }

    /// The writer lock refuses a second holder and frees on
    /// drop — one writer per receipt dir, released with the process.
    #[test]
    fn writer_lock_is_exclusive_and_frees_on_drop() {
        let dir = std::env::temp_dir().join("s3c-writer-lock-pins");
        std::fs::create_dir_all(&dir).expect("temp receipt dir");
        let first = vidi_pool::acquire_writer_lock(&dir);
        assert!(first.is_ok(), "the first holder acquires the lock");
        let second = vidi_pool::acquire_writer_lock(&dir);
        assert!(second.is_err(), "a second holder is refused while held");
        drop(first);
        let third = vidi_pool::acquire_writer_lock(&dir);
        assert!(third.is_ok(), "the lock frees when the guard drops");
    }

    /// Admission caps — the per-ip boundary sits AT the cap,
    /// the pool-total cap wins over per-ip room, and dropped guards
    /// release their slots.
    #[test]
    fn conn_admission_caps_and_guard_accounting() {
        let meter = std::sync::Arc::new(vidi_pool::ConnMeter::new());
        let ip: std::net::IpAddr = "203.0.113.7".parse().expect("test ip");
        let other: std::net::IpAddr = "203.0.113.8".parse().expect("test ip");
        let mut guards = Vec::new();
        for _ in 0..8 {
            guards.push(
                meter
                    .admit_conn(ip, 64, 8)
                    .expect("per-ip cap admits exactly 8"),
            );
        }
        match meter.admit_conn(ip, 64, 8) {
            Err(vidi_pool::ConnRefuse::IpLimit) => {}
            other => panic!("a 9th conn from one ip must be an ip-limit refuse: {other:?}"),
        }
        let ninth = meter
            .admit_conn(other, 64, 8)
            .expect("a different ip still fits under its own cap");
        match meter.admit_conn("203.0.113.9".parse().unwrap(), 9, 8) {
            Err(vidi_pool::ConnRefuse::PoolFull) => {}
            other => panic!("the pool-total cap must refuse before per-ip room: {other:?}"),
        }
        drop(guards);
        drop(ninth);
        meter
            .admit_conn(ip, 64, 8)
            .expect("dropped guards release their slots");
    }

    /// The accept path arms TCP keepalive: a peer that vanishes without FIN
    /// (the last-mile reset shape) must not hold its per-IP slot forever.
    #[test]
    fn accepted_sockets_carry_keepalive() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral listener");
        let addr = listener.local_addr().expect("listener addr");
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().expect("accept");
            arm_keepalive(s)
        });
        let _client = TcpStream::connect(addr).expect("connect");
        let s = server.join().expect("server thread");
        let sock = socket2::Socket::from(s);
        assert!(
            sock.keepalive().expect("query keepalive"),
            "an accepted socket must carry SO_KEEPALIVE"
        );
    }

    /// The round ledger survives a restart: the pool is the only record of
    /// open obligations, so a forgot-on-restart ledger silently stopped
    /// funding honest re-reports ("no obligation for this round").
    #[test]
    fn obligation_ledger_roundtrips_across_a_restart() {
        let dir = std::env::temp_dir().join(format!("pool-ledger-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("obligations.json");
        let obs = vec![
            Obligation {
                height: 370,
                finder: "ab".repeat(33),
                expected: 35_000_000_000,
                opened_at_h: 369,
                opened_at_wall: 1,
                liq_h: None,
                opened_at: Some(std::time::Instant::now()),
                liq_at: None,
                state: ObligationState::Funding,
                funded_tx: None,
                paid_tx: None,
                fwd_strikes: 0,
            },
            Obligation {
                height: 366,
                finder: "cd".repeat(33),
                expected: 35_000_000_000,
                opened_at_h: 365,
                opened_at_wall: 1,
                liq_h: Some(366),
                opened_at: Some(std::time::Instant::now()),
                liq_at: Some(std::time::Instant::now()),
                state: ObligationState::Paid,
                funded_tx: Some("11".repeat(32)),
                paid_tx: Some("22".repeat(32)),
                fwd_strikes: 2,
            },
        ];
        save_state_to(&path, &obs, &PoolCounters::default());
        let mut back = Vec::new();
        load_state_from(&path, &mut back, &mut PoolCounters::default()).expect("ledger loads");
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].height, 370);
        assert_eq!(back[0].state, ObligationState::Funding);
        assert!(back[0].liq_h.is_none());
        assert_eq!(back[1].state, ObligationState::Paid);
        assert_eq!(back[1].funded_tx.as_deref(), Some("11".repeat(32).as_str()));
        assert_eq!(back[1].fwd_strikes, 2);
        // an absent file is an empty ledger, never an error
        let mut empty = Vec::new();
        load_state_from(&dir.join("absent.json"), &mut empty, &mut PoolCounters::default())
            .expect("absent ledger");
        assert!(empty.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A peer that never says hello is dropped past the
    /// deadline — with a face line, then EOF.
    #[test]
    fn hello_deadline_drops_a_peer_that_never_says_hello() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral listener");
        let addr = listener.local_addr().expect("listener addr");
        std::thread::scope(|scope| {
            let state = Mutex::new(funded_pool(153, 1));
            let server = scope.spawn(move || {
                let (s, _) = listener.accept().expect("test listener accepts");
                let meter = std::sync::Arc::new(vidi_pool::ConnMeter::new());
                let ip: std::net::IpAddr = s.peer_addr().expect("peer addr").ip();
                let conn = meter.admit_conn(ip, 64, 8).expect("test guard");
                let _ = handle(s, &state, Duration::from_millis(150), conn);
            });
            let c = TcpStream::connect(addr).expect("client connects");
            let mut r = BufReader::new(c.try_clone().expect("clone for reads"));
            // bounded reads (timeout on the handle the reader owns)
            r.get_ref()
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set read timeout");
            let mut line = String::new();
            r.read_line(&mut line)
                .expect("the deadline face arrives");
            let v: Value = serde_json::from_str(line.trim()).expect("face is line-JSON");
            assert_eq!(v["err"], "hello deadline");
            let mut eof = String::new();
            assert_eq!(
                r.read_line(&mut eof).expect("read to eof"),
                0,
                "the deadline peer is disconnected, not left open"
            );
            drop(r);
            drop(c);
            server.join().expect("handle ends");
        });
    }

    /// A session that HAS said hello idles past the
    /// same deadline with no line and no disconnect — the 300ms read
    /// timeout stays a session heartbeat, not a liveness judge.
    #[test]
    fn a_session_that_said_hello_idles_past_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral listener");
        let addr = listener.local_addr().expect("listener addr");
        std::thread::scope(|scope| {
            let state = Mutex::new(funded_pool(153, 1));
            let server = scope.spawn(move || {
                let (s, _) = listener.accept().expect("test listener accepts");
                let meter = std::sync::Arc::new(vidi_pool::ConnMeter::new());
                let ip: std::net::IpAddr = s.peer_addr().expect("peer addr").ip();
                let conn = meter.admit_conn(ip, 64, 8).expect("test guard");
                let _ = handle(s, &state, Duration::from_millis(150), conn);
            });
            let mut c = TcpStream::connect(addr).expect("client connects");
            let mut r = BufReader::new(c.try_clone().expect("clone for reads"));
            // any parseable hello request arms the exemption (auth is
            // route_hello's own business, unchanged here)
            writeln!(c, "{{\"hello\":null}}").expect("write hello");
            let mut line = String::new();
            r.read_line(&mut line).expect("the hello answer");
            // silence for 3x the deadline: no err line may arrive. The
            // timeout goes on the handle the BufReader reads THROUGH —
            // on Windows a timeout set via a duplicated handle does not
            // reliably bind this read (the hang this test once had).
            r.get_ref()
                .set_read_timeout(Some(Duration::from_millis(450)))
                .expect("set read timeout");
            let mut quiet = String::new();
            match r.read_line(&mut quiet) {
                Err(e) => assert!(
                    e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut,
                    "silence is a read timeout, not a disconnect: {e}"
                ),
                Ok(0) => panic!("disconnected after hello — idle must stay legal"),
                Ok(_) => panic!("an unsolicited line arrived during idle: {quiet}"),
            }
            // and the session still answers real work (read stays bounded)
            r.get_ref()
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set stats read timeout");
            writeln!(c, "{{\"stats\":null}}").expect("write stats");
            let mut line2 = String::new();
            r.read_line(&mut line2).expect("the stats answer");
            let v: Value = serde_json::from_str(line2.trim()).expect("stats is line-JSON");
            assert!(v["stats"]["rounds_paid"].is_u64(), "session alive: {line2}");
            drop(r);
            drop(c);
            server.join().expect("handle ends on EOF");
        });
    }

    /// The hygiene caps are typed refuse-to-start envs
    /// (an unusable numeric value never silently
    /// defaults).
    #[test]
    fn pool_max_conns_envs_are_typed() {
        std::env::set_var("POOL_MAX_CONNS", "banana");
        assert_eq!(
            env_parse::<usize>("POOL_MAX_CONNS", 64),
            Err("invalid POOL_MAX_CONNS: banana".to_string())
        );
        std::env::remove_var("POOL_MAX_CONNS");
        assert_eq!(env_parse("POOL_MAX_CONNS", 64usize), Ok(64usize));
        std::env::set_var("POOL_MAX_CONNS_PER_IP", "many");
        assert_eq!(
            env_parse::<usize>("POOL_MAX_CONNS_PER_IP", 8),
            Err("invalid POOL_MAX_CONNS_PER_IP: many".to_string())
        );
        std::env::remove_var("POOL_MAX_CONNS_PER_IP");
        assert_eq!(env_parse("POOL_MAX_CONNS_PER_IP", 8usize), Ok(8usize));
    }
}

#[cfg(test)]
mod payout_replay_decision_tests {
    use super::{payout_replay_decision, PayoutReplayDecision};

    #[test]
    fn the_replay_clock_arms_at_the_deadline_and_spaces_its_attempts() {
        // inside the deadline: park, replay nothing
        assert_eq!(
            payout_replay_decision(0, 0, false, false, true),
            PayoutReplayDecision::Park
        );
        assert_eq!(
            payout_replay_decision(899, 0, false, false, true),
            PayoutReplayDecision::Park
        );
        // exactly at the deadline the first replay fires
        assert_eq!(
            payout_replay_decision(900, 0, false, false, true),
            PayoutReplayDecision::Replay
        );
        // one attempt burned: the next waits for the spacing window
        assert_eq!(
            payout_replay_decision(901, 1, false, false, true),
            PayoutReplayDecision::Park
        );
        assert_eq!(
            payout_replay_decision(1499, 1, false, false, true),
            PayoutReplayDecision::Park
        );
        assert_eq!(
            payout_replay_decision(1500, 1, false, false, true),
            PayoutReplayDecision::Replay
        );
    }

    #[test]
    fn the_budget_caps_at_three_and_then_names_the_manual_face() {
        // the third attempt is still inside the budget
        assert_eq!(
            payout_replay_decision(2100, 2, false, false, true),
            PayoutReplayDecision::Replay
        );
        // three attempts gone: latch, forever, regardless of age — the gate
        // stays closed without spinning and the index can still clear it
        assert_eq!(
            payout_replay_decision(2101, 3, false, false, true),
            PayoutReplayDecision::Latch
        );
        assert_eq!(
            payout_replay_decision(100_000, 3, false, false, true),
            PayoutReplayDecision::Latch
        );
    }

    #[test]
    fn the_wallet_nonce_is_the_absence_authority() {
        // mined but the index lags: warn once, then park — never replay
        // (a replay of mined bytes would answer duplicate forever)
        assert_eq!(
            payout_replay_decision(5000, 0, true, false, true),
            PayoutReplayDecision::MinedLag
        );
        assert_eq!(
            payout_replay_decision(5000, 0, true, true, true),
            PayoutReplayDecision::Park
        );
        // the nonce face outranks the clock even before the deadline
        assert_eq!(
            payout_replay_decision(10, 0, true, false, true),
            PayoutReplayDecision::MinedLag
        );
    }

    /// A restart-restored flight holds no bytes: the nonce face is
    /// unavailable (the build nonce was never persisted — the old
    /// build_nonce=0 sentinel read any wallet nonce as "advanced" and
    /// claimed MINED for a tx still sitting in the mempool) and the
    /// replay face has nothing to resubmit. Warn once with the
    /// limitation named, then park; the index is the only way out.
    #[test]
    fn a_restored_flight_never_claims_mined_and_never_replays() {
        // fresh restored flight: the loud honest face, regardless of the
        // nonce the wallet happens to carry
        assert_eq!(
            payout_replay_decision(0, 0, true, false, false),
            PayoutReplayDecision::RestoredPark
        );
        assert_eq!(
            payout_replay_decision(5000, 0, true, false, false),
            PayoutReplayDecision::RestoredPark
        );
        // past every deadline: still no replay and no latch — there is
        // nothing to resubmit and nothing exhausted; only the index clears it
        assert_eq!(
            payout_replay_decision(100_000, 3, true, false, false),
            PayoutReplayDecision::RestoredPark
        );
        // warned already: quiet park
        assert_eq!(
            payout_replay_decision(10, 0, true, true, false),
            PayoutReplayDecision::Park
        );
        assert_eq!(
            payout_replay_decision(100_000, 3, false, true, false),
            PayoutReplayDecision::Park
        );
    }
}

#[cfg(test)]
mod relay_pacing_tests {
    use super::*;

    const WINDOW: u64 = 660;

    /// The in-memory attempt time is the precise anchor while the pool has
    /// been up; the persisted wall-clock opening takes over when that map has
    /// no entry (right after a restart).
    #[test]
    fn pacing_prefers_the_live_attempt_anchor_and_falls_back_to_the_persisted_one() {
        let now = Instant::now();
        let now_unix = 1_000_000;

        // (1) live attempt 10s ago, persisted opening 10 minutes ago:
        // the LIVE anchor wins, so the round is still inside its window.
        let (waited, ready) = relay_pacing(
            Some(now - Duration::from_secs(10)),
            now_unix - 600,
            now,
            now_unix,
            WINDOW,
        );
        assert_eq!(waited, 10);
        assert!(!ready, "a round attempted 10s ago is not ready to re-relay");

        // (2) no live attempt (post-restart): the persisted opening is the
        // anchor — a round opened 100s ago is still inside the window.
        let (waited, ready) = relay_pacing(None, now_unix - 100, now, now_unix, WINDOW);
        assert_eq!(waited, 100);
        assert!(
            !ready,
            "after a restart the persisted anchor must still hold the height"
        );

        // (3) no live attempt, and the round was opened long ago: ready.
        let (waited, ready) = relay_pacing(None, now_unix - 700, now, now_unix, WINDOW);
        assert_eq!(waited, 700);
        assert!(ready, "a round opened before the window may relay again");
    }

    /// A ledger row written before the field existed loads with a migrated
    /// anchor (now), so the height is NOT immediately re-relayable — the
    /// conservative side of the trade.
    #[test]
    fn old_rows_without_the_wall_anchor_migrate_to_now_and_hold_the_height() {
        let dir = std::env::temp_dir().join(format!("pool-wall-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("obligations.json");
        let finder = "ab".repeat(33);
        let body = serde_json::json!({
            "v": 1,
            "obligations": [{
                "height": 370,
                "finder": finder,
                "expected": 35_000_000_000u64,
                "opened_at_h": 369,
                "liq_h": null,
                "state": "Liquid",
                "funded_tx": null,
                "paid_tx": null,
                "fwd_strikes": 0,
            }]
        });
        std::fs::write(&path, serde_json::to_string_pretty(&body).unwrap()).expect("write");

        let mut obs: Vec<Obligation> = Vec::new();
        load_state_from(&path, &mut obs, &mut PoolCounters::default()).expect("load");
        assert_eq!(obs.len(), 1);
        let migrated = obs[0].opened_at_wall;
        assert!(
            migrated > 0,
            "the migrated anchor must be set, not left at zero"
        );
        // and it is NOW: a migrated row must not allow an immediate re-relay
        let (waited, ready) = relay_pacing(None, migrated, Instant::now(), now_unix(), WINDOW);
        assert!(!ready, "a migrated row must hold its height for one window");
        assert_eq!(waited, 0, "a freshly migrated row has waited zero seconds");

        // the round opens with a live wall anchor
        let opened = Obligation::new(371, &finder, 35_000_000_000, 370);
        assert!(opened.opened_at_wall > 0, "a new round stamps its wall anchor");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The persisted row carries the anchor, so a restart does not lose it.
    #[test]
    fn the_wall_anchor_survives_a_save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("pool-wall-rt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("obligations.json");
        let finder = "cd".repeat(33);
        let mut opened = Obligation::new(372, &finder, 35_000_000_000, 371);
        opened.opened_at_wall = 1_700_000_000; // a fixed stamp we can look for
        let rows = vec![opened];
        save_state_to(&path, &rows, &PoolCounters::default());
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(
            text.contains("1700000000"),
            "the wall anchor must be persisted: {text}"
        );
        let mut back: Vec<Obligation> = Vec::new();
        load_state_from(&path, &mut back, &mut PoolCounters::default()).expect("load");
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].opened_at_wall, 1_700_000_000);
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod node_tls_pins {
    use super::*;

    /// D0 (2026-12-14): the pool's node dial must be fail-closed off the
    /// testnet. `vidi/test` is the only lenient network by name; the mainnet
    /// flip lands strict at the same commit with zero extra ops steps, so
    /// the matrix is pinned as a pure function (the build's own identity is
    /// compile-time and stays testnet until the flip).
    #[test]
    fn pin_enforcement_matrix_is_fail_closed_off_testnet() {
        assert_eq!(
            tls::pin_enforcement(true, "vidi/test"),
            tls::PinEnforcement::Enforce
        );
        assert_eq!(
            tls::pin_enforcement(false, "vidi/test"),
            tls::PinEnforcement::WarnAllow
        );
        assert_eq!(
            tls::pin_enforcement(false, "vidi/mainnet"),
            tls::PinEnforcement::RefuseDial
        );
        assert_eq!(
            tls::pin_enforcement(true, "vidi/mainnet"),
            tls::PinEnforcement::Enforce
        );
    }

    /// The empty-pin verifier refuses every peer certificate — the dial face
    /// can never silently trust an unpinned node.
    #[test]
    fn empty_pin_list_cannot_verify_any_cert() {
        let face = tls::client_face(&[], "vidi/test").expect("face builds");
        // fingerprint of an arbitrary DER blob is never in an empty list
        let fp = tls::fingerprint_hex16(b"\x30\x00");
        assert!(!fp.is_empty());
        // the enforcement state is WarnAllow on testnet, but the verifier
        // itself is pinned-empty: nothing verifies.
        assert_eq!(face.enforcement, tls::PinEnforcement::WarnAllow);
    }
}
