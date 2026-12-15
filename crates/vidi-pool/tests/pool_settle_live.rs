// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Settlement live-fire drill: the v0.4 pool with POOL_SETTLE=on against a
//! replica v0.3 node — the full settlement money path on a real chain (spare ports,
//! temp dirs; nothing touches the fleet).
//!
//! Phase A (happy path, one committed finder):
//!   committed hello → shares → the finder mines a block (hit through the
//!   pool opens the obligation) → a SECOND block carries the finder's seal,
//!   so the escrow releases and the forwarding clock starts AT LIQUIDITY →
//!   the finder forwards (a real transfer tx, landed on chain) → {"fwd"} →
//!   the pool verifies it L2 (acct two-signal; no index in this drill) →
//!   settles the PPLNS window → pays ONE batch from the pool wallet → the
//!   receipt file lands, the roster conserves the pot, the finder is paid.
//! Phase B (delinquent finder): a committed finder goes liquid and never
//!   forwards — the deadline fires, the window work is forfeited, one
//!   strike lands, and the honest miner's work survives in the window.
//! Uncommitted finders (synthetic addresses riding extra blocks) sit
//! Expired: no payout, no penalty, exactly as the r2 ruling fixed.

use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, encode_seal_v03, merkle_root,
    pow_seed_v03, seal_leaf, seal_msg_bytes, AssembleParams, BodyV03, SealV03,
};

mod common;

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn tempdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("settle-{tag}-{}", nanos));
    fs::create_dir_all(&d).unwrap();
    d
}

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_listening_port(stdout_path: &Path, marker: &str, stderr_path: &Path, cap_secs: u64) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    let tail = |p: &Path| -> String {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .rev()
            .take(20)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    };
    loop {
        if let Ok(text) = std::fs::read_to_string(stdout_path) {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix(marker) {
                    let addr = rest.split_whitespace().next().unwrap_or("").trim();
                    if !addr.is_empty() {
                        return addr.to_string();
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            panic!(
                "'{marker}' never appeared within {cap_secs}s — stdout tail:\n{}\n--- stderr tail:\n{}",
                tail(stdout_path),
                tail(stderr_path)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn rpc(addr: &str, body: &str) -> Value {
    // the replica node's RPC plane is TLS-only on mainnet (pin-first dial);
    // the pool listener itself stays line-JSON plaintext
    if common::is_node(addr) {
        return common::node_rpc(addr, body);
    }
    let s = TcpStream::connect(addr).expect("settle: connect");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut w = s.try_clone().unwrap();
    writeln!(w, "{body}").unwrap();
    w.flush().unwrap();
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(s);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    {
        use std::io::Read as _;
        loop {
            let mut sink = [0u8; 4096];
            match reader.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    serde_json::from_str(line.trim()).expect("settle: decode")
}

/// One connection carrying several request lines — hello and the
/// accounting verb it authorizes must share a socket.
fn rpc_session(addr: &str, lines: &[String]) -> Vec<Value> {
    let s = TcpStream::connect(addr).expect("settle: session connect");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut w = s.try_clone().unwrap();
    let mut reader = BufReader::new(s);
    let mut out = Vec::new();
    for body in lines {
        writeln!(w, "{body}").unwrap();
        w.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        out.push(serde_json::from_str(line.trim()).expect("settle: session decode"));
    }
    out
}

/// A minimal line-JSON index stand-in. The pool's per-tx L1 face
/// only reads `tx_r.tx.from/to/amount`; the watcher reads `addr_r.events`.
/// The backing set is armed AFTER the funding tx lands (a real index loads a
/// ledger at startup), which keeps the drill deterministic.
fn spawn_fake_index() -> (String, Arc<Mutex<Vec<Value>>>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("settle: fake index bind");
    let addr = l.local_addr().expect("settle: fake index addr").to_string();
    let txs: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let txs_t = txs.clone();
    std::thread::spawn(move || {
        for st in l.incoming() {
            let Ok(st) = st else { break };
            let mut r = BufReader::new(st.try_clone().expect("settle: fake index clone"));
            let mut line = String::new();
            if r.read_line(&mut line).is_err() {
                continue;
            }
            let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
            let resp = if let Some(t) = req.get("tx") {
                let id = t["id"].as_str().unwrap_or("");
                let found = txs_t
                    .lock()
                    .expect("settle: index txs")
                    .iter()
                    .find(|x| x["tx_id"].as_str() == Some(id))
                    .cloned();
                match found {
                    Some(x) => serde_json::json!({"tx_r": {"found": true,
                        "tx": {"from": x["from"], "to": x["to"], "amount": x["amount"]}}}),
                    None => serde_json::json!({"tx_r": {"found": false}}),
                }
            } else if let Some(a) = req.get("addr") {
                let want_to = a["a"].as_str().unwrap_or("");
                let evs: Vec<Value> = txs_t
                    .lock()
                    .expect("settle: index txs")
                    .iter()
                    .filter(|x| x["to"].as_str() == Some(want_to))
                    .map(|x| {
                        serde_json::json!({"height": x["height"], "dir": "in",
                            "kind": "send", "amount": x["amount"],
                            "counterparty": x["from"], "tx": x["tx_id"]})
                    })
                    .collect();
                serde_json::json!({"addr_r": {"addr": want_to, "events": evs}})
            } else {
                serde_json::json!({"err": "bad request"})
            };
            let mut w = st;
            let _ = w.write_all(format!("{resp}\n").as_bytes());
            let _ = w.flush();
        }
    });
    (addr, txs)
}

fn rpc_line(addr: &str, body: &str) -> Value {
    // one-off line read without the EOF drain (the pool answers one line
    // per request and keeps the connection open)
    let s = TcpStream::connect(addr).expect("settle: connect");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut w = s.try_clone().unwrap();
    writeln!(w, "{body}").unwrap();
    w.flush().unwrap();
    let mut reader = BufReader::new(s);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).expect("settle: decode")
}

fn addr33(fill: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = fill;
    }
    a
}

/// Assemble one block against the node's template (optional seal faces ride
/// the body) and return (height, face bytes, header hash). No submission.
fn assemble_one(
    node_rpc: &str,
    finder33: [u8; 33],
    seals: &[SealV03],
) -> (u64, Vec<u8>, [u8; 32]) {
    let tip: Value = rpc(node_rpc, "{\"tip\":null}");
    let _ = tip["tip"]["height"].as_u64().unwrap();
    // draft the template on the node, carrying our seal faces so the state
    // root covers them
    let seals_hex: Vec<String> = seals
        .iter()
        .map(|s| to_hex(&encode_seal_v03(s).unwrap()))
        .collect();
    let tpl = rpc(
        node_rpc,
        &serde_json::json!({"template": {"miner": to_hex(&finder33), "seals": seals_hex}})
            .to_string(),
    );
    let t = &tpl["template"];
    let height = t["height"].as_u64()
        .unwrap_or_else(|| panic!("settle: template response lacks height: {tpl}"));
    let prev = hex_to_bytes(t["prev"].as_str().unwrap()).unwrap();
    let mut prev32 = [0u8; 32];
    prev32.copy_from_slice(&prev);
    let state_root = match t["state_root"].as_str() {
        Some(s) if !s.is_empty() => {
            let b = hex_to_bytes(s).unwrap();
            let mut a = [0u8; 32];
            a.copy_from_slice(&b);
            Some(a)
        }
        _ => None,
    };
    let echo_seals: Vec<String> = t["seals_echo"]
        .as_array()
        .map(|a| a.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect())
        .unwrap_or_default();
    let params = AssembleParams {
        height,
        prev: prev32,
        // the ts rule is strictly increasing: never reuse the previous
        // block's second (two blocks mined within one wall-clock second)
        ts: t["prev_ts"].as_u64().unwrap_or(0).max(now_unix()) + 1,
        bits: t["bits"].as_u64().unwrap() as u8,
        miner: finder33,
        state_root,
        base_fee: t["base_fee"].as_u64().unwrap_or(0),
        fee_burned: t["fee_burned"].as_u64().unwrap_or(0),
    };
    let body_seals: Vec<tnet_core::v03::SealV03> = echo_seals
        .iter()
        .filter_map(|h| {
            let bytes = hex_to_bytes(h).ok()?;
            // decode via the wire face round-trip: rebuild from raw fields
            // is unnecessary — the accept path re-decodes the body seals;
            // hand it the decoded face
            tnet_core::v03::decode_seal_v03(&bytes).ok()
        })
        .collect();
    // fee era: the template prices header fee_burned over ITS txs, so the
    // body must carry the SAME txs — an empty body under a tx-bearing
    // header is a fail-closed mismatch on the node (applied charges 0 !=
    // header fee_burned). The funding-landing block below already builds
    // this way; the helper now matches it.
    let txs_hex: Vec<String> = t["txs"]
        .as_array()
        .map(|a| a.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect())
        .unwrap_or_default();
    let body_txs: Vec<tnet_core::v03::TxV03> = txs_hex
        .iter()
        .filter_map(|h| tnet_core::v03::decode_tx_v03(&hex_to_bytes(h).ok()?).ok())
        .collect();
    assert_eq!(
        body_txs.len(),
        txs_hex.len(),
        "every template tx must decode into the body (a silent drop would \
         break the fee_burned match)"
    );
    let body = BodyV03 {
        txs: body_txs,
        seals: body_seals,
        vouches: Vec::new(),
    };
    let mut block = assemble_block(&params, &body).unwrap();
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).unwrap();
    let face = encode_block_v03(&block).unwrap();
    let hash = block_hash_v03(&block).unwrap();
    (height, face, hash)
}

/// Mine one block through the pool: assemble → hit. Returns (height, hash).
fn mine_through_pool(
    pool_addr: &str,
    node_rpc: &str,
    finder33: [u8; 33],
    seals: &[SealV03],
) -> (u64, [u8; 32]) {
    let (height, face, hash) = assemble_one(node_rpc, finder33, seals);
    let hit = rpc(pool_addr, &format!(r#"{{"hit":{{"face":"{}"}}}}"#, to_hex(&face)));
    if hit["hit"]["ok"].as_bool() != Some(true) {
        // diagnostic: the pool swallows the node's reason — ask the node
        // directly for the rejection text
        let direct = rpc(node_rpc, &format!(r#"{{"hit":{{"face":"{}"}}}}"#, to_hex(&face)));
        panic!(
            "settle: block h={height} rejected through the pool: {hit} — node says: {direct}"
        );
    }
    (height, hash)
}

/// Mine one block straight on the node (no pool relay). The pre-fund blocks
/// use this: they must NOT open pool obligations.
fn mine_direct(node_rpc: &str, finder33: [u8; 33], seals: &[SealV03]) -> (u64, [u8; 32]) {
    let (height, face, hash) = assemble_one(node_rpc, finder33, seals);
    let hit = rpc(node_rpc, &format!(r#"{{"hit":{{"face":"{}"}}}}"#, to_hex(&face)));
    assert_eq!(
        hit["hitr"]["ok"].as_bool(),
        Some(true),
        "settle: direct node hit h={height}: {hit}"
    );
    (height, hash)
}

/// A miner's seal over one block: claims that block's escrowed coinbase when
/// a later block carries it (the unregistered-miner inline-pk form).
fn seal_for(sk: &[u8], pk: &[u8], miner33: [u8; 33], h: u64, hash: [u8; 32]) -> SealV03 {
    let mut seal = SealV03 {
        carries_pk: true,
        miner: miner33,
        first_height: h,
        last_height: h,
        count: 1,
        block_root: merkle_root(&[seal_leaf(h, &hash)]),
        pk: Some(pk.to_vec()),
        sig: Vec::new(),
    };
    let msg = seal_msg_bytes(&seal).unwrap();
    seal.sig = tnet_core::keys::sign(sk, &msg).unwrap();
    seal
}

/// Pre-fund a committed finder on the fresh replica chain: two coinbases for
/// the finder, each released by a following block that carries its seal.
///
/// The bootstrap gate admits a committed finder's pool round only when the
/// finder's spendable balance covers the round's reward PLUS the fee margin
/// (POOL_FWD_FEE_ALLOWANCE). On a fresh chain the coinbase lands in escrow
/// and a single released coinbase equals the reward exactly — one margin
/// short — so the drill mines two sealed pairs, directly on the node (never
/// through the pool: no obligation opens for these heights).
fn prefund_finder(node_rpc: &str, sk: &[u8], pk: &[u8], miner33: [u8; 33], want: u64) {
    for _ in 0..2 {
        let (hc, hash_c) = mine_direct(node_rpc, miner33, &[]);
        let seal = seal_for(sk, pk, miner33, hc, hash_c);
        mine_direct(node_rpc, addr33(0x22), std::slice::from_ref(&seal));
    }
    let bal = acct_balance(node_rpc, &to_hex(&miner33));
    assert!(
        bal >= want,
        "pre-fund: finder balance {bal} must clear the bootstrap gate {want}"
    );
}

fn acct_balance(node_rpc: &str, addr_hex: &str) -> u64 {
    let a = rpc(node_rpc, &format!(r#"{{"acct":{{"a":"{}"}}}}"#, addr_hex));
    a["acct"]["balance"].as_u64().unwrap_or(0)
}

fn acct_nonce(node_rpc: &str, addr_hex: &str) -> u64 {
    let a = rpc(node_rpc, &format!(r#"{{"acct":{{"a":"{}"}}}}"#, addr_hex));
    a["acct"]["nonce"].as_u64().unwrap_or(0)
}

fn wait_for(mut cond: impl FnMut() -> bool, secs: u64, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    panic!("settle: condition never held within {secs}s: {what}");
}

#[test]
fn pool_settlement_money_path_on_replica_chain() {
    let exe_pool = env!("CARGO_BIN_EXE_vidi-pool");
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        manifest.join("../../../vidi-node/target/debug/vidid-genesis.exe"),
        manifest.join("../../../vidi-node/target/release/vidid-genesis.exe"),
    ];
    let exe_node = match std::env::var("VIDID_GENESIS_EXE") {
        Ok(p) if !p.is_empty() && PathBuf::from(&p).is_file() => PathBuf::from(p),
        _ => match candidates.iter().find(|p| p.is_file()) {
            Some(p) => p.to_path_buf(),
            None => {
                println!("settle: SKIPPED — no vidid-genesis build found (CI standalone run)");
                return;
            }
        },
    }
    .to_string_lossy()
    .into_owned();

    let dir = tempdir("all");
    let node_args = vec![
        "--mode".to_string(),
        "ordering".to_string(),
        "--data".to_string(),
        dir.join("node").to_string_lossy().into_owned(),
        "--rpc".to_string(),
        "127.0.0.1:0".to_string(),
        "--gossip".to_string(),
        "127.0.0.1:0".to_string(),
    ];
    let node_log = dir.join("node-stdout.log");
    let node = ChildGuard {
        child: Command::new(&exe_node)
            .args(&node_args)
            .env("TN_TEST_SKIP_GPU", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::from(File::create(&node_log).unwrap()))
            .stderr(Stdio::from(File::create(dir.join("node-stderr.log")).unwrap()))
            .spawn()
            .expect("settle: spawn node"),
    };
    let node_rpc = wait_listening_port(&node_log, "node rpc listening on ", &dir.join("node-stderr.log"), 60);
    // mainnet nodes are TLS-only: read the cert fingerprint off the node's
    // startup line and dial it pinned (the pool gets the same pin via env)
    let node_fp = common::wait_node_fingerprint(&node_log, &dir.join("node-stderr.log"), 60);
    common::arm_node_tls(&node_rpc, &node_fp);

    // pool wallet + two real miner keys
    let (wsk, wpk) = tnet_core::keys::keypair_from_seed(&[0xAAu8; 32]);
    let key_path = dir.join("pool-wallet.key");
    tnet_core::keys::bytes_save(&key_path, &wsk).unwrap();
    // the pool's load face refuses a wide-ACL key (the same gate the miner
    // and the wallet run) — harden at birth exactly like the wallet keygen,
    // or the settlement test cannot arm its own wallet on Windows
    harden_key_acl(&key_path).unwrap();

    let (sk1, pk1) = tnet_core::keys::keypair_from_seed(&[0xB1u8; 32]);
    let (sk2, pk2) = tnet_core::keys::keypair_from_seed(&[0xB2u8; 32]);
    // the node's acct verb and the tx faces speak hex66 — derive the pool
    // faces from the pks (addr_of_sk returns the display string)
    let addr1 = to_hex(&tnet_core::v03::addr_bytes_of_pk(&pk1));

    // The forward is attributed PER TX through the index; this
    // drill stands a minimal index in and arms it once the tx has landed.
    let (index_addr, index_txs) = spawn_fake_index();

    let receipt_dir = dir.join("receipts");
    let pool_out = dir.join("pool-stdout.log");
    let pool = ChildGuard {
        child: Command::new(exe_pool)
            .env("POOL_LISTEN", "127.0.0.1:0")
            .env("POOL_NODE", &node_rpc)
            .env("TN_NODE_TLS", "1")
            .env("TN_NODE_PIN", &node_fp)
            // isolate every persisted face into the scratch dir: a pool
            // that inherits the cargo cwd would restore a PREVIOUS run's
            // window and settle a roster carrying ghosts from it
            .env("POOL_WINDOW_FILE", dir.join("pool-window.json"))
            .env("POOL_STATE_FILE", dir.join("pool-obligations.json"))
            .env("POOL_ROSTER_FILE", dir.join("pool-rosters.json"))
            .env("POOL_SETTLE", "on")
            .env("POOL_INDEX", &index_addr)
            // the direct fwd path is under test here; the per-tx watcher
            // would race it to the same funding decision
            .env("POOL_WATCH", "off")
            .env("POOL_WALLET_KEY", &key_path)
            .env("POOL_POLL_S", "1")
            .env("POOL_TIP_TTL_S", "1")
            .env("POOL_FWD_DEADLINE_H", "3")
            .env("POOL_LIQ_CAP_H", "30")
            .env("POOL_FWD_FEE_ALLOWANCE", "1000000")
            .env("POOL_RECEIPT_DIR", &receipt_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(File::create(&pool_out).unwrap()))
            .stderr(Stdio::from(File::create(dir.join("pool-stderr.log")).unwrap()))
            .spawn()
            .expect("settle: spawn pool"),
    };
    let pool_addr = wait_listening_port(&pool_out, "vidi-pool listening on ", &dir.join("pool-stderr.log"), 60);

    // committed hellos (fwdcommit sig over DOM ‖ pk ‖ wallet_addr33)
    let wallet33 = tnet_core::v03::addr_bytes_of_pk(&wpk);
    let hello_line = |sk: &Vec<u8>, pk: &Vec<u8>| -> String {
        let sig = tnet_core::keys::sign(sk, b"vidi/pool/v0.3/hello").unwrap();
        let mut pre = b"vidi/pool/v0.4/fwdcommit".to_vec();
        pre.extend_from_slice(pk);
        pre.extend_from_slice(&wallet33);
        let fsig = tnet_core::keys::sign(sk, &pre).unwrap();
        format!(
            r#"{{"hello":{{"pk":"{}","sig":"{}","fwd_addr":"{}","fwd_sig":"{}"}}}}"#,
            to_hex(pk),
            to_hex(&sig),
            to_hex(&wallet33),
            to_hex(&fsig)
        )
    };
    let h1r = rpc_line(&pool_addr, &hello_line(&sk1, &pk1));
    assert_eq!(h1r["hello"]["ok"].as_bool(), Some(true), "hello1: {h1r}");
    assert_eq!(h1r["hello"]["committed"].as_bool(), Some(true), "hello1 committed: {h1r}");
    assert!(h1r["hello"]["share_bits"].is_u64(), "numeric share_bits: {h1r}");
    let _ = rpc_line(&pool_addr, &hello_line(&sk2, &pk2));

    // shares credited (digests meet the 1-bit share floor). Shares bind
    // to the connection's hello identity, so each share rides a
    // socket that first carries its own miner's hello.
    let miner1_hex = to_hex(&pk1);
    let miner2_hex = to_hex(&pk2);
    let share1 = format!(
        r#"{{"share":{{"seed":"aa","nonce":1,"height":0,"miner":"{miner1_hex}","pow_digest":"00ff","toks":"t1","logits_digest":"lg1"}}}}"#
    );
    let sr = &rpc_session(&pool_addr, &[hello_line(&sk1, &pk1), share1])[1];
    assert_eq!(sr["share"]["credited"].as_bool(), Some(true), "share1: {sr}");
    let share2 = format!(
        r#"{{"share":{{"seed":"bb","nonce":2,"height":0,"miner":"{miner2_hex}","pow_digest":"00ee","toks":"t2","logits_digest":"lg2"}}}}"#
    );
    let sr2 = &rpc_session(&pool_addr, &[hello_line(&sk2, &pk2), share2])[1];
    assert_eq!(sr2["share"]["credited"].as_bool(), Some(true), "share2: {sr2}");

    // ---- Pre-fund the committed finders -------------------------------
    // Both interview finders must clear the bootstrap gate before their
    // pool round can open (see prefund_finder). miner1 is pre-funded here,
    // at the start of Phase A; miner2 is done before Phase B needs it.
    let miner1_33 = tnet_core::v03::addr_bytes_of_pk(&pk1);
    let miner2_33 = tnet_core::v03::addr_bytes_of_pk(&pk2);
    let gate_need_1 = tnet_core::v03::coinbase_for(1).0.saturating_add(1_000_000);
    prefund_finder(&node_rpc, &sk1, &pk1, miner1_33, gate_need_1);
    // miner2 is pre-funded in the same breath: its Phase B round needs the
    // gate cleared too, and doing it now keeps Phase B's block height the
    // very next one after the funding-lading block (h4 == funded_height+1).
    prefund_finder(&node_rpc, &sk2, &pk2, miner2_33, gate_need_1);
    let bal_after_prefund = acct_balance(&node_rpc, &addr1);
    assert!(
        bal_after_prefund >= gate_need_1,
        "pre-fund balance {bal_after_prefund} must clear the gate {gate_need_1}"
    );

    // ---- Phase A: the happy money path --------------------------------
    // miner1 mines its first POOL round with its REAL address through the
    // pool → the obligation for that height opens (Funding)
    let (h1, hash1) = mine_through_pool(&pool_addr, &node_rpc, miner1_33, &[]);
    let miner33 = miner1_33;
    // a second block carries miner1's seal for h1 → escrow releases.
    // The BLOCK finder is a synthetic (uncommitted) address, so its own
    // round sits Expired — no pollution of the happy path.
    let seal = seal_for(&sk1, &pk1, miner33, h1, hash1);
    let (h2, _hash2) = mine_through_pool(&pool_addr, &node_rpc, addr33(0x22), std::slice::from_ref(&seal));
    assert_eq!(h2, h1 + 1);

    // the poller observes liquidity (balance ≥ expected − allowance)
    let reward1 = tnet_core::v03::coinbase_for(1).0;
    wait_for(
        || acct_balance(&node_rpc, &addr1) > bal_after_prefund,
        20,
        "escrow release (seal accepted)",
    );
    let bal1 = acct_balance(&node_rpc, &addr1);
    assert!(
        bal1 >= bal_after_prefund + reward1.saturating_sub(1_000_000),
        "liquidity: bal={bal1} prefund={bal_after_prefund} reward={reward1}"
    );
    // the pool's poller must observe the liquidity FIRST — the forwarding
    // clock starts here (this is the r2 fix: balance-backed, not hit-backed)
    wait_for(
        || {
            let st: Value = rpc_line(&pool_addr, "{\"stats\":null}");
            st["stats"]["rounds"]
                .as_array()
                .and_then(|r| {
                    r.iter()
                        .find(|o| o["height"].as_u64() == Some(h1))
                        .map(|o| o["state"].as_str() == Some("Liquid"))
                })
                .unwrap_or(false)
        },
        20,
        "obligation Liquid (liquidity clock started)",
    );

    // the forwarding transfer: miner1 → pool wallet, a real on-chain tx
    let nonce = acct_nonce(&node_rpc, &addr1);
    let status = rpc(&node_rpc, "{\"status\":null}");
    let amount = bal1.saturating_sub(1_000_000); // fee headroom ≫ fee floor
    let mut tx = tnet_core::v03::TxV03 {
        htlc: None,
        kind: tnet_core::v03::TX_KIND_SEND,
        from: miner33,
        nonce,
        fee: 0,
        to: wallet33,
        amount,
        ops: Vec::new(),
        gov: None,
        first_pk: Some(pk1.clone()),
        sig: Vec::new(),
    };
    let fee = vidi_sdk::TxBuilder::fee_from_status(&status, &mut tx, 2).unwrap();
    tx.fee = fee;
    let msg = tnet_core::v03::tx_sign_msg(&tx).unwrap();
    tx.sig = tnet_core::keys::sign_checked(&sk1, &pk1, &msg).unwrap();
    let face = tnet_core::v03::encode_tx_v03(&tx).unwrap();
    let sub = rpc(&node_rpc, &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&face)));
    assert_eq!(
        sub["ok"].as_bool(),
        Some(true),
        "funding tx submit: {sub} (fee={fee}, amount={amount}, bal1={bal1})"
    );
    let tx_id = tnet_core::v03::hash_str(&tnet_core::v03::tx_id_v03(&tx).unwrap());

    // land the funding tx in a block (h3, synthetic finder): the template
    // picks the pooled tx up, the synthetic finder assembles and submits
    let funded_height;
    {
        let finder33 = addr33(0x22);
        let tpl = rpc(
            &node_rpc,
            &format!(r#"{{"template":{{"miner":"{}"}}}}"#, to_hex(&finder33)),
        );
        let t = &tpl["template"];
        let height = t["height"].as_u64().unwrap();
        assert!(height >= 3, "template height {height} should carry the funding tx");
        let prev = hex_to_bytes(t["prev"].as_str().unwrap()).unwrap();
        let mut prev32 = [0u8; 32];
        prev32.copy_from_slice(&prev);
        let sr = match t["state_root"].as_str() {
            Some(s) if !s.is_empty() => {
                let b = hex_to_bytes(s).unwrap();
                let mut a = [0u8; 32];
                a.copy_from_slice(&b);
                Some(a)
            }
            _ => None,
        };
        let txs_hex: Vec<String> = t["txs"]
            .as_array()
            .map(|a| a.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect())
            .unwrap_or_default();
        if txs_hex.is_empty() {
            // diagnostic: was the tx admitted at all, and what did the
            // template actually draft?
            let pool_face = rpc(&node_rpc, "{\"pool\":null}");
            panic!(
                "template must carry the funding tx — template: {tpl} — node pool face: {pool_face}"
            );
        }
        let body_txs: Vec<tnet_core::v03::TxV03> = txs_hex
            .iter()
            .filter_map(|h| tnet_core::v03::decode_tx_v03(&hex_to_bytes(h).ok()?).ok())
            .collect();
        let params = AssembleParams {
            height,
            prev: prev32,
            ts: t["prev_ts"].as_u64().unwrap_or(0).max(now_unix()) + 1,
            bits: t["bits"].as_u64().unwrap() as u8,
            miner: finder33,
            state_root: sr,
            base_fee: t["base_fee"].as_u64().unwrap_or(0),
            fee_burned: t["fee_burned"].as_u64().unwrap_or(0),
        };
        let body = BodyV03 { txs: body_txs, seals: Vec::new(), vouches: Vec::new() };
        let mut block = assemble_block(&params, &body).unwrap();
        block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).unwrap();
        let face = encode_block_v03(&block).unwrap();
        let hit = rpc(
            &node_rpc,
            &format!(r#"{{"hit":{{"face":"{}"}}}}"#, to_hex(&face)),
        );
        assert_eq!(hit["hitr"]["ok"].as_bool(), Some(true), "h3 with funding tx: {hit}");
        funded_height = height;
    }
    // The landing block made the transfer visible — arm the index
    // with the exact per-tx face the pool must match.
    index_txs.lock().expect("settle: index txs").push(serde_json::json!({
        "tx_id": tx_id,
        "from": addr1,
        "to": to_hex(&wallet33),
        "amount": amount,
        "height": funded_height,
    }));

    // the finder reports its forward; the pool attributes it PER TX and pays.
    // The fwd rides a connection that proved the finder's identity.
    let fwd_body = format!(
        r#"{{"fwd":{{"tx_id":"{}","height":{},"from":"{}"}}}}"#,
        tx_id, h1, addr1
    );
    let fwd = &rpc_session(&pool_addr, &[hello_line(&sk1, &pk1), fwd_body])[1];
    assert_eq!(fwd["fwd"]["ok"].as_bool(), Some(true), "fwd: {fwd}");
    assert_eq!(fwd["fwd"]["verified"].as_str(), Some("L1"), "fwd ladder: {fwd}");

    // the payout is SUBMITTED at this point (state Paid below); the
    // on-chain arrival is anchored in Phase B, once a mined block carries
    // the payout tx — a balance>0 check here would pass on the finder's
    // own coinbase alone (the false pass this guard replaces)
    let pre_payout = acct_balance(&node_rpc, &addr1);
    let st: Value = rpc_line(&pool_addr, "{\"stats\":null}");
    let rounds = st["stats"]["rounds"].as_array().unwrap();
    let r1 = rounds.iter().find(|o| o["height"].as_u64() == Some(h1)).unwrap();
    assert_eq!(r1["state"].as_str(), Some("Paid"), "round1 state: {st}");
    assert!(r1["paid_tx"].as_str().is_some(), "round1 paid_tx: {st}");
    assert_eq!(st["stats"]["rounds_paid"].as_u64(), Some(1), "rounds_paid: {st}");
    // conservation face: the settlement receipt file exists
    let receipts: Vec<_> = fs::read_dir(&receipt_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        receipts
            .iter()
            .any(|e| e.file_name().to_string_lossy().contains(&format!("settle-{h1}"))),
        "settlement receipt written: {:?}",
        receipts.iter().map(|e| e.file_name()).collect::<Vec<_>>()
    );

    // ---- Phase B: the delinquent finder --------------------------------
    // The forward deadline is WALL-CLOCK HOURS now (fwd_deadline_h × 3600s),
    // so the drill cannot wait it out on a live pool. Restart the pool on
    // the same state files with a ZERO-hour deadline: the first poller pass
    // that observes the round Liquid advances it straight to Delinquent
    // (liquidity observation and the deadline step share one pass), which is
    // the exact production transition minus the waiting.
    //
    // The state file is written by the poller each pass, so make sure the
    // Paid round is ON DISK before the kill — a restart must restore the
    // settled ledger, not the pre-forward Funding row.
    let state_path = dir.join("pool-obligations.json");
    wait_for(
        || {
            fs::read_to_string(&state_path)
                .map(|t| t.contains("\"Paid\""))
                .unwrap_or(false)
        },
        10,
        "state file persisted the Paid round",
    );
    drop(pool);
    let pool_out2 = dir.join("pool-stdout2.log");
    let pool = ChildGuard {
        child: Command::new(exe_pool)
            .env("POOL_LISTEN", "127.0.0.1:0")
            .env("POOL_NODE", &node_rpc)
            .env("TN_NODE_TLS", "1")
            .env("TN_NODE_PIN", &node_fp)
            .env("POOL_WINDOW_FILE", dir.join("pool-window.json"))
            .env("POOL_STATE_FILE", dir.join("pool-obligations.json"))
            .env("POOL_ROSTER_FILE", dir.join("pool-rosters.json"))
            .env("POOL_SETTLE", "on")
            .env("POOL_INDEX", &index_addr)
            .env("POOL_WATCH", "off")
            .env("POOL_WALLET_KEY", &key_path)
            .env("POOL_POLL_S", "1")
            .env("POOL_TIP_TTL_S", "1")
            .env("POOL_FWD_DEADLINE_H", "0")
            .env("POOL_LIQ_CAP_H", "30")
            .env("POOL_FWD_FEE_ALLOWANCE", "1000000")
            .env("POOL_RECEIPT_DIR", &receipt_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(File::create(&pool_out2).unwrap()))
            .stderr(Stdio::from(File::create(dir.join("pool-stderr2.log")).unwrap()))
            .spawn()
            .expect("settle: spawn pool (phase B)"),
    };
    let pool_addr = wait_listening_port(
        &pool_out2,
        "vidi-pool listening on ",
        &dir.join("pool-stderr2.log"),
        60,
    );
    // The commitment set is per process: a restarted pool has forgotten
    // every finder's committed hello, so miner2 must re-arm it before its
    // hit or the round would open Expired instead of Funding.
    let rehello = rpc_line(&pool_addr, &hello_line(&sk2, &pk2));
    assert_eq!(
        rehello["hello"]["committed"].as_bool(),
        Some(true),
        "miner2 committed hello after the pool restart: {rehello}"
    );

    // miner2 mines a block with its REAL address through the pool
    // (obligation opens), seals its escrow (goes liquid), and NEVER
    // forwards: the zero-hour deadline fires → forfeit + strike.
    let (h4, hash4) = mine_through_pool(&pool_addr, &node_rpc, miner2_33, &[]);
    assert_eq!(h4, funded_height + 1);
    // payout arrival, anchored on chain: h4's template carried the pool's
    // payout batch (and the body now carries the template txs), so the
    // pool wallet's FIRST spend consumes its nonce exactly when the payout
    // tx lands — never before, never on a pre-existing balance. miner1's
    // rise is then checked against the pool's own disclosed paid amount.
    wait_for(
        || {
            let a = rpc(&node_rpc, &format!(r#"{{"acct":{{"a":"{}"}}}}"#, to_hex(&wallet33)));
            a["acct"]["nonce"].as_u64().unwrap_or(0) >= 1
                && acct_balance(&node_rpc, &addr1) > pre_payout
        },
        20,
        "payout tx mined (pool wallet nonce consumed, miner1 balance risen)",
    );
    let paid1 = acct_balance(&node_rpc, &addr1) - pre_payout;
    let stp: Value = rpc_line(&pool_addr, "{\"stats\":null}");
    let disclosed = stp["stats"]["miners_table"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|r| r["addr"].as_str() == Some(addr1.as_str()))
                .and_then(|r| r["paid_cum"].as_u64())
        })
        .unwrap_or(0);
    assert!(disclosed > 0, "pool discloses a real payout for miner1: {stp}");
    assert!(
        paid1 > 0 && paid1 <= disclosed,
        "on-chain payout {paid1} must land and stay within the disclosed gross {disclosed} (net-pay scales down, never up)"
    );
    let seal2 = seal_for(&sk2, &pk2, miner2_33, h4, hash4);
    mine_through_pool(&pool_addr, &node_rpc, addr33(0x22), std::slice::from_ref(&seal2));
    // with the zero-hour deadline the round is Delinquent by the time the
    // poll observes it Liquid — wait for the terminal face itself.
    wait_for(
        || {
            let st: Value = rpc_line(&pool_addr, "{\"stats\":null}");
            st["stats"]["rounds"]
                .as_array()
                .and_then(|r| {
                    r.iter()
                        .find(|o| o["height"].as_u64() == Some(h4))
                        .map(|o| o["state"].as_str() == Some("Delinquent"))
                })
                .unwrap_or(false)
        },
        20,
        "obligation[h4] Delinquent",
    );
    let st: Value = rpc_line(&pool_addr, "{\"stats\":null}");
    assert_eq!(st["stats"]["rounds_delinquent"].as_u64(), Some(1), "delinquent counter: {st}");
    // miner2's share was forfeited: only miner1's work remains in the window
    // (miner1's post-payout work: the window weight equals their shares)
    // — observable via a fresh share credit reading window_weight
    let share3_body = format!(
        r#"{{"share":{{"seed":"cc","nonce":3,"height":0,"miner":"{miner1_hex}","pow_digest":"00dd","toks":"t3","logits_digest":"lg3"}}}}"#
    );
    let sr3 = &rpc_session(&pool_addr, &[hello_line(&sk1, &pk1), share3_body])[1];
    assert_eq!(sr3["share"]["credited"].as_bool(), Some(true), "share3: {sr3}");
    // miner1 had 2 credited shares surviving (share1 + share3; weight 2^1
    // each at the 1-bit floor) — the window carries exactly that work
    assert!(
        sr3["share"]["window_weight"].as_u64().unwrap() >= 2,
        "honest work survived forfeit: {sr3}"
    );

    // ---- Expired (uncommitted finder): the synthetic finder rounds ------
    let st: Value = rpc_line(&pool_addr, "{\"stats\":null}");
    let rounds = st["stats"]["rounds"].as_array().unwrap();
    assert!(
        rounds.iter().any(|o| o["state"].as_str() == Some("Expired")),
        "uncommitted finder rounds sit Expired: {st}"
    );

    drop(node);
    drop(pool);
    fs::remove_dir_all(&dir).ok();
}

/// The platform ACL step for a FRESH pool-wallet key (mirrors the wallet
/// keygen): Windows tightens the ACL to the current user via icacls —
/// bytes_save leaves the directory's inherited wide ACL on Windows — and
/// Unix is a no-op because bytes_save already writes 0600.
#[cfg(windows)]
fn harden_key_acl(path: &std::path::Path) -> Result<(), String> {
    let user = match std::env::var("USERNAME") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            return Err(
                "USERNAME env is unset/empty; cannot harden the fresh key ACL".to_string(),
            )
        }
    };
    let st = std::process::Command::new("icacls")
        .arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(format!("{user}:F"))
        .status()
        .map_err(|e| format!("failed to spawn icacls: {e}"))?;
    if !st.success() {
        return Err(format!("icacls key hardening failed (exit {:?})", st.code()));
    }
    Ok(())
}

#[cfg(unix)]
fn harden_key_acl(_path: &std::path::Path) -> Result<(), String> {
    // bytes_save creates the file 0600 on Unix
    Ok(())
}
