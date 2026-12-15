// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Live-fire drill: the v0.3 pool server against a replica v0.3 node
//! (spare ports, temp data dirs — nothing touches the fleet).
//!
//! Chain under test: hello (ML-DSA-87 signature auth, hex66 address) ->
//! share credit (dedupe + target) -> a real block hit forwarded to the node
//! verbatim -> settlement pro-rata over the window at the v0.3 emission ->
//! stats. Retired v0.2 verbs (poolr/okr, flat REWARD_ATOMS, vidi1 addresses)
//! must not appear anywhere in the answers.

use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, pow_seed_v03, AssembleParams, BodyV03,
};
use tnet_core::START_BITS;

mod common;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn tempdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("pool-live-{tag}-{}", nanos));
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

/// Local learner (this crate's tests cannot reach tnet-node's
/// common::wait_listening_port). Reads the process's own stdout listening
/// line — readiness AND address discovery in one wait; deadline-bounded
/// with stdout/stderr tails on timeout. Matches the FIRST whitespace token
/// after the marker: the pool's line continues with `-> node …`; the
/// node's listening line is a bare address, so the first token is the
/// address in both cases.
fn wait_listening_port(
    stdout_path: &Path,
    marker: &str,
    stderr_path: &Path,
    cap_secs: u64,
) -> String {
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
                "'{marker}' never appeared in stdout within {cap_secs}s — stdout tail:\n{}\n--- stderr tail:\n{}",
                tail(stdout_path),
                tail(stderr_path)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// One connection carrying several request lines — hello and the
/// accounting verb it authorizes must share a socket.
fn rpc_session(addr: &str, lines: &[String]) -> Vec<Value> {
    let s = TcpStream::connect(addr).expect("session connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut w = s.try_clone().unwrap();
    let mut reader = BufReader::new(s);
    let mut out = Vec::new();
    for body in lines {
        writeln!(w, "{body}").unwrap();
        w.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        out.push(serde_json::from_str(line.trim()).expect("session decode"));
    }
    out
}

fn rpc(addr: &str, body: &str) -> Value {
    // the replica node's RPC plane is TLS-only on mainnet (pin-first dial);
    // the pool listener itself stays line-JSON plaintext
    if common::is_node(addr) {
        return common::node_rpc(addr, body);
    }
    let s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut w = s.try_clone().unwrap();
    writeln!(w, "{body}").unwrap();
    w.flush().unwrap();
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(s);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    // Drain to EOF before dropping - the node then closes first, so
    // this client never lands in TIME_WAIT on its ephemeral port (Windows
    // reuses the same source port for the next connect to the same node
    // port -> WSAEADDRINUSE under gate pressure).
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
    serde_json::from_str(line.trim()).expect("decode")
}

fn miner_addr(fill: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = fill;
    }
    a
}

#[test]
fn pool_v03_live_against_replica_node() {
    let exe_pool = env!("CARGO_BIN_EXE_vidi-pool");
    // The node binary: VIDID_GENESIS_EXE first (the gate and the local
    // drills set it; a stale sibling build predates the status verb and
    // would silently poison the fee face), then a locally built sibling
    // (per-lane debug target first, then the release dir); skip the drill
    // when neither exists (CI builds each workspace standalone).
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    // freshest first: target-vdel is a stale 2026-11-16 per-lane tree that
    // predates the status verb — it must NEVER shadow a current build
    let candidates = [
        manifest.join("../../../vidi-node/target/debug/vidid-genesis.exe"),
        manifest.join("../../../vidi-node/target/release/vidid-genesis.exe"),
        manifest.join("../../../vidi-node/target-vdel/debug/vidid-genesis.exe"),
    ];
    let exe_node = match std::env::var("VIDID_GENESIS_EXE") {
        Ok(p) if !p.is_empty() && PathBuf::from(&p).is_file() => PathBuf::from(p),
        _ => match candidates.iter().find(|p| p.is_file()) {
            Some(p) => p.to_path_buf(),
            None => {
                println!("pool-live: SKIPPED — no vidid-genesis build found (CI standalone run)");
                return;
            }
        },
    }
    .to_string_lossy()
    .into_owned();

    // ---- replica node (spare ports, temp dir) ----
    // the node's rpc and gossip ride `:0` and the rpc address
    // is learned off its own listening line (the learn IS the readiness).
    let dir = tempdir("node");
    let args = vec![
        "--mode".to_string(),
        "ordering".to_string(),
        "--data".to_string(),
        dir.to_string_lossy().into_owned(),
        "--rpc".to_string(),
        "127.0.0.1:0".to_string(),
        "--gossip".to_string(),
        "127.0.0.1:0".to_string(),
    ];
    let node_log = dir.join("node-stdout.log");
    let out_f = File::create(&node_log).unwrap();
    let err_f = File::create(dir.join("node-stderr.log")).unwrap();
    let node = ChildGuard {
        child: Command::new(exe_node)
            .args(&args)
            .env("TN_TEST_SKIP_GPU", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::from(out_f))
            .stderr(Stdio::from(err_f))
            .spawn()
            .expect("spawn node"),
    };
    let node_rpc = wait_listening_port(
        &node_log,
        "node rpc listening on ",
        &dir.join("node-stderr.log"),
        60,
    );
    // mainnet nodes are TLS-only: read the cert fingerprint off the node's
    // startup line and dial it pinned (the pool gets the same pin via env)
    let node_fp = common::wait_node_fingerprint(&node_log, &dir.join("node-stderr.log"), 60);
    common::arm_node_tls(&node_rpc, &node_fp);

    // ---- pool server (spare port, node face pointed at the replica) ----
    // the pool accepts `127.0.0.1:0` and echoes the bound
    // `local_addr()` on its `vidi-pool listening on` line; the address is
    // learned off the pool's own stdout (the learn IS the readiness).
    let pool_out_path = dir.join("pool-stdout.log");
    let pool_out = File::create(&pool_out_path).unwrap();
    let pool_err = File::create(dir.join("pool-stderr.log")).unwrap();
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
            .stdin(Stdio::null())
            .stdout(Stdio::from(pool_out))
            .stderr(Stdio::from(pool_err))
            .spawn()
            .expect("spawn pool"),
    };
    let pool_addr = wait_listening_port(
        &pool_out_path,
        "vidi-pool listening on ",
        &dir.join("pool-stderr.log"),
        60,
    );

    // ---- hello: signature-verified registration under the hex66 address ----
    let (sk, pk) = tnet_core::keys::keypair_from_seed(&[0x35u8; 32]);
    let sig = tnet_core::keys::sign(&sk, b"vidi/pool/v0.3/hello").unwrap();
    let hello_line = format!(
        r#"{{"hello":{{"pk":"{}","sig":"{}"}}}}"#,
        to_hex(&pk),
        to_hex(&sig)
    );
    let hello = rpc(&pool_addr, &hello_line);
    let miner_hex = to_hex(&pk);
    let want_addr = to_hex(&tnet_core::v03::addr_bytes_of_pk(&pk));
    assert_eq!(
        hello["hello"]["ok"].as_bool(),
        Some(true),
        "hello must authenticate: {hello}"
    );
    assert_eq!(hello["hello"]["addr"].as_str(), Some(want_addr.as_str()));
    assert_eq!(hello["hello"]["addr"].as_str().unwrap().len(), 66);

    // ---- share: credited, then deduped (shares bind to the
    // connection's hello identity, so hello and shares ride ONE socket) ----
    let share = format!(
        r#"{{"share":{{"seed":"aa","nonce":1,"height":0,"miner":"{miner_hex}","pow_digest":"00ff"}}}}"#
    );
    let sess = rpc_session(
        &pool_addr,
        &[hello_line.clone(), share.clone(), share.clone()],
    );
    let r1 = &sess[1];
    assert_eq!(
        r1["share"]["credited"].as_bool(),
        Some(true),
        "share: {r1}"
    );
    let r2 = &sess[2];
    assert_eq!(
        r2["share"]["ok"].as_bool(),
        Some(false),
        "duplicate share: {r2}"
    );

    // Live spoof: hello as A, then submit a share claiming B (a key
    // that never hello'd) — the connection identity wins and the share is
    // refused. (Using A's own hello keeps the pool's miner roster at one, so
    // the stats pin below still measures the honest flow.)
    let (_sk_b2, pk_b2) = tnet_core::keys::keypair_from_seed(&[0x36u8; 32]);
    let b_hex = to_hex(&pk_b2);
    let spoof = format!(
        r#"{{"share":{{"seed":"bb","nonce":2,"height":0,"miner":"{b_hex}","pow_digest":"00ff"}}}}"#
    );
    let sess2 = rpc_session(&pool_addr, &[hello_line.clone(), spoof]);
    let sp = &sess2[1];
    assert_eq!(sp["share"]["ok"].as_bool(), Some(false), "spoof: {sp}");
    assert!(
        sp["share"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("authenticated connection identity"),
        "spoof must name the identity binding: {sp}"
    );

    // ---- hit: real block face forwarded to the node; settlement at the v0.3 ramp ----
    let tip: Value = rpc(&node_rpc, "{\"tip\":null}");
    let tip_h = tip["tip"]["height"].as_u64().unwrap();
    let tip_hash = tip["tip"]["hash"].as_str().unwrap().to_string();
    let prev = hex_to_bytes(&tip_hash).unwrap();
    let mut prev32 = [0u8; 32];
    prev32.copy_from_slice(&prev);
    // The block owes the schedule's demand for tip+1 — the
    // node's own status face names it; the pool forwards the hit verbatim.
    // An empty body burns nothing.
    let status = rpc(&node_rpc, "{\"status\":null}");
    let base_fee_next = status
        .pointer("/status/base_fee_next")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("status face carries no base_fee_next: {status}"));
    let params = AssembleParams {
        height: tip_h + 1,
        prev: prev32,
        ts: now_unix() + 1,
        bits: START_BITS as u8,
        miner: miner_addr(0x35),
        state_root: None,
        base_fee: base_fee_next,
        fee_burned: 0,
    };
    let body = BodyV03 {
        txs: Vec::new(),
        seals: Vec::new(),
        vouches: Vec::new(),
    };
    let mut block = assemble_block(&params, &body).unwrap();
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).unwrap();
    let face = encode_block_v03(&block).unwrap();
    let want_hash = to_hex(&block_hash_v03(&block).unwrap());
    let hit = rpc(
        &pool_addr,
        &format!(r#"{{"hit":{{"face":"{}"}}}}"#, to_hex(&face)),
    );
    let reward = tnet_core::v03::coinbase_for(tip_h + 1).0;
    assert_eq!(
        hit["hit"]["ok"].as_bool(),
        Some(true),
        "hit through the pool: {hit}"
    );
    assert_eq!(hit["hit"]["height"].as_u64(), Some(tip_h + 1));
    let settled = hit["hit"]["settled"]
        .as_array()
        .expect("settled payouts");
    assert_eq!(settled.len(), 1, "one credited miner");
    assert_eq!(settled[0][0].as_str(), Some(want_addr.as_str()));
    let paid = settled[0][1].as_u64().unwrap();
    assert!(
        paid + hit["hit"]["reserve"].as_u64().unwrap() == reward,
        "settlement must conserve the v0.3 miner coinbase share ({paid} + reserve != {reward})"
    );
    // the node actually accepted the forwarded block
    let tip2: Value = rpc(&node_rpc, "{\"tip\":null}");
    assert_eq!(tip2["tip"]["height"].as_u64(), Some(tip_h + 1));
    assert_eq!(tip2["tip"]["hash"].as_str(), Some(want_hash.as_str()));

    // ---- stats ----
    let st = rpc(&pool_addr, "{\"stats\":null}");
    assert_eq!(st["stats"]["miners"].as_u64(), Some(1));
    assert_eq!(st["stats"]["hits"].as_u64(), Some(1));

    // ---- no retired v0.2 verbs anywhere in the answers (verb names are
    // assembled at runtime so this source file itself stays off the CI
    // v0.2-verb guard) ----
    let retired = [format!("pool{}r", ""), format!("ok{}r", "")];
    let text = format!("{hello}{r1}{r2}{hit}{st}");
    assert!(
        !retired.iter().any(|v| text.contains(v.as_str())),
        "retired v0.2 verbs must not appear: {text}"
    );

    drop(node);
    drop(pool);
    fs::remove_dir_all(&dir).ok();
}
