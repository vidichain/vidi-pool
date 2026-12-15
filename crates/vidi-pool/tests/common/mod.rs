// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! Shared live-drill helpers for the pool integration tests.
//!
//! On the mainnet identity the node's RPC plane is TLS 1.3-only (the flip's
//! fail-closed default). The live drills therefore read the node's
//! certificate fingerprint off its own startup line and dial through the
//! node's own transport_tls module with that fingerprint pinned — the same
//! pin-first flow the pool itself uses. No plaintext fallback exists here,
//! exactly as none exists in the product.

#![allow(dead_code)]

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[path = "../../../../../vidi-node/crates/tnet-node/src/transport_tls.rs"]
pub mod tls;

struct NodeTlsState {
    addr: String,
    cfg: std::sync::Arc<rustls::ClientConfig>,
}

static NODE_TLS: OnceLock<NodeTlsState> = OnceLock::new();

fn log_tail(p: &Path) -> String {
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
}

/// Read the node's certificate fingerprint from its own startup line
/// (`tls: gossip plane TLS 1.3 fingerprint=<16 hex> pins=N enforcement=...`),
/// deadline-bounded. The same cert backs both TLS planes.
pub fn wait_node_fingerprint(stdout_path: &Path, stderr_path: &Path, cap_secs: u64) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    const MARKER: &str = "tls: gossip plane TLS 1.3 fingerprint=";
    loop {
        if let Ok(text) = std::fs::read_to_string(stdout_path) {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix(MARKER) {
                    let fp = rest.split_whitespace().next().unwrap_or("").trim();
                    if !fp.is_empty() {
                        return fp.to_string();
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            panic!(
                "node TLS fingerprint line never appeared within {cap_secs}s — stdout tail:\n{}\n--- stderr tail:\n{}",
                log_tail(stdout_path),
                log_tail(stderr_path)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Arm the pinned TLS client for the replica node (call once, after the node
/// is listening and its fingerprint line is in the log). The pin verifier is
/// the product verifier: the fingerprint must match or the handshake refuses.
pub fn arm_node_tls(node_addr: &str, fingerprint: &str) {
    let face = tls::client_face(&[fingerprint.to_string()], tnet_core::keys::NETWORK)
        .expect("node tls client face");
    assert_eq!(
        face.enforcement,
        tls::PinEnforcement::Enforce,
        "the drill must pin the node certificate"
    );
    NODE_TLS
        .set(NodeTlsState {
            addr: node_addr.to_string(),
            cfg: face.config,
        })
        .ok();
}

/// True when `addr` is the replica node's RPC endpoint (TLS-only on mainnet).
pub fn is_node(addr: &str) -> bool {
    NODE_TLS.get().map(|s| s.addr == addr).unwrap_or(false)
}

/// One line-JSON call to the node over the pinned TLS face: request line,
/// one answer line (same framing the pool's own node client uses).
pub fn node_rpc(addr: &str, body: &str) -> Value {
    let st = NODE_TLS.get().expect("node tls not armed — call arm_node_tls first");
    assert_eq!(st.addr, addr, "node_rpc called with a non-node address");
    let sock = TcpStream::connect(addr).expect("node tls connect");
    sock.set_read_timeout(Some(Duration::from_secs(15))).ok();
    let mut s = tls::client_handshake(sock, &st.cfg).expect("node tls handshake");
    s.write_all(format!("{body}\n").as_bytes())
        .expect("node tls write");
    s.flush().expect("node tls flush");
    let mut reader = BufReader::new(s);
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("node tls read");
    assert!(n > 0, "node tls: empty answer to {body}");
    serde_json::from_str(line.trim()).unwrap_or_else(|e| panic!("node tls decode: {e} ({line})"))
}
