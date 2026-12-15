// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Ruling pins: the pool binary's numeric env gates observed
//! live against this crate's OWN binary (no node process, no GPU — the
//! "node" address is a dead loopback port the stats face never needs).
//!
//! History (the first pin in this file): a
//! malformed POOL_* value silently defaulted (unwrap_or at
//! vidi_pool.rs:90) and the pool served on the defaults — settlement
//! config, money-adjacent, told the operator nothing. Ruled fail-closed:
//! every numeric gate now dies a typed loud death naming
//! the env and the bad value, exit 2 (the refuse-to-start family beside
//! the POOL_WALLET_ADDR mismatch), and the pool never binds on garbage.
//! Unset gates still take the documented defaults and valid values are
//! still honored — only garbage changed behavior.
//!
//! Spawn hygiene: ephemeral :0 port, stdin null, kill + `taskkill /F /T`
//! backstop on every exit path (the Windows Child::kill lesson), and the
//! reaper prints its own residue line. Every refusal face below was
//! probed for real before pinning.

use std::io::{BufRead, BufReader, Write as _};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

/// Panic-safe reaper: kill + `taskkill /F /T` backstop + wait on every
/// drop path, then print a residue self-check line naming the pid.
struct ReapGuard(std::process::Child);

impl Drop for ReapGuard {
    fn drop(&mut self) {
        let pid = self.0.id();
        let _ = self.0.kill();
        let backstop = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .output();
        let _ = self.0.wait();
        println!(
            "==== REPORT [spawn hygiene] pid={pid} killed with the taskkill /F /T \
             backstop (ran: {:?}) — no vidi-pool residue expected ====",
            backstop.map(|o| o.status.code()).ok().flatten()
        );
    }
}

/// Spawn the pool with an explicit POOL_* envelope: ephemeral :0 listener,
/// a dead node address, stdin null, both streams piped. Returns the guarded
/// child plus a channel feeding the child's stdout lines.
fn spawn_pool(extra: &[(&str, &str)]) -> (ReapGuard, Receiver<String>) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_vidi-pool"));
    c.env("POOL_LISTEN", "127.0.0.1:0")
        .env("POOL_NODE", "127.0.0.1:1")
        // mainnet is TLS-only: the node face builds at boot and refuses an
        // empty pin list, so the drill pins the dead loopback node to a
        // dummy fingerprint (the dial itself never happens in this test).
        .env("TN_NODE_TLS", "1")
        .env("TN_NODE_PIN", "0000000000000000")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra {
        c.env(k, v);
    }
    let mut child = c.spawn().expect("spawn vidi-pool");
    let stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let r = BufReader::new(stdout);
        for line in r.lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    (ReapGuard(child), rx)
}

/// Wait (deadline-bounded) for the pool's own listening line — readiness
/// AND the bound address in one line.
fn listening_line(child: &mut ReapGuard, rx: &Receiver<String>) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(line) if line.starts_with("vidi-pool listening on") => return line,
            // the node-RPC TLS plane line prints on the startup face beside
            // the listening line (mainnet is TLS-on by default)
            Ok(line) if line.starts_with("vidi-pool node rpc plane:") => {}
            Ok(line) => panic!("pool spoke before listening: {line}"),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("pool stdout closed without a listening line")
            }
        }
        if child.0.try_wait().expect("poll pool").is_some() {
            panic!("pool exited before printing a listening line");
        }
        assert!(Instant::now() < deadline, "no listening line within 15s");
    }
}

/// Run the pool to a self-exit (the refusal face) and report exit + stderr.
fn run_pool_to_exit(extra: &[(&str, &str)]) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_vidi-pool"));
    c.env("POOL_LISTEN", "127.0.0.1:0")
        .env("POOL_NODE", "127.0.0.1:1")
        // mainnet is TLS-only: the node face builds at boot and refuses an
        // empty pin list, so the drill pins the dead loopback node to a
        // dummy fingerprint (the dial itself never happens in this test).
        .env("TN_NODE_TLS", "1")
        .env("TN_NODE_PIN", "0000000000000000")
        .stdin(Stdio::null());
    for (k, v) in extra {
        c.env(k, v);
    }
    let out = c.output().expect("run vidi-pool to exit");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// RULING PIN: EVERY
/// numeric POOL_* gate is untrusted input — a malformed value dies the
/// typed loud refusal naming the env and the bad value, exit 2, and the
/// pool never binds. (Before the ruling this silently defaulted, per the
/// first finding pinned in the header.) The sweep below covers all
/// seventeen numeric gates; the explicit-zero refusals have their own pin.
#[test]
fn pool_bad_env_dies_typed_fail_closed() {
    for (env, bad) in [
        ("POOL_MARGIN", "banana"),
        ("POOL_NETWORK_BITS", "oops"),
        ("POOL_TARGET_SHARE_S", "12x"),
        ("POOL_MAX_MARGIN", "not-a-number"),
        ("POOL_SAMPLE_DEN", "banana"),
        ("POOL_SHARE_RING", "oops"),
        ("POOL_SPOT_TIMEOUT_S", "-3"),
        ("POOL_SPOT_STRIKES", "3.5"),
        ("POOL_SPOT_BUDGET_PER_MIN", "many"),
        ("POOL_PPLNS_ROUNDS", "oops"),
        ("POOL_PPLNS_RING", "12x"),
        ("POOL_FWD_DEADLINE_H", "banana"),
        ("POOL_LIQ_CAP_H", "-80"),
        ("POOL_FWD_FEE_ALLOWANCE", "not-money"),
        ("POOL_FWD_STRIKES", "3.5"),
        ("POOL_POLL_S", "often"),
        ("POOL_TIP_TTL_S", "oops"),
    ] {
        let (code, err) = run_pool_to_exit(&[(env, bad)]);
        assert_eq!(
            code, 2,
            "{env}={bad} must refuse to start (exit 2, refuse-to-start family), got {code}"
        );
        let want = format!("vidi-pool: invalid {env}: {bad}");
        assert!(
            err.contains(&want),
            "the refusal must name the env and the value verbatim ({want}): {err}"
        );
        assert!(
            !err.contains("listening"),
            "the pool must never bind on a malformed gate: {err}"
        );
    }
    println!(
        "==== REPORT [pool-env-ruling] seventeen malformed gates died typed exit 2 naming \
         env+value verbatim, never bound ===="
    );
}

/// An explicit 0 on the two clamped gates refuses too — the old
/// `.max(1)` silently rewrote the operator's explicit zero into 1; now
/// zero is a typed refusal in the same family (unset still defaults).
#[test]
fn pool_explicit_zero_refuses_not_clamps() {
    for env in ["POOL_SAMPLE_DEN", "POOL_POLL_S"] {
        let (code, err) = run_pool_to_exit(&[(env, "0")]);
        assert_eq!(code, 2, "{env}=0 must refuse to start (stderr: {err})");
        let want = format!("vidi-pool: invalid {env}: 0 (must be >= 1)");
        assert!(
            err.contains(&want),
            "the zero refusal names the env verbatim ({want}): {err}"
        );
        assert!(!err.contains("listening"), "never binds on a zero gate: {err}");
    }
    println!(
        "==== REPORT [pool-zero-gates] SAMPLE_DEN=0 / POLL_S=0 refuse typed, not clamp ===="
    );
}

/// The unchanged faces (zero-regression pin): unset numeric envs
/// still take the documented defaults and a VALID value is still honored —
/// only garbage changed behavior. The valid-value spawn also re-pins the
/// service-liveness face the first pin carried (stats answered live).
#[test]
fn pool_unset_defaults_and_valid_values_still_served() {
    // unset: the documented defaults stand
    let (mut child, rx) = spawn_pool(&[]);
    let line = listening_line(&mut child, &rx);
    assert!(line.contains("share margin 4"), "unset margin defaults to 4: {line}");
    assert!(line.contains("pplns rounds 3"), "unset pplns rounds defaults to 3: {line}");
    drop(child);
    // valid value: honored exactly, and the pool serves stats live on it
    let (mut child, rx) = spawn_pool(&[("POOL_MARGIN", "5")]);
    let line = listening_line(&mut child, &rx);
    assert!(line.contains("share margin 5"), "valid margin honored: {line}");
    let addr = line
        .strip_prefix("vidi-pool listening on ")
        .and_then(|l| l.split_whitespace().next())
        .expect("the listening line carries the bound address")
        .to_string();
    let mut s = std::net::TcpStream::connect(&addr).expect("connect to the live pool");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("read timeout");
    writeln!(s, "{{\"stats\":null}}").expect("send the stats probe");
    let mut answer = String::new();
    BufReader::new(&s).read_line(&mut answer).expect("stats answer line");
    assert!(answer.contains("\"stats\""), "the live pool answers stats: {answer}");
    println!(
        "==== REPORT [pool-env-zero-regression] unset defaults (margin 4, pplns 3) and \
         valid margin 5 honored, service live ===="
    );
}

// ---------------- POOL_SETTLE ruling A (typed refuse) ----------------

/// Settlement moves real money — the on/off intent is the operator's call,
/// so a set-but-unrecognized POOL_SETTLE (a capitalization slip like `ON`
/// included) now refuses to start, naming the env and the legal values,
/// instead of being silently read as off (ruling A).
#[test]
fn pool_settle_unrecognized_refuses_to_start() {
    let (code, err) = run_pool_to_exit(&[("POOL_SETTLE", "ON")]);
    assert_eq!(code, 2, "POOL_SETTLE=ON must refuse to start (stderr: {err})");
    assert!(
        err.contains("invalid POOL_SETTLE: ON (want on|true|1"),
        "the refusal names the env, the value and the legal values: {err}"
    );
    assert!(
        !err.contains("listening"),
        "the pool must never bind on an unrecognized settle value: {err}"
    );
}

/// The recognized values keep working exactly as before: `on` parses on and
/// the pool serves (the settle machine then fail-closed-degrades loudly
/// without a wallet — the pre-ruling face — with the banner self-certifying
/// the state).
#[test]
fn pool_settle_recognized_value_still_served() {
    let (mut child, rx) = spawn_pool(&[("POOL_SETTLE", "on")]);
    let line = listening_line(&mut child, &rx);
    assert!(
        line.contains("settle off"),
        "`on` without a wallet degrades loudly-certified, banner says so: {line}"
    );
    assert!(
        !line.contains("settle on"),
        "no wallet means no settlement, regardless of the flag: {line}"
    );
}
