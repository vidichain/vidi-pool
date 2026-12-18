# vidi-pool — pooled mining for VIDI

> **⚠️ UNMAINTAINED — the official pool is being decommissioned.**
>
> This repo is **no longer maintained**, and the official pool it backs will
> be taken offline soon. The reason is focus: the developers are putting
> their entire effort into building and maintaining the network itself —
> the protocol, the node, the miner, the surrounding tooling — and an
> always-on pool operation is a standing operational burden that competes
> with that work. The pool charges no fee and the protocol levies no block
> tax, so there is no revenue that funds pool upkeep either; running it as
> a courtesy service was always donated time, and donated time now goes to
> the chain.
>
> **Nothing in the protocol changes.** The permanent 70% miner / 30% staker /
> 0% developer split stands exactly as designed. This code stays fully open
> source (Apache-2.0) and remains a working pool implementation — it is not
> archived for reading only.
>
> If you mine VIDI:
>
> - **join a community pool** — same client setup, just a different pool address;
> - **run your own pool** — fork this repo and deploy it as-is;
> - **mine solo** — point your miner at your own node.
>
> Mining guide: https://vidichain.com/mine · Project: https://github.com/vidichain

Pooled mining gives small miners smooth payouts. `vidi-pool` lets miners
point their block submissions at a pool instead of directly at a node:
shares (units meeting a share target 4 bits weaker than the network
target) accrue credit, and
when any member's block settles, the **70% miner coinbase splits pro-rata
over the window's shares**. The pool charges **no fee** — the protocol's
permanent 70/30/0 split is untouched, and the remainder/dust rolls into a
reserve that joins the next settlement, never a treasury.

## Running

```sh
cargo build --release
POOL_LISTEN=127.0.0.1:9131 POOL_NODE=127.0.0.1:9211 ./target/release/vidi-pool
```

Settlement acta receipts land in `./receipts/` by default — the working
directory, not the OS temp dir, so the receipts stay visible to the
operators who consume them. Use `POOL_RECEIPT_DIR` to select a different
directory.

Other environment variables (a malformed numeric value is a typed refuse-to-start:
exit 2, the message names the env and the bad value; unset takes the
default):

| env | default | meaning |
|---|---|---|
| `POOL_LISTEN` | `127.0.0.1:9131` | listen address (`host:0` echoes the bound address on the listening line) |
| `POOL_NODE` | `127.0.0.1:9211` | node RPC endpoint (the node default) |
| `POOL_SETTLE` | off | settlement switch: `on` / `true` / `1` enables pro-rata settlement forwarding; unset stays off; any other value — a typo like `ON` included — **refuses to start** naming the value (settlement forwards payouts, the intent is the operator's call, nothing is silently read as off); the listening line always prints the live state |
| `POOL_WALLET_KEY` | unset | the pool wallet's key file (signs settlement coinbases); with settlement on, a missing or unloadable key fails closed — the pool downgrades to settlement-off and keeps running |
| `POOL_WALLET_ADDR` | unset | optional expected wallet address; if set and the loaded key does not match it, refuse-to-start (exit 2) |
| `POOL_INDEX` | unset | vidi-index endpoint for settlement lookups (`host:port`); unset = acct-signal lookups only |
| `POOL_MARGIN` | `4` | share-target margin in bits below the network baseline |
| `POOL_MAX_MARGIN` | `8` | vardiff ceiling: a miner's share target never sits more than this many bits below the baseline |
| `POOL_NETWORK_BITS` | `START_BITS` | the network baseline bits floor |
| `POOL_TARGET_SHARE_S` | `3` | seconds between shares per miner (the vardiff target) |
| `POOL_SAMPLE_DEN` | `100` | one share in every N is sampled for a server-pushed spotcheck (deterministic pick); an explicit `0` refuses to start |
| `POOL_SHARE_RING` | `4096` | share-deduplication ring capacity |
| `POOL_SPOT_TIMEOUT_S` | `60` | spotcheck answer deadline in seconds |
| `POOL_SPOT_STRIKES` | `3` | failed spotchecks before a miner is dropped |
| `POOL_SPOT_BUDGET_PER_MIN` | `30` | pool-wide spotchecks pushed per minute (`0` disables sampling entirely) |
| `POOL_PPLNS_ROUNDS` | `3` | PPLNS window length in rounds |
| `POOL_PPLNS_RING` | `8192` | share-window ring capacity |
| `POOL_FWD_DEADLINE_H` | `10` | forwarding deadline in hours, counted from liquidity (never from the hit) |
| `POOL_LIQ_CAP_H` | `80` | hours a fresh coinbase may sit unliquid before the obligation burns (no penalty) |
| `POOL_FWD_FEE_ALLOWANCE` | `2000000` | atoms the finder may keep from the forwarded coinbase as the tx-fee cushion |
| `POOL_FWD_STRIKES` | `3` | delinquencies before a member is banned from forwarding |
| `POOL_RECEIPT_DIR` | `receipts` | settlement acta receipt directory |
| `POOL_POLL_S` | `15` | settlement poller period in seconds; an explicit `0` refuses to start |
| `POOL_TIP_TTL_S` | `15` | node-tip proxy cache seconds |
| `POOL_STATE_FILE` | `pool-obligations.json` | round-ledger file restored at startup (the pool is the only record of open obligations; a corrupt file fails closed) |
| `POOL_MAX_CONNS` | `64` | pool-wide concurrent connection cap |
| `POOL_MAX_CONNS_PER_IP` | `32` | per-source-IP concurrent connection cap (a NAT household runs several miners plus tooling); accepted sockets carry TCP keepalive, so a peer that vanishes without FIN cannot hold its slot |

All numeric environment variables are operator tuning; the defaults are
production values and should be changed only deliberately.

## Joining (miner side)

Point a `vidi-mine` miner at the pool with one environment variable:

```sh
TN_POOL_ADDR=<pool-host>:9131 ./target/release/mine_8b_net --backend auto
```

From there the miner handles shares, hits, spot-check answers and payout
forwarding on its own; unset the variable to revert to solo mining (the
loop is byte-identical). Optionally set `TN_POOL_WALLET=<pool wallet
address>` for the signed auto-forwarding commitment: your settled coinbases
are sent to the pool's wallet and the settlement window is paid back
pro-rata. The pool only accepts the commitment with settlement on — if it
refuses, the miner retries without it and stays on solo accounting, loudly.
The miner's key is generated at first boot and never leaves the machine.

Protocol (newline-JSON, same style as the node RPC; answers echo the request name):

| message | meaning |
|---|---|
| `{"hello":{"pk":…,"sig":…}}` | ML-DSA-87 signature-verified registration under your 33-byte v0.3 address (hex66) |
| `{"share":{"seed","nonce","height","miner","pow_digest"}}` | share credit (deduplicated, target-checked) |
| `{"hit":{"face":<hex>}}` | v0.3 block face forwarded to the node; settlement pays the window pro-rata at the height's emission |
| `{"spotcheck": …}` | server-pushed GPU recompute challenge (pool-wide per-minute budget, per-miner three strikes) — the miner's signed full-recompute answer backs share honesty |
| `{"fwd":{"tx_id","height","from"}}` | the finder reports an auto-forwarded coinbase so the pool can track the settlement obligation |
| `{"stats":null}` | pool snapshot |
| `{"tip":null}` | node tip proxy (the pool answers with the node's current tip face) |

## Settlement rounds

With settlement on, every accepted hit opens a **round obligation** for its
finder: the finder is expected to forward the block's 70% coinbase to the
pool wallet, and the pool pays the settlement window pro-rata out of that
forward. A round walks eight states (`*` = terminal):

| state | meaning |
|---|---|
| `Funding` | the obligation exists; the pool watches for the finder's spendable balance to cover `expected − fee allowance`. The forwarding clock starts here — a fresh coinbase sits in mining escrow until the miner seals it, so the clock is never counted from the hit. |
| `Liquid` | liquidity observed; the forwarding window is open (`POOL_FWD_DEADLINE_H`, default 10 hours) |
| `Funded` | a verified forward arrived inside the window; settlement runs |
| `Paid` `*` | payout executed and the acta receipt written — one settlement per height, never a second |
| `Skipped` `*` | funded but the settlement window held no work: nothing to pay, no tx, no receipt — a distinct terminal state, never "paid with an empty tx id" |
| `Delinquent` `*` | liquid but no verified forward by the deadline: the finder's window work is forfeited, one strike is recorded, and `POOL_FWD_STRIKES` delinquencies ban the finder from forwarding |
| `Expired` `*` | the finder never signed the forwarding commitment: no payout, no penalty; the window advances |
| `Burned` `*` | never liquid within `POOL_LIQ_CAP_H` (default 80 hours): the escrowed funds burned without ever becoming spendable — no penalty; the window advances |

A same-height ghost round (a duplicate relay whose real round already
reached `Funded`/`Paid`) is suppressed: it downgrades to `Burned` with no
forfeit and no strike, and one settlement per height is the invariant
throughout.

## Exit codes

| code | trigger |
|---|---|
| 0 | serving (implicit) |
| 1 | a failed listen bind |
| 2 | refuse-to-start: `POOL_WALLET_ADDR` names a different address than the configured key; a `POOL_*` numeric value that fails to parse or is an explicit `0` where zero is meaningless (`POOL_SAMPLE_DEN`, `POOL_POLL_S` — typed refusal naming the env and the value — fail-closed, never a silent default) |

(With settlement on and a missing/invalid key the pool fails closed by
downgrading to settlement-off and keeps running — it does not exit.)

## Honest v0.1 limitation

Share credit is **digest-cheap**: the pool checks the reported `pow_digest`
against the share target but does not recompute the forward per share
(that GPU-sized work is exactly what the network itself runs on every
block). Share-level forgery is therefore possible — and self-defeating:
only blocks that pass the node's GPU full-recompute settle payouts, and
settlement re-prorates over the whole window, so a miner injecting fake
shares dilutes its own percentage while honest miners stay proportional.
The pool now backs this with GPU spot-checks: it pushes `spotcheck`
challenges over the pool link, answered on the same GPU forward path the
miner's verify-RPC already runs, under a
pool-wide per-minute budget with a per-miner three-strikes rule — a miner that fails its checks
is dropped. Between spot-checks the credit stays digest-cheap, so the
self-defeating-forgery argument above still covers the window.

## Layout

| path | contents |
|---|---|
| `crates/vidi-pool/` | the `vidi-pool` server bin + share/payout library |

Cross-workspace note: depends on `tnet-core`, `vidi-sdk` and `vidi-acta`
from the sibling workspaces via relative paths (valid within this monorepo).
A standalone release resolves the same crates from their published versions
instead — the release flow swaps the path dependencies for versioned ones.

Testnet tokens have no value.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).

**If you use this code**, Apache-2.0 lets you use, modify and redistribute it
— including in closed-source and commercial products — without publishing your
own changes. In return, keep the attribution visible: ship the
[`LICENSE`](LICENSE) alongside the code, keep the copyright/SPDX notices in the
source files, and mark files you changed. You do
not have to credit VIDI in your product UI or marketing; the obligation
attaches to the distributed code. You may not use the VIDI name or logo as if
your product were official.
