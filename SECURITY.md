# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities to **dev@vidichain.com** (or open a GitHub
security advisory on this repository). Include the affected crate, a
minimal reproduction, and the commit you tested against. Please do not
open a public issue for an unpatched vulnerability.

## Scope

- The split is the red line: settlement pays 70% to miners, 30% to
  stakers, 0% to developers - any code path that deviates from the
  protocol constants is a defect against the project's non-negotiable
  terms, and the conservation faces must fail loudly.
- Attribution: share credit follows the account id the share carried;
  mis-attribution (or double-counting one miner's shares across
  rounds) misroutes real payouts.
- Deadline/strike faces: obligation clocks, strikes, decay and ban
  sentences must apply exactly as documented - a silent strike on an
  honest finder during a chain stall is exactly the defect class this
  crate has already paid for once.
- Hostile shares: oversized, malformed or replayed share payloads are
  typed refusals, never a crash.
