---
name: verify-e2ee-ratchet
description: "Formally verify Signal Protocol v3 X3DH and Double Ratchet session safety in crates/zalo-e2ee/src/ratchet.rs using TLA+ and /statechart. Use whenever modifying E2EE session setup, encrypt/decrypt flows, DH ratchet steps, skipped-key replay protection, or one-time prekey handling in rust-zalo."
---

# Verify Zalo E2EE Double Ratchet & X3DH

Formally checks every reachable ordering of X3DH setup, message encryption/decryption, DH ratchet turns, bad-MAC packets (both `SignalMessage` and `PreKeySignalMessage`), and replay attempts in `crates/zalo-e2ee/src/ratchet.rs` within bounded scope using TLA+ (`spec/E2eeRatchet.tla`, `spec/E2eeRatchet.cfg`, and plain-English view `spec/E2eeRatchet.view.mjs`).

## Coverage record & sync commit

- **Sync commit:** working tree (post-`c898794`: Zalo wire interop + `previous_counter` + `previous_sessions` archive/fallback)
- **Covered file:** `crates/zalo-e2ee/src/ratchet.rs`
- **Covered functions:**
  - `RatchetSession::init_alice` (`lines 344–403`)
  - `RatchetSession::init_bob` (`lines 405–452`)
  - `RatchetSession::encrypt` (`lines 454–505`)
  - `RatchetSession::decrypt_signal_message` & `decrypt_signal_message_inner` (`lines 508–641`)
  - `RatchetSession::archive_prior_session` (`lines 644–652`)
  - `RatchetSession::dh_ratchet_step` (`lines 654–716`)
  - `E2eeEngine::new`, `public_bundle`, `establish_session`, `encrypt_for`, `decrypt_from` (`lines 1754–1988`)

Before trusting the model on a new change, check whether covered code changed after the sync commit:

```bash
git diff bfe73c6..HEAD -- crates/zalo-e2ee/src/ratchet.rs
```

If that diff touches any covered function, inspect the diff line by line and update `spec/E2eeRatchet.tla` so every action still matches the Rust code step-for-step before interpreting results. Only advance the **Sync commit** above after confirming `spec/E2eeRatchet.tla` accurately describes the code at the new commit and re-checking it.

## Properties verified

| Invariant | Promise (plain words) | User harm if broken | Status at `bfe73c6` |
| --- | --- | --- | --- |
| `NoUnauthenticatedStateMutation` | Rejecting a tampered or forged message with an invalid MAC leaves the receiver's session state and one-time prekey pool untouched. | A single corrupted or forged packet silently corrupts keys, clears `pending_pre_key`, burns a one-time prekey, or consumes message counters. | **PASSES** |
| `BenignBurstDeliveryPreserved` | Every authentic message in a multi-message burst with no attacker decrypts cleanly on the receiver. | Sending two messages before the peer replies breaks the second message permanently when a one-time prekey was used. | **PASSES** |
| `DeliverySurvivesBadMac` | Authentic messages still decrypt cleanly after a bad-MAC packet has been rejected. | One corrupted or forged packet permanently locks users out of an E2EE conversation or drops real messages. | **PASSES** |
| `NoPreKeyReplay` | A `PreKeySignalMessage` that has already been decrypted is never accepted a second time. | An attacker can replay the initial message (when no one-time prekey was used) to re-deliver it and reset the receiver's session. | **PASSES** |
| `NoSignalReplay` | A `SignalMessage` produced by `E2eeEngine::encrypt_for` that has already been decrypted is never accepted a second time. | Duplicate or replayed messages could be silently re-accepted into a chat. | **PASSES** |
| `NoDeadlock` | Every modeled execution can progress cleanly to completion within bounds. | Protocol stalls before completing a normal exchange. | **PASSES** |

## Scope, bounds, and assumptions

- **Bounds (`spec/E2eeRatchet.cfg`):** `MaxAliceMsgs = 2`, `MaxBobMsgs = 2`, both X3DH bundle modes (`useOpk \in {TRUE, FALSE}`), at most 1 forged/bad-MAC packet (`SignalMessage` or `PreKeySignalMessage`), and at most 1 replay attempt per envelope kind. Explores 524 distinct states in under 1 second, including out-of-order `skipped_keys` insertion and removal.
- **Cryptographic idealization:** X25519 DH, HKDF-SHA256, HMAC-SHA256, and AES-256-CBC are modeled symbolically — MAC verification succeeds if and only if both sides share matching X3DH OPK usage, uncorrupted DH root keys, matching Bob DH ratchet generation (`bobDhGen`), and matching epoch/counter.
- **Out of scope:** `GroupSenderKey` (`lines 609–716`), protobuf decode/framing errors, 60-digit Safety Numbers, eviction past the 8-chain `receiver_chains` cap, message gaps above `MAX_SKIP` (`2000`), and callers manually unwrapping a `PreKeySignalMessage` into a bare `SignalMessage`.

## How to run the check

1. Invoke the pstack `/statechart` skill on the TLA+ spec `.agents/skills/verify-e2ee-ratchet/spec/E2eeRatchet.tla` together with its config `.agents/skills/verify-e2ee-ratchet/spec/E2eeRatchet.cfg` and plain-English view `.agents/skills/verify-e2ee-ratchet/spec/E2eeRatchet.view.mjs`.
2. Direct `/statechart` output to a scratch directory outside this repository (for example `/tmp/zalo-e2ee-statechart`) so generated charts and TLC artifacts never enter the git working tree.
3. Read every invariant verdict and any shortest bug path or Mermaid diagram through `/statechart`.

## Distinguishing a real bug from a modeling error

Never trust a TLA+ violation on its own, and never weaken an invariant to make a check pass:

1. **Replay the shortest path against real Rust code:** Translate each numbered step from `/statechart`'s report into a concrete sequence of calls to `E2eeEngine::establish_session`, `encrypt_for`, and `decrypt_from` in a temporary test under `crates/zalo-e2ee/` and run `cargo test -p zalo-e2ee`.
2. **If the Rust test reproduces the failure:** It is a **real bug** in `crates/zalo-e2ee/src/ratchet.rs`. Report it with the exact counterexample steps and code locations; do not weaken the spec.
3. **If the Rust test succeeds where the model failed:** It is a **modeling error** in `spec/E2eeRatchet.tla` (for example, omitting a keypair regeneration or receiver-chain lookup that the Rust code actually performs). Fix `spec/E2eeRatchet.tla` so the modeled step matches `ratchet.rs` atomically, re-run `/statechart`, and verify again.

## Known baseline findings at commit `bfe73c6`

None. All 6 invariants pass across all 524 reachable states; the four findings reported at `090373e` were fixed in commit `bfe73c6` (atomic clone-and-commit decryption in `decrypt_signal_message`, `alice_base_key` session reuse wired through protobuf tag 13, and post-decryption OPK removal in `E2eeEngine::decrypt_from`). Any failing invariant is a new regression.

## Updating the verification when code changes

When you intentionally change ratchet or X3DH behavior in `crates/zalo-e2ee/src/ratchet.rs`:

1. Update the affected action(s) in `.agents/skills/verify-e2ee-ratchet/spec/E2eeRatchet.tla` so each modeled transition mirrors the exact order of checks and mutations in the updated Rust functions.
2. Re-run the spec with `/statechart` into a scratch directory outside the repo and confirm all invariants hold.
3. Run `cargo test -p zalo-e2ee` including a regression test covering the changed behavior.
4. Update the **Coverage record** line ranges and **Sync commit** in this `SKILL.md` to the new commit SHA.
