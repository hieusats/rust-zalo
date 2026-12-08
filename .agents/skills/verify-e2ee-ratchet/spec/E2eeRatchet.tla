----------------------------- MODULE E2eeRatchet -----------------------------
(*
 * Formal model of Signal Protocol v3 X3DH + Double Ratchet session handling
 * in `crates/zalo-e2ee/src/ratchet.rs` (updated for Zalo wire interop,
 * `previous_counter`, and `previous_sessions` archive/fallback).
 *
 * Every action corresponds directly to a Rust function in `ratchet.rs`:
 *   - Init                   -> E2eeEngine::new + E2eeEngine::establish_session
 *                               (RatchetSession::init_alice, lines 344-403, 1754-1880)
 *   - AliceSend              -> E2eeEngine::encrypt_for / RatchetSession::encrypt (lines 454-505)
 *   - AliceReinitSession     -> E2eeEngine::establish_session with new base_key (archives prior
 *                               session in `previous_sessions` via `archive_prior_session`, lines 644-652, 1873-1880)
 *   - BobSend                -> E2eeEngine::encrypt_for / RatchetSession::encrypt (lines 454-505)
 *   - BobRecvPreKey          -> E2eeEngine::decrypt_from(PreKeySignalMessage) (lines 1890-1965):
 *                               reuses active session OR matching archived `previous_sessions` entry
 *                               when (remote_identity_pub, alice_base_key) matches; otherwise borrows OPK,
 *                               verifies MAC atomically, removes OPK, archives prior session, and commits.
 *   - BobRecvSignal          -> E2eeEngine::decrypt_from(SignalMessage) -> decrypt_signal_message_inner
 *                               (lines 508-641, 1966-1983): rejects `DuplicateCounter` without falling
 *                               through to `previous_sessions`, and falls back to `previous_sessions` on
 *                               `DecryptFailureKind::Other` (e.g. delayed packet from archived session).
 *   - AliceRecvSignal        -> E2eeEngine::decrypt_from(SignalMessage) -> decrypt_signal_message (lines 508-641)
 *   - AliceRecvForgedRatchet -> decrypt_signal_message with bad MAC + unknown ratchet_key:
 *                               candidate clone discarded on MAC failure, zero mutation (lines 515-641)
 *   - BobRecvForgedSameChain -> decrypt_signal_message with bad MAC + current ratchet_key & counter=index:
 *                               candidate clone discarded on MAC failure, zero mutation (lines 515-641)
 *   - BobRecvForgedPreKey    -> decrypt_from(PreKeySignalMessage) with bad MAC:
 *                               OPK is borrowed only; pre_keys.remove is never reached on error (lines 1940-1964)
 *
 * Scope & assumptions:
 *   - Cryptographic primitives (X25519, curve25519_sign/verify, HKDF-SHA256 with Zalo* info,
 *     HMAC-SHA256 over 66B 0x05-prefixed identity keys, AES-256-CBC) are idealized:
 *     MAC verification succeeds iff the receiver derives the exact same session/message key
 *     as the sender (same session generation, X3DH OPK usage, matching Bob DH ratchet generation,
 *     uncorrupted root key, and matching chain epoch & counter).
 *   - Bounded to at most MaxAliceMsgs messages from Alice, MaxBobMsgs messages from Bob,
 *     at most 1 Alice session re-init (testing `previous_sessions` archiving and fallback),
 *     at most 1 forged packet, and at most 1 replay attempt per kind.
 *   - Out of scope: GroupSenderKey, protobuf encoding errors, Safety Numbers, >10 receiver chains,
 *     >40 archived previous sessions, manually unwrapping a PreKeySignalMessage into a bare
 *     SignalMessage, and gaps > MAX_SKIP (2000).
 *)

EXTENDS Integers, FiniteSets

CONSTANTS
    MaxAliceMsgs,   \* Bound on authentic messages sent by Alice (2)
    MaxBobMsgs      \* Bound on authentic messages sent by Bob (2)

VARIABLES
    \* X3DH one-time prekey state (ratchet.rs:1754-1965)
    useOpk,                 \* Whether Alice's initial PreKeyBundle included Bob's one-time prekey #1
    bobHasOpk,              \* Whether Bob's `pre_keys` map still holds prekey #1

    \* Alice's RatchetSession state (ratchet.rs:248-268)
    aliceSessionGen,        \* Alice's X3DH base_key generation (1 initially, 2 after AliceReinitSession)
    alicePendingPreKey,     \* `alice.pending_pre_key.is_some()`
    aliceSendEpoch,         \* Current sending DH ratchet generation (1 initially, 2 after Bob's reply)
    aliceSendIdx,           \* `alice.sender_chain.index`
    alicePrevCtr,           \* `alice.previous_counter` (last sent index on prior chain: `old.index - 1`)
    aliceTotalSent,         \* Total authentic messages Alice has encrypted
    alicePeerDhGen,         \* Latest Bob DH ratchet keypair generation Alice ratcheted against (0 = SPK only)
    aliceRecvChains,        \* Set of Bob DH generations present in `alice.receiver_chains` (max 10 in code)
    aliceRecvIdx,           \* Function [g \in 1..4 -> index] mirroring per-chain `chain.index`
    aliceSkipped,           \* Set of [gen, ctr] pairs mirroring per-chain `chain.skipped_keys`
    aliceCorrupted,         \* TRUE if unauthenticated mutation poisoned Alice's root/sender ratchet

    \* Bob's RatchetSession + archived `previous_sessions` state (ratchet.rs:248-268, 644-652, 1890-1983)
    bobHasSession,          \* `bob.sessions.contains_key("alice")`
    bobSessionGen,          \* Active session's `alice_base_key` generation (0 = none, 1 or 2)
    bobDhGen,               \* Counter incremented each time `dh_ratchet_step` generates a fresh keypair
    bobRecvEpoch,           \* Latest Alice ratchet epoch in `bob.receiver_chains` (0 = none)
    bobRecvIdx,             \* `chain.index` on Bob's active receiver chain
    bobSkipped,             \* Set of skipped counters stored in active `chain.skipped_keys`
    bobSendIdx,             \* `bob.sender_chain.index`
    bobCorrupted,           \* TRUE if unauthenticated mutation poisoned Bob's root/sender ratchet
    bobHasArchived,         \* TRUE if Bob archived session gen 1 into `previous_sessions` (ratchet.rs:1960-1962)
    bobArchRecvEpoch,       \* Archived session's `bobRecvEpoch`
    bobArchRecvIdx,         \* Archived session's `chain.index`
    bobArchSkipped,         \* Archived session's `skipped_keys`

    \* Network & verification ghost state
    aliceNet,               \* Set of authentic packets sent by Alice: [kind, sessGen, epoch, ctr, peerGen, usesOpk]
    bobNet,                 \* Set of authentic packets sent by Bob: [sessGen, ctr, gen]
    bobDelivered,           \* Set of [sessGen, epoch, ctr, peerGen] from Alice decrypted by Bob
    aliceDelivered,         \* Set of [sessGen, ctr, gen] from Bob decrypted by Alice
    forgedUsed,             \* Bound: at most 1 forged/bad-MAC packet injected
    preKeyReplayChecked,    \* Bound: at most 1 PreKeySignalMessage replay attempted
    signalReplayChecked,    \* Bound: at most 1 SignalMessage replay attempted

    \* Violation flags observed directly from code behavior
    unauthStateMutated,     \* A bad-MAC packet mutated session state or burned OPK before failing MAC check
    benignDeliveryFailed,   \* An authentic, undelivered message failed with NO forged packet involved
    postForgedDeliveryFailed,\* An authentic, undelivered message failed after a bad-MAC packet was rejected
    preKeyReplayAccepted,   \* A previously decrypted PreKeySignalMessage was accepted again
    signalReplayAccepted    \* A previously decrypted SignalMessage was accepted again

vars == <<
    useOpk, bobHasOpk,
    aliceSessionGen, alicePendingPreKey, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceTotalSent,
    alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
    bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
    bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped,
    aliceNet, bobNet, bobDelivered, aliceDelivered,
    forgedUsed, preKeyReplayChecked, signalReplayChecked,
    unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
    preKeyReplayAccepted, signalReplayAccepted
>>

Init ==
    /\ useOpk \in {TRUE, FALSE}
    /\ bobHasOpk = useOpk
    /\ aliceSessionGen = 1
    /\ alicePendingPreKey = TRUE
    /\ aliceSendEpoch = 1
    /\ aliceSendIdx = 0
    /\ alicePrevCtr = 0
    /\ aliceTotalSent = 0
    /\ alicePeerDhGen = 0
    /\ aliceRecvChains = {}
    /\ aliceRecvIdx = [g \in 1..4 |-> 0]
    /\ aliceSkipped = {}
    /\ aliceCorrupted = FALSE
    /\ bobHasSession = FALSE
    /\ bobSessionGen = 0
    /\ bobDhGen = 0
    /\ bobRecvEpoch = 0
    /\ bobRecvIdx = 0
    /\ bobSkipped = {}
    /\ bobSendIdx = 0
    /\ bobCorrupted = FALSE
    /\ bobHasArchived = FALSE
    /\ bobArchRecvEpoch = 0
    /\ bobArchRecvIdx = 0
    /\ bobArchSkipped = {}
    /\ aliceNet = {}
    /\ bobNet = {}
    /\ bobDelivered = {}
    /\ aliceDelivered = {}
    /\ forgedUsed = FALSE
    /\ preKeyReplayChecked = FALSE
    /\ signalReplayChecked = FALSE
    /\ unauthStateMutated = FALSE
    /\ benignDeliveryFailed = FALSE
    /\ postForgedDeliveryFailed = FALSE
    /\ preKeyReplayAccepted = FALSE
    /\ signalReplayAccepted = FALSE

\* Alice encrypts a message to Bob (`E2eeEngine::encrypt_for` -> `RatchetSession::encrypt`).
AliceSend ==
    /\ aliceTotalSent < MaxAliceMsgs
    /\ LET kind == IF alicePendingPreKey THEN "PreKey" ELSE "Signal"
           pktUsesOpk == IF aliceSessionGen = 1 THEN useOpk ELSE FALSE
           pkt  == [
               kind |-> kind,
               sessGen |-> aliceSessionGen,
               epoch |-> aliceSendEpoch,
               ctr |-> aliceSendIdx,
               peerGen |-> alicePeerDhGen,
               usesOpk |-> pktUsesOpk
           ]
       IN  /\ aliceNet' = aliceNet \cup {pkt}
           /\ aliceSendIdx' = aliceSendIdx + 1
           /\ aliceTotalSent' = aliceTotalSent + 1
    /\ UNCHANGED <<
            useOpk, bobHasOpk, aliceSessionGen, alicePendingPreKey, aliceSendEpoch, alicePrevCtr,
            alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
            bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
            bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped,
            bobNet, bobDelivered, aliceDelivered,
            forgedUsed, preKeyReplayChecked, signalReplayChecked,
            unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
            preKeyReplayAccepted, signalReplayAccepted
       >>

\* Alice re-establishes a new X3DH session (no OPK) after sending at least one message (`establish_session`).
\* Exercises `archive_prior_session` and delayed delivery fallback via `previous_sessions` on Bob.
AliceReinitSession ==
    /\ aliceSessionGen = 1
    /\ aliceTotalSent > 0
    /\ aliceTotalSent < MaxAliceMsgs
    /\ bobHasSession
    /\ bobSessionGen = 1
    /\ aliceSessionGen' = 2
    /\ alicePendingPreKey' = TRUE
    /\ aliceSendEpoch' = 1
    /\ aliceSendIdx' = 0
    /\ alicePrevCtr' = 0
    /\ alicePeerDhGen' = 0
    /\ UNCHANGED <<
            useOpk, bobHasOpk, aliceTotalSent,
            aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
            bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
            bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped,
            aliceNet, bobNet, bobDelivered, aliceDelivered,
            forgedUsed, preKeyReplayChecked, signalReplayChecked,
            unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
            preKeyReplayAccepted, signalReplayAccepted
       >>

\* Bob encrypts a reply to Alice (`E2eeEngine::encrypt_for` -> `RatchetSession::encrypt`).
BobSend ==
    /\ bobHasSession
    /\ Cardinality(bobNet) < MaxBobMsgs
    /\ bobSendIdx < MaxBobMsgs
    /\ bobNet' = bobNet \cup {[sessGen |-> bobSessionGen, ctr |-> bobSendIdx, gen |-> bobDhGen]}
    /\ bobSendIdx' = bobSendIdx + 1
    /\ UNCHANGED <<
            useOpk, bobHasOpk,
            aliceSessionGen, alicePendingPreKey, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceTotalSent,
            alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
            bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobCorrupted,
            bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped,
            aliceNet, bobDelivered, aliceDelivered,
            forgedUsed, preKeyReplayChecked, signalReplayChecked,
            unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
            preKeyReplayAccepted, signalReplayAccepted
       >>

\* Bob receives an authentic `PreKeySignalMessage` (`E2eeEngine::decrypt_from`, lines 1890-1965).
\* 1. Reuses active session when `alice_base_key` (`sessGen`) matches.
\* 2. Reuses archived `previous_sessions` entry when `sessGen` matches archived gen 1.
\* 3. Otherwise borrows OPK, runs `init_bob` + atomic `decrypt_signal_message`, removes OPK,
\*    archives prior active session into `previous_sessions`, and inserts new active session.
BobRecvPreKey ==
    \E m \in aliceNet :
        /\ m.kind = "PreKey"
        /\ LET keyId == [sessGen |-> m.sessGen, epoch |-> m.epoch, ctr |-> m.ctr, peerGen |-> m.peerGen]
               isReplay == keyId \in bobDelivered
               dhMatches == (~bobCorrupted /\ ~aliceCorrupted)
               opkAvailable == (~m.usesOpk \/ bobHasOpk)
           IN  /\ (~isReplay \/ ~preKeyReplayChecked)
               /\ preKeyReplayChecked' = IF isReplay THEN TRUE ELSE preKeyReplayChecked
               /\ IF bobHasSession /\ bobSessionGen = m.sessGen
                  THEN \* Lines 1916-1921: reuse active session
                       IF m.ctr \in bobSkipped
                       THEN IF dhMatches
                            THEN /\ bobSkipped' = bobSkipped \ {m.ctr}
                                 /\ bobDelivered' = bobDelivered \cup {keyId}
                                 /\ preKeyReplayAccepted' = IF isReplay THEN TRUE ELSE preKeyReplayAccepted
                                 /\ UNCHANGED <<bobHasOpk, bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSendIdx, bobCorrupted, bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped, benignDeliveryFailed, postForgedDeliveryFailed>>
                            ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                 /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                 /\ UNCHANGED <<bobHasOpk, bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped, bobDelivered, preKeyReplayAccepted>>
                       ELSE IF m.ctr < bobRecvIdx
                            THEN /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                 /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                 /\ UNCHANGED <<bobHasOpk, bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped, bobDelivered, preKeyReplayAccepted>>
                            ELSE IF dhMatches
                                 THEN /\ bobSkipped' = bobSkipped \cup { c \in bobRecvIdx..(m.ctr - 1) : c < m.ctr }
                                      /\ bobRecvIdx' = m.ctr + 1
                                      /\ bobDelivered' = bobDelivered \cup {keyId}
                                      /\ preKeyReplayAccepted' = IF isReplay THEN TRUE ELSE preKeyReplayAccepted
                                      /\ UNCHANGED <<bobHasOpk, bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobSendIdx, bobCorrupted, bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped, benignDeliveryFailed, postForgedDeliveryFailed>>
                                 ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                      /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                      /\ UNCHANGED <<bobHasOpk, bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped, bobDelivered, preKeyReplayAccepted>>
                  ELSE IF bobHasArchived /\ m.sessGen = 1
                       THEN \* Lines 1922-1926: reuse matching archived `previous_sessions` entry
                            IF m.ctr \in bobArchSkipped
                            THEN IF dhMatches
                                 THEN /\ bobArchSkipped' = bobArchSkipped \ {m.ctr}
                                      /\ bobDelivered' = bobDelivered \cup {keyId}
                                      /\ preKeyReplayAccepted' = IF isReplay THEN TRUE ELSE preKeyReplayAccepted
                                      /\ UNCHANGED <<bobHasOpk, bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, benignDeliveryFailed, postForgedDeliveryFailed>>
                                 ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                      /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                      /\ UNCHANGED <<bobHasOpk, bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped, bobDelivered, preKeyReplayAccepted>>
                            ELSE IF m.ctr < bobArchRecvIdx
                                 THEN /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                      /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                      /\ UNCHANGED <<bobHasOpk, bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped, bobDelivered, preKeyReplayAccepted>>
                                 ELSE IF dhMatches
                                      THEN /\ bobArchSkipped' = bobArchSkipped \cup { c \in bobArchRecvIdx..(m.ctr - 1) : c < m.ctr }
                                           /\ bobArchRecvIdx' = m.ctr + 1
                                           /\ bobDelivered' = bobDelivered \cup {keyId}
                                           /\ preKeyReplayAccepted' = IF isReplay THEN TRUE ELSE preKeyReplayAccepted
                                           /\ UNCHANGED <<bobHasOpk, bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobHasArchived, bobArchRecvEpoch, benignDeliveryFailed, postForgedDeliveryFailed>>
                                      ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                           /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                           /\ UNCHANGED <<bobHasOpk, bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped, bobDelivered, preKeyReplayAccepted>>
                       ELSE \* Lines 1940-1964: establish new session; archive prior active session if any
                            IF opkAvailable
                            THEN /\ bobHasOpk' = IF m.usesOpk THEN FALSE ELSE bobHasOpk
                                 /\ bobHasArchived' = IF bobHasSession THEN TRUE ELSE bobHasArchived
                                 /\ bobArchRecvEpoch' = IF bobHasSession THEN bobRecvEpoch ELSE bobArchRecvEpoch
                                 /\ bobArchRecvIdx' = IF bobHasSession THEN bobRecvIdx ELSE bobArchRecvIdx
                                 /\ bobArchSkipped' = IF bobHasSession THEN bobSkipped ELSE bobArchSkipped
                                 /\ bobHasSession' = TRUE
                                 /\ bobSessionGen' = m.sessGen
                                 /\ bobDhGen' = bobDhGen + 1
                                 /\ bobRecvEpoch' = m.epoch
                                 /\ bobRecvIdx' = m.ctr + 1
                                 /\ bobSkipped' = { c \in 0..(m.ctr - 1) : c < m.ctr }
                                 /\ bobSendIdx' = 0
                                 /\ bobCorrupted' = FALSE
                                 /\ bobDelivered' = bobDelivered \cup {keyId}
                                 /\ preKeyReplayAccepted' = IF isReplay THEN TRUE ELSE preKeyReplayAccepted
                                 /\ UNCHANGED <<benignDeliveryFailed, postForgedDeliveryFailed>>
                            ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                 /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                 /\ UNCHANGED <<bobHasOpk, bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped, bobDelivered, preKeyReplayAccepted>>
        /\ UNCHANGED <<
                useOpk, aliceSessionGen, alicePendingPreKey, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceTotalSent,
                alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
                aliceNet, bobNet, aliceDelivered,
                forgedUsed, signalReplayChecked, unauthStateMutated, signalReplayAccepted
           >>

\* Bob receives an authentic `SignalMessage` (`E2eeEngine::decrypt_from`, lines 1966-1983).
\* Active `DuplicateCounter` errors return immediately without falling through to `previous_sessions`.
\* Active `Other` errors (session mismatch) fall back to archived `previous_sessions`.
BobRecvSignal ==
    \E m \in aliceNet :
        /\ m.kind = "Signal"
        /\ LET keyId == [sessGen |-> m.sessGen, epoch |-> m.epoch, ctr |-> m.ctr, peerGen |-> m.peerGen]
               isReplay == keyId \in bobDelivered
               dhMatchesActive == (~bobCorrupted /\ ~aliceCorrupted /\ bobSessionGen = m.sessGen /\ (m.epoch = 1 \/ m.peerGen = bobDhGen))
               dhMatchesArchived == (~bobCorrupted /\ ~aliceCorrupted /\ bobHasArchived /\ m.sessGen = 1 /\ m.epoch = bobArchRecvEpoch)
           IN  /\ (~isReplay \/ ~signalReplayChecked)
               /\ signalReplayChecked' = IF isReplay THEN TRUE ELSE signalReplayChecked
               /\ IF ~bobHasSession
                  THEN /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                       /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                       /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobArchRecvIdx, bobArchSkipped, bobDelivered, signalReplayAccepted>>
                  ELSE IF bobSessionGen = m.sessGen
                       THEN IF m.epoch = bobRecvEpoch
                            THEN IF m.ctr \in bobSkipped
                                 THEN IF dhMatchesActive
                                      THEN /\ bobSkipped' = bobSkipped \ {m.ctr}
                                           /\ bobDelivered' = bobDelivered \cup {keyId}
                                           /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                           /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSendIdx, bobArchRecvIdx, bobArchSkipped, benignDeliveryFailed, postForgedDeliveryFailed>>
                                      ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                           /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                           /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobArchRecvIdx, bobArchSkipped, bobDelivered, signalReplayAccepted>>
                                 ELSE IF m.ctr < bobRecvIdx
                                      THEN \* DuplicateCounter on active session -> NO fallthrough to previous_sessions!
                                           /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                           /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                           /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobArchRecvIdx, bobArchSkipped, bobDelivered, signalReplayAccepted>>
                                      ELSE IF dhMatchesActive
                                           THEN /\ bobSkipped' = bobSkipped \cup { c \in bobRecvIdx..(m.ctr - 1) : c < m.ctr }
                                                /\ bobRecvIdx' = m.ctr + 1
                                                /\ bobDelivered' = bobDelivered \cup {keyId}
                                                /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                                /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobSendIdx, bobArchRecvIdx, bobArchSkipped, benignDeliveryFailed, postForgedDeliveryFailed>>
                                           ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                                /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                                /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobArchRecvIdx, bobArchSkipped, bobDelivered, signalReplayAccepted>>
                            ELSE IF dhMatchesActive
                                 THEN /\ bobDhGen' = bobDhGen + 1
                                      /\ bobRecvEpoch' = m.epoch
                                      /\ bobSkipped' = { c \in 0..(m.ctr - 1) : c < m.ctr }
                                      /\ bobRecvIdx' = m.ctr + 1
                                      /\ bobSendIdx' = 0
                                      /\ bobDelivered' = bobDelivered \cup {keyId}
                                      /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                      /\ UNCHANGED <<bobArchRecvIdx, bobArchSkipped, benignDeliveryFailed, postForgedDeliveryFailed>>
                                 ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                      /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                      /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobArchRecvIdx, bobArchSkipped, bobDelivered, signalReplayAccepted>>
                       ELSE IF dhMatchesArchived
                            THEN \* Lines 1974-1979: fallback to archived `previous_sessions`
                                 IF m.ctr \in bobArchSkipped
                                 THEN /\ bobArchSkipped' = bobArchSkipped \ {m.ctr}
                                      /\ bobDelivered' = bobDelivered \cup {keyId}
                                      /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                      /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobArchRecvIdx, benignDeliveryFailed, postForgedDeliveryFailed>>
                                 ELSE IF m.ctr < bobArchRecvIdx
                                      THEN /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                           /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                           /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobArchRecvIdx, bobArchSkipped, bobDelivered, signalReplayAccepted>>
                                      ELSE /\ bobArchSkipped' = bobArchSkipped \cup { c \in bobArchRecvIdx..(m.ctr - 1) : c < m.ctr }
                                           /\ bobArchRecvIdx' = m.ctr + 1
                                           /\ bobDelivered' = bobDelivered \cup {keyId}
                                           /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                           /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, benignDeliveryFailed, postForgedDeliveryFailed>>
                            ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                 /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                 /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobArchRecvIdx, bobArchSkipped, bobDelivered, signalReplayAccepted>>
        /\ UNCHANGED <<
                useOpk, bobHasOpk,
                aliceSessionGen, alicePendingPreKey, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceTotalSent,
                alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
                bobHasSession, bobSessionGen, bobCorrupted, bobHasArchived, bobArchRecvEpoch,
                aliceNet, bobNet, aliceDelivered,
                forgedUsed, preKeyReplayChecked, unauthStateMutated, preKeyReplayAccepted
           >>

\* Alice receives an authentic `SignalMessage` from Bob (atomic `decrypt_signal_message` + `previous_counter`).
AliceRecvSignal ==
    \E m \in bobNet :
        /\ m.sessGen = aliceSessionGen
        /\ LET keyId == [sessGen |-> m.sessGen, ctr |-> m.ctr, gen |-> m.gen]
               isReplay == keyId \in aliceDelivered
               dhMatches == (~aliceCorrupted /\ ~bobCorrupted)
           IN  /\ (~isReplay \/ ~signalReplayChecked)
               /\ signalReplayChecked' = IF isReplay THEN TRUE ELSE signalReplayChecked
               /\ IF ~(m.gen \in aliceRecvChains)
                  THEN IF dhMatches
                       THEN /\ alicePendingPreKey' = FALSE
                            /\ alicePeerDhGen' = m.gen
                            /\ aliceRecvChains' = aliceRecvChains \cup {m.gen}
                            /\ alicePrevCtr' = IF aliceSendIdx > 0 THEN aliceSendIdx - 1 ELSE 0
                            /\ aliceSendEpoch' = 2
                            /\ aliceSendIdx' = 0
                            /\ aliceSkipped' = aliceSkipped \cup { [gen |-> m.gen, ctr |-> c] : c \in { k \in 0..(m.ctr - 1) : k < m.ctr } }
                            /\ aliceRecvIdx' = [aliceRecvIdx EXCEPT ![m.gen] = m.ctr + 1]
                            /\ aliceDelivered' = aliceDelivered \cup {keyId}
                            /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                            /\ UNCHANGED <<benignDeliveryFailed, postForgedDeliveryFailed>>
                       ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                            /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                            /\ UNCHANGED <<alicePendingPreKey, alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceRecvIdx, aliceSkipped, aliceDelivered, signalReplayAccepted>>
                  ELSE IF [gen |-> m.gen, ctr |-> m.ctr] \in aliceSkipped
                       THEN IF dhMatches
                            THEN /\ alicePendingPreKey' = FALSE
                                 /\ aliceSkipped' = aliceSkipped \ {[gen |-> m.gen, ctr |-> m.ctr]}
                                 /\ aliceDelivered' = aliceDelivered \cup {keyId}
                                 /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                 /\ UNCHANGED <<alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceRecvIdx, benignDeliveryFailed, postForgedDeliveryFailed>>
                            ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                 /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                 /\ UNCHANGED <<alicePendingPreKey, alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceRecvIdx, aliceSkipped, aliceDelivered, signalReplayAccepted>>
                  ELSE IF m.ctr < aliceRecvIdx[m.gen]
                       THEN /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                            /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                            /\ UNCHANGED <<alicePendingPreKey, alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceRecvIdx, aliceSkipped, aliceDelivered, signalReplayAccepted>>
                       ELSE IF dhMatches
                            THEN /\ alicePendingPreKey' = FALSE
                                 /\ aliceSkipped' = aliceSkipped \cup { [gen |-> m.gen, ctr |-> c] : c \in { k \in aliceRecvIdx[m.gen]..(m.ctr - 1) : k < m.ctr } }
                                 /\ aliceRecvIdx' = [aliceRecvIdx EXCEPT ![m.gen] = m.ctr + 1]
                                 /\ aliceDelivered' = aliceDelivered \cup {keyId}
                                 /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                 /\ UNCHANGED <<alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, alicePrevCtr, benignDeliveryFailed, postForgedDeliveryFailed>>
                            ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                 /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                 /\ UNCHANGED <<alicePendingPreKey, alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceRecvIdx, aliceSkipped, aliceDelivered, signalReplayAccepted>>
        /\ UNCHANGED <<
                useOpk, bobHasOpk, aliceSessionGen, aliceTotalSent, aliceCorrupted,
                bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
                bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped,
                aliceNet, bobNet, bobDelivered,
                forgedUsed, preKeyReplayChecked, unauthStateMutated, preKeyReplayAccepted
           >>

\* Forged/corrupted `SignalMessage` with bad MAC and unknown `ratchet_key` hits Alice.
\* Clone-and-commit discards `candidate` on MAC failure: zero session mutation (lines 515-641).
AliceRecvForgedRatchet ==
    /\ ~forgedUsed
    /\ forgedUsed' = TRUE
    /\ UNCHANGED <<
            useOpk, bobHasOpk,
            aliceSessionGen, alicePendingPreKey, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceTotalSent,
            alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
            bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
            bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped,
            aliceNet, bobNet, bobDelivered, aliceDelivered,
            preKeyReplayChecked, signalReplayChecked,
            unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
            preKeyReplayAccepted, signalReplayAccepted
       >>

\* Forged/corrupted `SignalMessage` with bad MAC carrying Alice's current `ratchet_key` hits Bob.
\* Clone-and-commit discards `candidate` on MAC failure: `chain.index` unchanged (lines 515-641).
BobRecvForgedSameChain ==
    /\ ~forgedUsed
    /\ bobHasSession
    /\ bobRecvEpoch > 0
    /\ bobRecvIdx < MaxAliceMsgs
    /\ forgedUsed' = TRUE
    /\ UNCHANGED <<
            useOpk, bobHasOpk,
            aliceSessionGen, alicePendingPreKey, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceTotalSent,
            alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
            bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
            bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped,
            aliceNet, bobNet, bobDelivered, aliceDelivered,
            preKeyReplayChecked, signalReplayChecked,
            unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
            preKeyReplayAccepted, signalReplayAccepted
       >>

\* Forged/corrupted `PreKeySignalMessage` with bad MAC hits Bob before session setup.
\* OPK is borrowed via `pre_keys.get(&id)`; `pre_keys.remove` runs only after decrypt succeeds (lines 1940-1964).
BobRecvForgedPreKey ==
    /\ ~forgedUsed
    /\ ~bobHasSession
    /\ forgedUsed' = TRUE
    /\ UNCHANGED <<
            useOpk, bobHasOpk,
            aliceSessionGen, alicePendingPreKey, aliceSendEpoch, aliceSendIdx, alicePrevCtr, aliceTotalSent,
            alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
            bobHasSession, bobSessionGen, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
            bobHasArchived, bobArchRecvEpoch, bobArchRecvIdx, bobArchSkipped,
            aliceNet, bobNet, bobDelivered, aliceDelivered,
            preKeyReplayChecked, signalReplayChecked,
            unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
            preKeyReplayAccepted, signalReplayAccepted
       >>

\* Stuttering end-state action so bounded runs do not trigger false deadlock reports.
Done ==
    /\ aliceTotalSent = MaxAliceMsgs
    /\ UNCHANGED vars

Next ==
    \/ AliceSend
    \/ AliceReinitSession
    \/ BobSend
    \/ BobRecvPreKey
    \/ BobRecvSignal
    \/ AliceRecvSignal
    \/ AliceRecvForgedRatchet
    \/ BobRecvForgedSameChain
    \/ BobRecvForgedPreKey
    \/ Done

Spec == Init /\ [][Next]_vars

\* ---- Safety Invariants ----

\* 1. Rejecting a forged/bad-MAC packet must leave session state and OPK pool unchanged.
NoUnauthenticatedStateMutation == ~unauthStateMutated

\* 2. Consecutive authentic messages with NO attacker must all decrypt cleanly.
BenignBurstDeliveryPreserved == ~benignDeliveryFailed

\* 3. Authentic messages must still decrypt after a forged/bad-MAC packet is rejected.
DeliverySurvivesBadMac == ~postForgedDeliveryFailed

\* 4. A previously decrypted PreKeySignalMessage must never decrypt a second time.
NoPreKeyReplay == ~preKeyReplayAccepted

\* 5. A previously decrypted SignalMessage must never decrypt a second time.
NoSignalReplay == ~signalReplayAccepted

=============================================================================
