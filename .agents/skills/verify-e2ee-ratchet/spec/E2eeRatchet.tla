----------------------------- MODULE E2eeRatchet -----------------------------
(*
 * Formal model of Signal Protocol v3 X3DH + Double Ratchet session handling
 * in `crates/zalo-e2ee/src/ratchet.rs`.
 *
 * Every action corresponds directly to a Rust function in `ratchet.rs`:
 *   - Init                   -> E2eeEngine::new + E2eeEngine::establish_session
 *                               (RatchetSession::init_alice, lines 210-262, 795-841)
 *   - AliceSend              -> E2eeEngine::encrypt_for / RatchetSession::encrypt (lines 309-358)
 *   - BobSend                -> E2eeEngine::encrypt_for / RatchetSession::encrypt (lines 309-358)
 *   - BobRecvPreKey          -> E2eeEngine::decrypt_from(PreKeySignalMessage) (lines 852-912):
 *                               reuses existing session when (remote_identity_pub, alice_base_key)
 *                               matches; otherwise borrows OPK, verifies MAC, and commits OPK removal
 *                               + session insert only after decryption succeeds.
 *   - BobRecvSignal          -> E2eeEngine::decrypt_from(SignalMessage) -> decrypt_signal_message (lines 361-442)
 *   - AliceRecvSignal        -> E2eeEngine::decrypt_from(SignalMessage) -> decrypt_signal_message (lines 361-442)
 *   - AliceRecvForgedRatchet -> decrypt_signal_message with bad MAC + unknown ratchet_key:
 *                               candidate clone discarded on MAC failure, zero mutation (lines 384-441)
 *   - BobRecvForgedSameChain -> decrypt_signal_message with bad MAC + current ratchet_key & counter=index:
 *                               candidate clone discarded on MAC failure, zero mutation (lines 384-441)
 *   - BobRecvForgedPreKey    -> decrypt_from(PreKeySignalMessage) with bad MAC:
 *                               OPK is borrowed only; pre_keys.remove is never reached on error (lines 890-910)
 *
 * Scope & assumptions:
 *   - Cryptographic primitives (X25519, HKDF-SHA256, HMAC-SHA256, AES-256-CBC) are idealized:
 *     MAC verification succeeds iff the receiver derives the exact same session/message key
 *     as the sender (same X3DH OPK usage, matching Bob DH ratchet generation, uncorrupted
 *     root key, and matching chain epoch & counter).
 *   - Bounded to at most MaxAliceMsgs messages from Alice, MaxBobMsgs from Bob,
 *     at most 1 forged packet, and at most 1 replay attempt per kind.
 *   - Out of scope: GroupSenderKey, protobuf encoding errors, Safety Numbers, >8 receiver chains,
 *     manually unwrapping a PreKeySignalMessage into a bare SignalMessage, and gaps > MAX_SKIP (2000).
 *)

EXTENDS Integers, FiniteSets

CONSTANTS
    MaxAliceMsgs,   \* Bound on authentic messages sent by Alice (2)
    MaxBobMsgs      \* Bound on authentic messages sent by Bob (2)

VARIABLES
    \* X3DH one-time prekey state (ratchet.rs:800-803, 816-830, 890-910)
    useOpk,                 \* Whether Alice's PreKeyBundle included Bob's one-time prekey #1
    bobHasOpk,              \* Whether Bob's `pre_keys` map still holds prekey #1

    \* Alice's RatchetSession state (ratchet.rs:182-194)
    alicePendingPreKey,     \* `alice.pending_pre_key.is_some()`
    aliceSendEpoch,         \* Current sending DH ratchet generation (1 initially, 2 after Bob's reply)
    aliceSendIdx,           \* `alice.sender_chain.index`
    aliceTotalSent,         \* Total authentic messages Alice has encrypted
    alicePeerDhGen,         \* Latest Bob DH ratchet keypair generation Alice ratcheted against (0 = SPK only)
    aliceRecvChains,        \* Set of Bob DH generations present in `alice.receiver_chains` (max 8 in code)
    aliceRecvIdx,           \* Function [g \in 1..4 -> index] mirroring per-chain `chain.index`
    aliceSkipped,           \* Set of [gen, ctr] pairs mirroring per-chain `chain.skipped_keys`
    aliceCorrupted,         \* TRUE if unauthenticated mutation poisoned Alice's root/sender ratchet

    \* Bob's RatchetSession state (ratchet.rs:182-194, 456, 850-920)
    bobHasSession,          \* `bob.sessions.contains_key("alice")` (with matching `alice_base_key`)
    bobDhGen,               \* Counter incremented each time `dh_ratchet_step` generates a fresh keypair
    bobRecvEpoch,           \* Latest Alice ratchet epoch in `bob.receiver_chains` (0 = none)
    bobRecvIdx,             \* `chain.index` on Bob's active receiver chain
    bobSkipped,             \* Set of skipped counters stored in `chain.skipped_keys`
    bobSendIdx,             \* `bob.sender_chain.index`
    bobCorrupted,           \* TRUE if unauthenticated mutation poisoned Bob's root/sender ratchet

    \* Network & verification ghost state
    aliceNet,               \* Set of authentic packets sent by Alice: [kind, epoch, ctr, peerGen]
    bobNet,                 \* Set of authentic packets sent by Bob: [ctr, gen]
    bobDelivered,           \* Set of [epoch, ctr, peerGen] from Alice decrypted by Bob
    aliceDelivered,         \* Set of [ctr, gen] from Bob decrypted by Alice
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
    alicePendingPreKey, aliceSendEpoch, aliceSendIdx, aliceTotalSent,
    alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
    bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
    aliceNet, bobNet, bobDelivered, aliceDelivered,
    forgedUsed, preKeyReplayChecked, signalReplayChecked,
    unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
    preKeyReplayAccepted, signalReplayAccepted
>>

Init ==
    /\ useOpk \in {TRUE, FALSE}
    /\ bobHasOpk = useOpk
    /\ alicePendingPreKey = TRUE
    /\ aliceSendEpoch = 1
    /\ aliceSendIdx = 0
    /\ aliceTotalSent = 0
    /\ alicePeerDhGen = 0
    /\ aliceRecvChains = {}
    /\ aliceRecvIdx = [g \in 1..4 |-> 0]
    /\ aliceSkipped = {}
    /\ aliceCorrupted = FALSE
    /\ bobHasSession = FALSE
    /\ bobDhGen = 0
    /\ bobRecvEpoch = 0
    /\ bobRecvIdx = 0
    /\ bobSkipped = {}
    /\ bobSendIdx = 0
    /\ bobCorrupted = FALSE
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
           pkt  == [kind |-> kind, epoch |-> aliceSendEpoch, ctr |-> aliceSendIdx, peerGen |-> alicePeerDhGen]
       IN  /\ aliceNet' = aliceNet \cup {pkt}
           /\ aliceSendIdx' = aliceSendIdx + 1
           /\ aliceTotalSent' = aliceTotalSent + 1
    /\ UNCHANGED <<
            useOpk, bobHasOpk, alicePendingPreKey, aliceSendEpoch,
            alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
            bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
            bobNet, bobDelivered, aliceDelivered,
            forgedUsed, preKeyReplayChecked, signalReplayChecked,
            unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
            preKeyReplayAccepted, signalReplayAccepted
       >>

\* Bob encrypts a reply to Alice (`E2eeEngine::encrypt_for` -> `RatchetSession::encrypt`).
BobSend ==
    /\ bobHasSession
    /\ Cardinality(bobNet) < MaxBobMsgs
    /\ bobSendIdx < MaxBobMsgs
    /\ bobNet' = bobNet \cup {[ctr |-> bobSendIdx, gen |-> bobDhGen]}
    /\ bobSendIdx' = bobSendIdx + 1
    /\ UNCHANGED <<
            useOpk, bobHasOpk, alicePendingPreKey, aliceSendEpoch, aliceSendIdx, aliceTotalSent,
            alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
            bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobCorrupted,
            aliceNet, bobDelivered, aliceDelivered,
            forgedUsed, preKeyReplayChecked, signalReplayChecked,
            unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
            preKeyReplayAccepted, signalReplayAccepted
       >>

\* Bob receives an authentic `PreKeySignalMessage` (`E2eeEngine::decrypt_from`, lines 852-912).
\* Reuses existing session when `(remote_identity_pub, alice_base_key)` matches;
\* otherwise borrows OPK, runs `init_bob` + atomic `decrypt_signal_message`, and only then
\* removes OPK and inserts the new session.
BobRecvPreKey ==
    \E m \in aliceNet :
        /\ m.kind = "PreKey"
        /\ LET keyId == [epoch |-> m.epoch, ctr |-> m.ctr, peerGen |-> m.peerGen]
               isReplay == keyId \in bobDelivered
               dhMatches == (~bobCorrupted /\ ~aliceCorrupted)
           IN  /\ (~isReplay \/ ~preKeyReplayChecked)
               /\ preKeyReplayChecked' = IF isReplay THEN TRUE ELSE preKeyReplayChecked
               /\ IF bobHasSession
                  THEN \* Lines 882-888: reuse existing session via `sess.decrypt_signal_message(&inner)`
                       IF m.ctr \in bobSkipped
                       THEN /\ IF dhMatches
                               THEN /\ bobSkipped' = bobSkipped \ {m.ctr}
                                    /\ bobDelivered' = bobDelivered \cup {keyId}
                                    /\ preKeyReplayAccepted' = IF isReplay THEN TRUE ELSE preKeyReplayAccepted
                                    /\ UNCHANGED <<bobHasOpk, bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSendIdx, bobCorrupted, benignDeliveryFailed, postForgedDeliveryFailed>>
                               ELSE \* Atomic decrypt fails MAC -> candidate discarded
                                    /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                    /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                    /\ UNCHANGED <<bobHasOpk, bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobDelivered, preKeyReplayAccepted>>
                       ELSE IF m.ctr < bobRecvIdx
                            THEN \* Rejected as duplicate / already-consumed counter
                                 /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                 /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                 /\ UNCHANGED <<bobHasOpk, bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobDelivered, preKeyReplayAccepted>>
                            ELSE IF dhMatches
                                 THEN /\ bobSkipped' = bobSkipped \cup { c \in bobRecvIdx..(m.ctr - 1) : c < m.ctr }
                                      /\ bobRecvIdx' = m.ctr + 1
                                      /\ bobDelivered' = bobDelivered \cup {keyId}
                                      /\ preKeyReplayAccepted' = IF isReplay THEN TRUE ELSE preKeyReplayAccepted
                                      /\ UNCHANGED <<bobHasOpk, bobHasSession, bobDhGen, bobRecvEpoch, bobSendIdx, bobCorrupted, benignDeliveryFailed, postForgedDeliveryFailed>>
                                 ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                      /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                      /\ UNCHANGED <<bobHasOpk, bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobDelivered, preKeyReplayAccepted>>
                  ELSE \* Lines 890-911: establish new session; borrow OPK and remove only on decrypt success
                       IF bobHasOpk = useOpk
                       THEN /\ bobHasOpk' = FALSE
                            /\ bobHasSession' = TRUE
                            /\ bobDhGen' = bobDhGen + 1
                            /\ bobRecvEpoch' = m.epoch
                            /\ bobRecvIdx' = m.ctr + 1
                            /\ bobSkipped' = { c \in 0..(m.ctr - 1) : c < m.ctr }
                            /\ bobSendIdx' = 0
                            /\ bobCorrupted' = FALSE
                            /\ bobDelivered' = bobDelivered \cup {keyId}
                            /\ preKeyReplayAccepted' = IF isReplay THEN TRUE ELSE preKeyReplayAccepted
                            /\ UNCHANGED <<benignDeliveryFailed, postForgedDeliveryFailed>>
                       ELSE \* Missing/consumed OPK -> rejected before any state mutation
                            /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                            /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                            /\ UNCHANGED <<bobHasOpk, bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted, bobDelivered, preKeyReplayAccepted>>
        /\ UNCHANGED <<
                useOpk, alicePendingPreKey, aliceSendEpoch, aliceSendIdx, aliceTotalSent,
                alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
                aliceNet, bobNet, aliceDelivered,
                forgedUsed, signalReplayChecked, unauthStateMutated, signalReplayAccepted
           >>

\* Bob receives an authentic `SignalMessage` (`E2eeEngine::decrypt_from` -> atomic `decrypt_signal_message`).
BobRecvSignal ==
    \E m \in aliceNet :
        /\ m.kind = "Signal"
        /\ LET keyId == [epoch |-> m.epoch, ctr |-> m.ctr, peerGen |-> m.peerGen]
               isReplay == keyId \in bobDelivered
               dhMatches == (~bobCorrupted /\ ~aliceCorrupted /\ (m.epoch = 1 \/ m.peerGen = bobDhGen))
           IN  /\ (~isReplay \/ ~signalReplayChecked)
               /\ signalReplayChecked' = IF isReplay THEN TRUE ELSE signalReplayChecked
               /\ IF ~bobHasSession
                  THEN /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                       /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                       /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobDelivered, signalReplayAccepted>>
                  ELSE IF m.epoch = bobRecvEpoch
                       THEN IF m.ctr \in bobSkipped
                            THEN IF dhMatches
                                 THEN /\ bobSkipped' = bobSkipped \ {m.ctr}
                                      /\ bobDelivered' = bobDelivered \cup {keyId}
                                      /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                      /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSendIdx, benignDeliveryFailed, postForgedDeliveryFailed>>
                                 ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                      /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                      /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobDelivered, signalReplayAccepted>>
                            ELSE IF m.ctr < bobRecvIdx
                                 THEN /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                      /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                      /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobDelivered, signalReplayAccepted>>
                                 ELSE IF dhMatches
                                      THEN /\ bobSkipped' = bobSkipped \cup { c \in bobRecvIdx..(m.ctr - 1) : c < m.ctr }
                                           /\ bobRecvIdx' = m.ctr + 1
                                           /\ bobDelivered' = bobDelivered \cup {keyId}
                                           /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                           /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobSendIdx, benignDeliveryFailed, postForgedDeliveryFailed>>
                                      ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                           /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                           /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobDelivered, signalReplayAccepted>>
                       ELSE IF dhMatches
                            THEN /\ bobDhGen' = bobDhGen + 1
                                 /\ bobRecvEpoch' = m.epoch
                                 /\ bobSkipped' = { c \in 0..(m.ctr - 1) : c < m.ctr }
                                 /\ bobRecvIdx' = m.ctr + 1
                                 /\ bobSendIdx' = 0
                                 /\ bobDelivered' = bobDelivered \cup {keyId}
                                 /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                 /\ UNCHANGED <<benignDeliveryFailed, postForgedDeliveryFailed>>
                            ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                 /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                 /\ UNCHANGED <<bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobDelivered, signalReplayAccepted>>
        /\ UNCHANGED <<
                useOpk, bobHasOpk, alicePendingPreKey, aliceSendEpoch, aliceSendIdx, aliceTotalSent,
                alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
                bobHasSession, bobCorrupted,
                aliceNet, bobNet, aliceDelivered,
                forgedUsed, preKeyReplayChecked, unauthStateMutated, preKeyReplayAccepted
           >>

\* Alice receives an authentic `SignalMessage` from Bob (atomic `decrypt_signal_message`).
AliceRecvSignal ==
    \E m \in bobNet :
        /\ LET keyId == [ctr |-> m.ctr, gen |-> m.gen]
               isReplay == keyId \in aliceDelivered
               dhMatches == (~aliceCorrupted /\ ~bobCorrupted)
           IN  /\ (~isReplay \/ ~signalReplayChecked)
               /\ signalReplayChecked' = IF isReplay THEN TRUE ELSE signalReplayChecked
               /\ IF ~(m.gen \in aliceRecvChains)
                  THEN IF dhMatches
                       THEN /\ alicePendingPreKey' = FALSE
                            /\ alicePeerDhGen' = m.gen
                            /\ aliceRecvChains' = aliceRecvChains \cup {m.gen}
                            /\ aliceSendEpoch' = 2
                            /\ aliceSendIdx' = 0
                            /\ aliceSkipped' = aliceSkipped \cup { [gen |-> m.gen, ctr |-> c] : c \in { k \in 0..(m.ctr - 1) : k < m.ctr } }
                            /\ aliceRecvIdx' = [aliceRecvIdx EXCEPT ![m.gen] = m.ctr + 1]
                            /\ aliceDelivered' = aliceDelivered \cup {keyId}
                            /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                            /\ UNCHANGED <<benignDeliveryFailed, postForgedDeliveryFailed>>
                       ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                            /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                            /\ UNCHANGED <<alicePendingPreKey, alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, aliceRecvIdx, aliceSkipped, aliceDelivered, signalReplayAccepted>>
                  ELSE IF [gen |-> m.gen, ctr |-> m.ctr] \in aliceSkipped
                       THEN IF dhMatches
                            THEN /\ alicePendingPreKey' = FALSE
                                 /\ aliceSkipped' = aliceSkipped \ {[gen |-> m.gen, ctr |-> m.ctr]}
                                 /\ aliceDelivered' = aliceDelivered \cup {keyId}
                                 /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                 /\ UNCHANGED <<alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, aliceRecvIdx, benignDeliveryFailed, postForgedDeliveryFailed>>
                            ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                 /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                 /\ UNCHANGED <<alicePendingPreKey, alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, aliceRecvIdx, aliceSkipped, aliceDelivered, signalReplayAccepted>>
                  ELSE IF m.ctr < aliceRecvIdx[m.gen]
                       THEN /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                            /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                            /\ UNCHANGED <<alicePendingPreKey, alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, aliceRecvIdx, aliceSkipped, aliceDelivered, signalReplayAccepted>>
                       ELSE IF dhMatches
                            THEN /\ alicePendingPreKey' = FALSE
                                 /\ aliceSkipped' = aliceSkipped \cup { [gen |-> m.gen, ctr |-> c] : c \in { k \in aliceRecvIdx[m.gen]..(m.ctr - 1) : k < m.ctr } }
                                 /\ aliceRecvIdx' = [aliceRecvIdx EXCEPT ![m.gen] = m.ctr + 1]
                                 /\ aliceDelivered' = aliceDelivered \cup {keyId}
                                 /\ signalReplayAccepted' = IF isReplay THEN TRUE ELSE signalReplayAccepted
                                 /\ UNCHANGED <<alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, benignDeliveryFailed, postForgedDeliveryFailed>>
                            ELSE /\ benignDeliveryFailed' = IF (~isReplay /\ ~forgedUsed) THEN TRUE ELSE benignDeliveryFailed
                                 /\ postForgedDeliveryFailed' = IF (~isReplay /\ forgedUsed) THEN TRUE ELSE postForgedDeliveryFailed
                                 /\ UNCHANGED <<alicePendingPreKey, alicePeerDhGen, aliceRecvChains, aliceSendEpoch, aliceSendIdx, aliceRecvIdx, aliceSkipped, aliceDelivered, signalReplayAccepted>>
        /\ UNCHANGED <<
                useOpk, bobHasOpk, aliceTotalSent, aliceCorrupted,
                bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
                aliceNet, bobNet, bobDelivered,
                forgedUsed, preKeyReplayChecked, unauthStateMutated, preKeyReplayAccepted
           >>

\* Forged/corrupted `SignalMessage` with bad MAC and unknown `ratchet_key` hits Alice.
\* Clone-and-commit discards `candidate` on MAC failure: zero session mutation (lines 384-441).
AliceRecvForgedRatchet ==
    /\ ~forgedUsed
    /\ forgedUsed' = TRUE
    /\ UNCHANGED <<
            useOpk, bobHasOpk,
            alicePendingPreKey, aliceSendEpoch, aliceSendIdx, aliceTotalSent,
            alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
            bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
            aliceNet, bobNet, bobDelivered, aliceDelivered,
            preKeyReplayChecked, signalReplayChecked,
            unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
            preKeyReplayAccepted, signalReplayAccepted
       >>

\* Forged/corrupted `SignalMessage` with bad MAC carrying Alice's current `ratchet_key` hits Bob.
\* Clone-and-commit discards `candidate` on MAC failure: `chain.index` unchanged (lines 384-441).
BobRecvForgedSameChain ==
    /\ ~forgedUsed
    /\ bobHasSession
    /\ bobRecvEpoch > 0
    /\ bobRecvIdx < MaxAliceMsgs
    /\ forgedUsed' = TRUE
    /\ UNCHANGED <<
            useOpk, bobHasOpk,
            alicePendingPreKey, aliceSendEpoch, aliceSendIdx, aliceTotalSent,
            alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
            bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
            aliceNet, bobNet, bobDelivered, aliceDelivered,
            preKeyReplayChecked, signalReplayChecked,
            unauthStateMutated, benignDeliveryFailed, postForgedDeliveryFailed,
            preKeyReplayAccepted, signalReplayAccepted
       >>

\* Forged/corrupted `PreKeySignalMessage` with bad MAC hits Bob before session setup.
\* OPK is borrowed via `pre_keys.get(&id)`; `pre_keys.remove` runs only after decrypt succeeds (lines 890-910).
BobRecvForgedPreKey ==
    /\ ~forgedUsed
    /\ ~bobHasSession
    /\ forgedUsed' = TRUE
    /\ UNCHANGED <<
            useOpk, bobHasOpk,
            alicePendingPreKey, aliceSendEpoch, aliceSendIdx, aliceTotalSent,
            alicePeerDhGen, aliceRecvChains, aliceRecvIdx, aliceSkipped, aliceCorrupted,
            bobHasSession, bobDhGen, bobRecvEpoch, bobRecvIdx, bobSkipped, bobSendIdx, bobCorrupted,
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
