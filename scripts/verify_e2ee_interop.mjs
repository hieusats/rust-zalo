#!/usr/bin/env node
/**
 * Live bidirectional wire-interoperability verifier between:
 *   - Actual Zalo PC 26.11.12 `libsignal-protocol.static.js` + Group SenderKey protocol (Node.js)
 *   - Pure Rust `crates/zalo-e2ee` via `cargo run -p zalo-e2ee --example e2ee_interop`
 */

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const LIBSIGNAL_PATH =
  "/home/hieusats/dev/zalo-re/recovered-src/pc-dist/libs/libsignal-protocol.static.js";
const PROTO_PATH =
  "/home/hieusats/dev/zalo-re/recovered-src/pc-dist/signal/MessageProtocol.proto";

function loadZaloLibsignal() {
  let code = fs.readFileSync(LIBSIGNAL_PATH, "utf8").replace(/\0+$/, "");
  if (code.startsWith('undefined"')) {
    code = '"' + code;
  }
  const sandbox = {
    window: null,
    self: null,
    console,
    setTimeout,
    clearTimeout,
    Uint8Array,
    Uint16Array,
    Uint32Array,
    Int8Array,
    Int16Array,
    Int32Array,
    Float32Array,
    Float64Array,
    ArrayBuffer,
    DataView,
    TextEncoder,
    TextDecoder,
    Buffer,
    crypto: crypto.webcrypto,
    atob: (b) => Buffer.from(b, "base64").toString("binary"),
    btoa: (s) => Buffer.from(s, "binary").toString("base64"),
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  vm.runInNewContext(code, sandbox, { filename: "libsignal-protocol.static.js" });

  let protoSrc = fs.readFileSync(PROTO_PATH, "utf8").replace(/\{\s*$/, "");
  if (protoSrc.startsWith("yntax")) {
    protoSrc = "s" + protoSrc;
  }
  const MessageProto = sandbox.dcodeIO.ProtoBuf.loadProto(protoSrc).build("MessageProto");
  return {
    libsignal: sandbox.libsignal,
    dcodeIO: sandbox.dcodeIO,
    MessageProto,
  };
}

const { libsignal, dcodeIO, MessageProto } = loadZaloLibsignal();

function toArrayBuffer(u8OrBuf) {
  if (u8OrBuf instanceof ArrayBuffer) return u8OrBuf;
  const u8 = new Uint8Array(u8OrBuf.buffer, u8OrBuf.byteOffset, u8OrBuf.byteLength);
  return u8.slice().buffer;
}

function b64ToAb(b64) {
  return toArrayBuffer(Buffer.from(b64, "base64"));
}

function abToB64(ab) {
  return Buffer.from(new Uint8Array(toArrayBuffer(ab))).toString("base64");
}

function utf8ToAb(str) {
  return toArrayBuffer(Buffer.from(str, "utf8"));
}

function abToUtf8(ab) {
  return Buffer.from(new Uint8Array(toArrayBuffer(ab))).toString("utf8");
}

function concatMsgWithType(typeByte, bodyBinaryStr) {
  const typeBuf = dcodeIO.ByteBuffer.wrap(Uint8Array.from([typeByte]), "binary");
  const bodyBuf = dcodeIO.ByteBuffer.wrap(bodyBinaryStr, "binary");
  return dcodeIO.ByteBuffer.concat([typeBuf, bodyBuf]).toString("base64");
}

function splitTypeAndMsg(wireB64) {
  const raw = Buffer.from(wireB64, "base64");
  const typeByte = raw[0];
  const body = raw.subarray(1);
  return [typeByte, body.toString("binary"), toArrayBuffer(body)];
}

class InMemorySignalStore {
  constructor(identityKeyPair, registrationId) {
    this.Direction = { SENDING: 1, RECEIVING: 2 };
    this.identityKeyPair = identityKeyPair;
    this.registrationId = registrationId;
    this.preKeys = new Map();
    this.signedPreKeys = new Map();
    this.sessions = new Map();
    this.identities = new Map();
  }
  getIdentityKeyPair() {
    return Promise.resolve(this.identityKeyPair);
  }
  getLocalRegistrationId() {
    return Promise.resolve(this.registrationId);
  }
  isTrustedIdentity() {
    return Promise.resolve(true);
  }
  saveIdentity(addr, key) {
    this.identities.set(addr, key);
    return Promise.resolve(true);
  }
  getSessionTs() {
    return 0;
  }
  loadPreKey(id) {
    return Promise.resolve(this.preKeys.get(id));
  }
  storePreKey(id, kp) {
    this.preKeys.set(id, kp);
    return Promise.resolve();
  }
  removePreKey(id) {
    this.preKeys.delete(id);
    return Promise.resolve();
  }
  loadSignedPreKey(id) {
    return Promise.resolve(this.signedPreKeys.get(id));
  }
  storeSignedPreKey(id, kp) {
    this.signedPreKeys.set(id, kp);
    return Promise.resolve();
  }
  loadSession(addr) {
    return Promise.resolve(this.sessions.get(addr));
  }
  storeSession(addr, record) {
    this.sessions.set(addr, record);
    return Promise.resolve();
  }
}

// Exact Zalo PC Group SenderKey HKDF ("ZaloGroup", iv = okm[0..16], cipherKey = okm[16..48])
async function zaloGroupDeriveSecrets(seedAb) {
  const zeroSalt = new Uint8Array(32).buffer;
  const prk = await libsignal.crypto.calculateMAC(zeroSalt, seedAb);
  const info = Buffer.from("ZaloGroup", "utf8");
  const t1Input = Buffer.concat([info, Buffer.from([1])]);
  const t1 = Buffer.from(
    new Uint8Array(await libsignal.crypto.calculateMAC(prk, toArrayBuffer(t1Input)))
  );
  const t2Input = Buffer.concat([t1, info, Buffer.from([2])]);
  const t2 = Buffer.from(
    new Uint8Array(await libsignal.crypto.calculateMAC(prk, toArrayBuffer(t2Input)))
  );
  const okm = Buffer.concat([t1, t2]).subarray(0, 48);
  return {
    iv: toArrayBuffer(okm.subarray(0, 16)),
    cipherKey: toArrayBuffer(okm.subarray(16, 48)),
  };
}

class ZaloJsGroupCipher {
  constructor({ keyId, iteration, chainKey, signingPub, signingPriv = null }) {
    this.keyId = keyId;
    this.iteration = iteration;
    this.chainKey = toArrayBuffer(chainKey);
    this.signingPub = toArrayBuffer(signingPub);
    this.signingPriv = signingPriv ? toArrayBuffer(signingPriv) : null;
    this.skipped = new Map();
  }

  static generate() {
    const keyId = crypto.randomBytes(2).readUInt16LE(0);
    const chainKey = toArrayBuffer(crypto.randomBytes(32));
    const signing = libsignal.Curve.generateKeyPair();
    return new ZaloJsGroupCipher({
      keyId,
      iteration: 0,
      chainKey,
      signingPub: signing.pubKey,
      signingPriv: signing.privKey,
    });
  }

  static fromDistribution(distAb) {
    const u8 = new Uint8Array(toArrayBuffer(distAb));
    assert.equal(u8[0], 0x33, "SenderKeyDistributionMessage version byte must be 0x33");
    const decoded = MessageProto.SenderKeyDistributionMessage.decode(u8.slice(1).buffer);
    return new ZaloJsGroupCipher({
      keyId: decoded.id,
      iteration: decoded.iteration,
      chainKey: decoded.chainKey.toArrayBuffer(),
      signingPub: decoded.signingKey.toArrayBuffer(),
    });
  }

  distributionBytes() {
    const msg = new MessageProto.SenderKeyDistributionMessage({
      id: this.keyId,
      iteration: this.iteration,
      chainKey: this.chainKey,
      signingKey: this.signingPub,
    });
    const encoded = new Uint8Array(msg.encode().toArrayBuffer());
    const out = new Uint8Array(1 + encoded.length);
    out[0] = 0x33;
    out.set(encoded, 1);
    return out.buffer;
  }

  async stepChain() {
    const msgSeed = await libsignal.crypto.calculateMAC(
      this.chainKey,
      Uint8Array.from([0x01]).buffer
    );
    const nextCk = await libsignal.crypto.calculateMAC(
      this.chainKey,
      Uint8Array.from([0x02]).buffer
    );
    const iter = this.iteration;
    this.chainKey = nextCk;
    this.iteration += 1;
    return { iter, msgSeed };
  }

  async encryptWireB64(plaintextUtf8) {
    assert.ok(this.signingPriv, "need signing private key to encrypt");
    const { iter, msgSeed } = await this.stepChain();
    const { iv, cipherKey } = await zaloGroupDeriveSecrets(msgSeed);
    const ct = await libsignal.crypto.encrypt(cipherKey, utf8ToAb(plaintextUtf8), iv);
    const protoMsg = new MessageProto.SenderKeyMessage({
      id: this.keyId,
      iteration: iter,
      ciphertext: ct,
    });
    const protoBytes = new Uint8Array(protoMsg.encode().toArrayBuffer());
    const body = new Uint8Array(1 + protoBytes.length);
    body[0] = 0x33;
    body.set(protoBytes, 1);
    const sig = new Uint8Array(
      libsignal.Curve.calculateSignature(this.signingPriv, body.buffer)
    );
    const wire = new Uint8Array(1 + body.length + sig.length);
    wire[0] = 0x04;
    wire.set(body, 1);
    wire.set(sig, 1 + body.length);
    return Buffer.from(wire).toString("base64");
  }

  async decryptWireB64(wireB64) {
    const raw = new Uint8Array(Buffer.from(wireB64, "base64"));
    assert.equal(raw[0], 0x04, "Group wire outer type byte must be 0x04");
    const payload = raw.slice(1);
    assert.equal(payload[0], 0x33, "SenderKeyMessage version byte must be 0x33");
    const body = payload.slice(0, payload.length - 64);
    const sig = payload.slice(payload.length - 64);
    await libsignal.Curve.async.verifySignature(
      this.signingPub,
      body.slice().buffer,
      sig.slice().buffer
    );
    const decoded = MessageProto.SenderKeyMessage.decode(body.slice(1).buffer);
    assert.equal(decoded.id, this.keyId, "SenderKeyMessage keyId mismatch");
    const targetIter = decoded.iteration;
    let msgSeed;
    if (targetIter < this.iteration) {
      msgSeed = this.skipped.get(targetIter);
      assert.ok(msgSeed, `missing skipped group key for iteration ${targetIter}`);
      this.skipped.delete(targetIter);
    } else {
      while (this.iteration < targetIter) {
        const s = await this.stepChain();
        this.skipped.set(s.iter, s.msgSeed);
      }
      const s = await this.stepChain();
      msgSeed = s.msgSeed;
    }
    const { iv, cipherKey } = await zaloGroupDeriveSecrets(msgSeed);
    const pt = await libsignal.crypto.decrypt(cipherKey, decoded.ciphertext.toArrayBuffer(), iv);
    return abToUtf8(pt);
  }
}

class RustBridge {
  constructor() {
    const build = spawnSync(
      "cargo",
      ["build", "--offline", "-p", "zalo-e2ee", "--example", "e2ee_interop"],
      { cwd: REPO_ROOT, encoding: "utf8" }
    );
    if (build.status !== 0) {
      throw new Error(`cargo build e2ee_interop failed:\n${build.stderr}`);
    }
    this.proc = spawn(
      "cargo",
      ["run", "--quiet", "--offline", "-p", "zalo-e2ee", "--example", "e2ee_interop"],
      { cwd: REPO_ROOT, stdio: ["pipe", "pipe", "inherit"] }
    );
    this.rl = readline.createInterface({ input: this.proc.stdout });
    this.pending = [];
    this.rl.on("line", (line) => {
      const next = this.pending.shift();
      if (!next) return;
      try {
        next.resolve(JSON.parse(line));
      } catch (err) {
        next.reject(new Error(`Invalid JSON from Rust bridge: ${line} (${err})`));
      }
    });
    this.proc.on("exit", (code) => {
      while (this.pending.length) {
        this.pending.shift().reject(new Error(`Rust bridge exited with code ${code}`));
      }
    });
  }

  async call(req) {
    const resp = await new Promise((resolve, reject) => {
      this.pending.push({ resolve, reject });
      this.proc.stdin.write(JSON.stringify(req) + "\n");
    });
    if (!resp.ok) {
      throw new Error(`Rust op '${req.op}' failed: ${resp.error}`);
    }
    return resp.data;
  }

  close() {
    this.rl.close();
    this.proc.stdin.end();
    this.proc.kill();
  }
}

let passedChecks = 0;
function check(label) {
  passedChecks += 1;
  console.log(`  [PASS ${String(passedChecks).padStart(2, "0")}] ${label}`);
}

async function runSuite1CurveSignVerify(rust) {
  console.log("\n=== Suite 1: Curve25519 curve25519_sign / curve25519_verify (20+ keys, both sign bits) ===");
  let sawZero = 0;
  let sawOne = 0;
  const total = 24;
  for (let i = 0; i < total; i++) {
    const seed = crypto.randomBytes(32);
    const msg = Buffer.from(`Zalo PC 26.11.12 curve25519_sign vector #${i} - tiếng Việt`);

    const jsKp = await libsignal.Curve.async.createKeyPair(toArrayBuffer(seed));
    const jsSig = libsignal.Curve.calculateSignature(jsKp.privKey, toArrayBuffer(msg));
    const jsSignBit = (new Uint8Array(jsSig)[63] >> 7) & 1;
    if (jsSignBit === 0) sawZero += 1;
    else sawOne += 1;

    const rustKp = await rust.call({ op: "curve_keygen", priv_b64: seed.toString("base64") });
    assert.equal(rustKp.pub33_b64, abToB64(jsKp.pubKey), `pub33 mismatch on key ${i}`);
    assert.equal(rustKp.priv32_b64, abToB64(jsKp.privKey), `clamped priv32 mismatch on key ${i}`);

    const rustSig = await rust.call({
      op: "curve_sign",
      priv32_b64: abToB64(jsKp.privKey),
      msg_b64: msg.toString("base64"),
    });
    assert.equal(rustSig.sig_b64, abToB64(jsSig), `signature byte-for-byte mismatch on key ${i}`);
    assert.equal(rustSig.sign_bit, jsSignBit);

    const rVer33 = await rust.call({
      op: "curve_verify",
      pub_b64: abToB64(jsKp.pubKey),
      msg_b64: msg.toString("base64"),
      sig_b64: abToB64(jsSig),
    });
    assert.equal(rVer33.valid, true, `Rust failed to verify JS sig (33B) on key ${i}`);
    const rVer32 = await rust.call({
      op: "curve_verify",
      pub_b64: rustKp.pub32_b64,
      msg_b64: msg.toString("base64"),
      sig_b64: abToB64(jsSig),
    });
    assert.equal(rVer32.valid, true, `Rust failed to verify JS sig (32B) on key ${i}`);

    await libsignal.Curve.async.verifySignature(
      b64ToAb(rustKp.pub33_b64),
      toArrayBuffer(msg),
      b64ToAb(rustSig.sig_b64)
    );

    const tampered = Buffer.from(rustSig.sig_b64, "base64");
    tampered[17] ^= 0x01;
    const rBad = await rust.call({
      op: "curve_verify",
      pub_b64: rustKp.pub33_b64,
      msg_b64: msg.toString("base64"),
      sig_b64: tampered.toString("base64"),
    });
    assert.equal(rBad.valid, false, `Rust accepted tampered sig on key ${i}`);
    await assert.rejects(
      libsignal.Curve.async.verifySignature(
        b64ToAb(rustKp.pub33_b64),
        toArrayBuffer(msg),
        toArrayBuffer(tampered)
      ),
      /Invalid signature/
    );
  }
  assert.ok(sawZero > 0 && sawOne > 0, `expected both sign bits (got 0:${sawZero}, 1:${sawOne})`);
  check(
    `24/24 random Curve25519 keys byte-identical signatures + bidirectional verify (sign_bit 0:${sawZero}, 1:${sawOne})`
  );
}

async function runSuite2DeterministicSeed(rust) {
  console.log("\n=== Suite 2: Deterministic Zalo PC Identity Seed (SHA-256 uid:deviceId) ===");
  for (const [uid, devId, regId] of [
    ["123456789", 2, 1001],
    ["987654321", 0, 4242],
  ]) {
    const hash = crypto.createHash("sha256").update(`${uid}:${devId}`, "utf8").digest();
    const jsIk = await libsignal.KeyHelper.generateIdentityKeyPair(toArrayBuffer(hash));
    const rustEng = await rust.call({
      op: "engine_new",
      id: `seed_${uid}_${devId}`,
      uid,
      device_id: devId,
      registration_id: regId,
    });
    assert.equal(rustEng.identity_pub33_b64, abToB64(jsIk.pubKey));
    assert.equal(rustEng.identity_priv32_b64, abToB64(jsIk.privKey));
    assert.equal(rustEng.signed_pre_key_id, regId + 1);
  }
  check("Deterministic SHA-256(uid:deviceId) identity keypair matches libsignal byte-for-byte");
}

async function runSuite3OneToOne(rust, withOpk) {
  const mode = withOpk ? "with OPK" : "without OPK";
  console.log(`\n=== Suite 3 (${mode}): 1:1 X3DH + Double Ratchet + Out-of-Order + previousCounter + Zalo Wire ===`);

  const bobId = `rust_bob_${withOpk ? "opk" : "noopk"}`;
  await rust.call({ op: "engine_new", id: bobId, uid: "bob_rust" });
  const rustBobBundle = await rust.call({
    op: "engine_public_bundle",
    id: bobId,
    pre_key_id: withOpk ? 1 : null,
  });

  const jsAliceIk = await libsignal.KeyHelper.generateIdentityKeyPair();
  const jsAliceReg = libsignal.KeyHelper.generateRegistrationId();
  const jsAliceStore = new InMemorySignalStore(jsAliceIk, jsAliceReg);
  const bobAddr = new libsignal.SignalProtocolAddress("bob_rust", 2);
  const jsAliceBuilder = new libsignal.SessionBuilder(jsAliceStore, bobAddr);

  const bundleForJs = {
    registrationId: rustBobBundle.registration_id,
    identityKey: b64ToAb(rustBobBundle.identity_key_33_b64),
    signedPreKey: {
      keyId: rustBobBundle.signed_pre_key_id,
      publicKey: b64ToAb(rustBobBundle.signed_pre_key_33_b64),
      signature: b64ToAb(rustBobBundle.signed_pre_key_sig_b64),
    },
  };
  if (withOpk) {
    bundleForJs.preKey = {
      keyId: rustBobBundle.pre_key_id,
      publicKey: b64ToAb(rustBobBundle.pre_key_33_b64),
    };
  }
  await jsAliceBuilder.processPreKey(bundleForJs);
  const jsAliceCipher = new libsignal.SessionCipher(jsAliceStore, bobAddr);

  const jsA0 = await jsAliceCipher.encrypt(utf8ToAb("JS->Rust #0 Xin chào!"));
  const jsA1 = await jsAliceCipher.encrypt(utf8ToAb("JS->Rust #1 (delayed)"));
  const jsA2 = await jsAliceCipher.encrypt(utf8ToAb("JS->Rust #2 (early)"));
  assert.equal(jsA0.type, 3);
  const wireA0 = concatMsgWithType(jsA0.type, jsA0.body);
  const wireA1 = concatMsgWithType(jsA1.type, jsA1.body);
  const wireA2 = concatMsgWithType(jsA2.type, jsA2.body);

  const tamperedA0 = Buffer.from(wireA0, "base64");
  tamperedA0[tamperedA0.length - 1] ^= 0xff;
  await assert.rejects(
    rust.call({
      op: "engine_decrypt_wire_b64",
      id: bobId,
      peer_id: "alice_js.2",
      wire_b64: tamperedA0.toString("base64"),
    })
  );

  const decA0 = await rust.call({ op: "engine_decrypt_wire_b64", id: bobId, peer_id: "alice_js.2", wire_b64: wireA0 });
  assert.equal(decA0.plaintext_utf8, "JS->Rust #0 Xin chào!");
  await assert.rejects(
    rust.call({ op: "engine_decrypt_wire_b64", id: bobId, peer_id: "alice_js.2", wire_b64: wireA0 })
  );
  const decA2 = await rust.call({ op: "engine_decrypt_wire_b64", id: bobId, peer_id: "alice_js.2", wire_b64: wireA2 });
  assert.equal(decA2.plaintext_utf8, "JS->Rust #2 (early)");
  const decA1 = await rust.call({ op: "engine_decrypt_wire_b64", id: bobId, peer_id: "alice_js.2", wire_b64: wireA1 });
  assert.equal(decA1.plaintext_utf8, "JS->Rust #1 (delayed)");
  check(`JS Alice -> Rust Bob (${mode}): X3DH + bad-MAC/replay safety + out-of-order 0x03 PreKeySignalMessages`);

  const rustB0 = await rust.call({
    op: "engine_encrypt_wire_b64",
    id: bobId,
    peer_id: "alice_js.2",
    plaintext_b64: Buffer.from("Rust->JS reply #0").toString("base64"),
  });
  const rustB1 = await rust.call({
    op: "engine_encrypt_wire_b64",
    id: bobId,
    peer_id: "alice_js.2",
    plaintext_b64: Buffer.from("Rust->JS reply #1").toString("base64"),
  });
  assert.equal(rustB0.wire_type, 1);
  assert.equal(rustB1.wire_type, 1);

  const [tB1, binB1] = splitTypeAndMsg(rustB1.wire_b64);
  const [tB0, binB0] = splitTypeAndMsg(rustB0.wire_b64);
  assert.equal(tB1, 1);
  assert.equal(tB0, 1);
  assert.equal(abToUtf8(await jsAliceCipher.decryptWhisperMessage(binB1, "binary")), "Rust->JS reply #1");
  assert.equal(abToUtf8(await jsAliceCipher.decryptWhisperMessage(binB0, "binary")), "Rust->JS reply #0");
  check(`Rust Bob -> JS Alice (${mode}): DH ratchet + out-of-order 0x01 WhisperMessages`);

  const jsA3 = await jsAliceCipher.encrypt(utf8ToAb("JS->Rust turn 2 #0"));
  const jsA4 = await jsAliceCipher.encrypt(utf8ToAb("JS->Rust turn 2 #1"));
  assert.equal(jsA3.type, 1);
  const decA4 = await rust.call({
    op: "engine_decrypt_wire_b64",
    id: bobId,
    peer_id: "alice_js.2",
    wire_b64: concatMsgWithType(jsA4.type, jsA4.body),
  });
  const decA3 = await rust.call({
    op: "engine_decrypt_wire_b64",
    id: bobId,
    peer_id: "alice_js.2",
    wire_b64: concatMsgWithType(jsA3.type, jsA3.body),
  });
  assert.equal(decA4.plaintext_utf8, "JS->Rust turn 2 #1");
  assert.equal(decA3.plaintext_utf8, "JS->Rust turn 2 #0");

  const rustB2 = await rust.call({
    op: "engine_encrypt_wire_b64",
    id: bobId,
    peer_id: "alice_js.2",
    plaintext_b64: Buffer.from("Rust->JS turn 2 #0").toString("base64"),
  });
  const rustB2Raw = Buffer.from(rustB2.body_b64, "base64");
  const decodedB2 = MessageProto.SignalMessage.decode(
    toArrayBuffer(rustB2Raw.subarray(1, rustB2Raw.length - 8))
  );
  assert.equal(decodedB2.previousCounter, 1, "Rust previousCounter must equal last sent index (1)");
  const [, binB2] = splitTypeAndMsg(rustB2.wire_b64);
  assert.equal(abToUtf8(await jsAliceCipher.decryptWhisperMessage(binB2, "binary")), "Rust->JS turn 2 #0");
  check(`Multi-turn ratchet + exact previousCounter=1 verified (${mode})`);

  const aliceId = `rust_alice_${withOpk ? "opk" : "noopk"}`;
  await rust.call({ op: "engine_new", id: aliceId, uid: "alice_rust" });

  const jsBobIk = await libsignal.KeyHelper.generateIdentityKeyPair();
  const jsBobReg = libsignal.KeyHelper.generateRegistrationId();
  const jsBobStore = new InMemorySignalStore(jsBobIk, jsBobReg);
  const jsBobSpk = await libsignal.KeyHelper.generateSignedPreKey(jsBobIk, jsBobReg + 1);
  await jsBobStore.storeSignedPreKey(jsBobSpk.keyId, jsBobSpk.keyPair);
  let jsBobOpk = null;
  if (withOpk) {
    jsBobOpk = await libsignal.KeyHelper.generatePreKey(jsBobReg + 3);
    await jsBobStore.storePreKey(jsBobOpk.keyId, jsBobOpk.keyPair);
  }

  await rust.call({
    op: "engine_establish_session",
    id: aliceId,
    peer_id: "bob_js.0",
    registration_id: jsBobReg,
    identity_key_b64: abToB64(jsBobIk.pubKey),
    signed_pre_key_id: jsBobSpk.keyId,
    signed_pre_key_b64: abToB64(jsBobSpk.keyPair.pubKey),
    signed_pre_key_sig_b64: abToB64(jsBobSpk.signature),
    pre_key_id: jsBobOpk ? jsBobOpk.keyId : null,
    pre_key_b64: jsBobOpk ? abToB64(jsBobOpk.keyPair.pubKey) : null,
  });

  const rX0 = await rust.call({
    op: "engine_encrypt_wire_b64",
    id: aliceId,
    peer_id: "bob_js.0",
    plaintext_b64: Buffer.from("Rust->JS x0").toString("base64"),
  });
  const rX1 = await rust.call({
    op: "engine_encrypt_wire_b64",
    id: aliceId,
    peer_id: "bob_js.0",
    plaintext_b64: Buffer.from("Rust->JS x1 (cross-ratchet delayed!)").toString("base64"),
  });
  const rX2 = await rust.call({
    op: "engine_encrypt_wire_b64",
    id: aliceId,
    peer_id: "bob_js.0",
    plaintext_b64: Buffer.from("Rust->JS x2 (cross-ratchet delayed!)").toString("base64"),
  });
  assert.equal(rX0.wire_type, 3);

  const aliceAddr = new libsignal.SignalProtocolAddress("alice_rust", 2);
  const jsBobCipher = new libsignal.SessionCipher(jsBobStore, aliceAddr);

  const [tX0, binX0] = splitTypeAndMsg(rX0.wire_b64);
  assert.equal(tX0, 3);
  assert.equal(abToUtf8(await jsBobCipher.decryptPreKeyWhisperMessage(binX0, "binary")), "Rust->JS x0");

  const jsY0 = await jsBobCipher.encrypt(utf8ToAb("JS Bob reply y0"));
  assert.equal(jsY0.type, 1);
  const decY0 = await rust.call({
    op: "engine_decrypt_wire_b64",
    id: aliceId,
    peer_id: "bob_js.0",
    wire_b64: concatMsgWithType(jsY0.type, jsY0.body),
  });
  assert.equal(decY0.plaintext_utf8, "JS Bob reply y0");

  const rZ0 = await rust.call({
    op: "engine_encrypt_wire_b64",
    id: aliceId,
    peer_id: "bob_js.0",
    plaintext_b64: Buffer.from("Rust->JS z0 on new ratchet").toString("base64"),
  });
  assert.equal(rZ0.wire_type, 1);
  const rZ0Raw = Buffer.from(rZ0.body_b64, "base64");
  const decodedZ0 = MessageProto.SignalMessage.decode(
    toArrayBuffer(rZ0Raw.subarray(1, rZ0Raw.length - 8))
  );
  assert.equal(decodedZ0.previousCounter, 2, "Rust Alice previousCounter must be 2");

  const [tZ0, binZ0] = splitTypeAndMsg(rZ0.wire_b64);
  assert.equal(tZ0, 1);
  assert.equal(abToUtf8(await jsBobCipher.decryptWhisperMessage(binZ0, "binary")), "Rust->JS z0 on new ratchet");

  const [, binX2] = splitTypeAndMsg(rX2.wire_b64);
  const [, binX1] = splitTypeAndMsg(rX1.wire_b64);
  assert.equal(
    abToUtf8(await jsBobCipher.decryptPreKeyWhisperMessage(binX2, "binary")),
    "Rust->JS x2 (cross-ratchet delayed!)"
  );
  assert.equal(
    abToUtf8(await jsBobCipher.decryptPreKeyWhisperMessage(binX1, "binary")),
    "Rust->JS x1 (cross-ratchet delayed!)"
  );
  check(
    `Rust Alice -> JS Bob (${mode}): X3DH + DH ratchet + cross-ratchet delayed delivery via exact previousCounter=2`
  );
}

async function runSuite4SessionRecordJson(rust) {
  console.log("\n=== Suite 4: SessionRecord JSON Import/Export Live Interop ===");
  const jsBobIk = await libsignal.KeyHelper.generateIdentityKeyPair();
  const jsBobReg = libsignal.KeyHelper.generateRegistrationId();
  const jsBobStore = new InMemorySignalStore(jsBobIk, jsBobReg);
  const jsBobSpk = await libsignal.KeyHelper.generateSignedPreKey(jsBobIk, 10);
  await jsBobStore.storeSignedPreKey(10, jsBobSpk.keyPair);

  const bobAddr = new libsignal.SignalProtocolAddress("json_bob", 0);
  const seedHash = crypto.createHash("sha256").update("mig_alice:2", "utf8").digest();
  const migAliceIk = await libsignal.KeyHelper.generateIdentityKeyPair(toArrayBuffer(seedHash));
  const migAliceStore = new InMemorySignalStore(migAliceIk, 2222);
  await new libsignal.SessionBuilder(migAliceStore, bobAddr).processPreKey({
    registrationId: jsBobReg,
    identityKey: jsBobIk.pubKey,
    signedPreKey: {
      keyId: 10,
      publicKey: jsBobSpk.keyPair.pubKey,
      signature: jsBobSpk.signature,
    },
  });
  const migAliceCipher = new libsignal.SessionCipher(migAliceStore, bobAddr);
  const migBobCipher = new libsignal.SessionCipher(
    jsBobStore,
    new libsignal.SignalProtocolAddress("mig_alice", 2)
  );
  const mm0 = await migAliceCipher.encrypt(utf8ToAb("mig0"));
  assert.equal(abToUtf8(await migBobCipher.decryptPreKeyWhisperMessage(mm0.body, "binary")), "mig0");
  const mr0 = await migBobCipher.encrypt(utf8ToAb("mig_reply_0_skipped"));
  const mr1 = await migBobCipher.encrypt(utf8ToAb("mig_reply_1"));
  assert.equal(abToUtf8(await migAliceCipher.decryptWhisperMessage(mr1.body, "binary")), "mig_reply_1");

  const jsRecord = await migAliceStore.loadSession(bobAddr.toString());
  await rust.call({
    op: "engine_new",
    id: "rust_mig_alice",
    uid: "mig_alice",
    device_id: 2,
    registration_id: 2222,
  });
  await rust.call({
    op: "engine_import_libsignal_session",
    id: "rust_mig_alice",
    peer_id: "json_bob.0",
    record_json: jsRecord,
  });
  const decSkipped = await rust.call({
    op: "engine_decrypt_wire_b64",
    id: "rust_mig_alice",
    peer_id: "json_bob.0",
    wire_b64: concatMsgWithType(mr0.type, mr0.body),
  });
  assert.equal(decSkipped.plaintext_utf8, "mig_reply_0_skipped");

  const afterImport = await rust.call({
    op: "engine_encrypt_wire_b64",
    id: "rust_mig_alice",
    peer_id: "json_bob.0",
    plaintext_b64: Buffer.from("Rust took over JS SessionRecord!").toString("base64"),
  });
  const [, binAfter] = splitTypeAndMsg(afterImport.wire_b64);
  assert.equal(
    abToUtf8(await migBobCipher.decryptWhisperMessage(binAfter, "binary")),
    "Rust took over JS SessionRecord!"
  );
  check("JS SessionRecord JSON (with skipped key) -> Rust import -> decrypt skipped + live send to JS");

  const mr2 = await migBobCipher.encrypt(utf8ToAb("mig_reply_2_skipped"));
  const mr3 = await migBobCipher.encrypt(utf8ToAb("mig_reply_3"));
  const decMr3 = await rust.call({
    op: "engine_decrypt_wire_b64",
    id: "rust_mig_alice",
    peer_id: "json_bob.0",
    wire_b64: concatMsgWithType(mr3.type, mr3.body),
  });
  assert.equal(decMr3.plaintext_utf8, "mig_reply_3");

  const exportedFromRust = await rust.call({
    op: "engine_export_libsignal_session",
    id: "rust_mig_alice",
    peer_id: "json_bob.0",
  });
  await migAliceStore.storeSession(bobAddr.toString(), exportedFromRust.record_json);
  assert.equal(
    abToUtf8(await migAliceCipher.decryptWhisperMessage(mr2.body, "binary")),
    "mig_reply_2_skipped"
  );
  const backInJs = await migAliceCipher.encrypt(utf8ToAb("JS took back Rust SessionRecord!"));
  assert.equal(
    abToUtf8(await migBobCipher.decryptWhisperMessage(backInJs.body, "binary")),
    "JS took back Rust SessionRecord!"
  );
  check("Rust SessionRecord JSON (with skipped key) -> JS import -> decrypt skipped + live send to JS");
}

async function runSuite5GroupSenderKey(rust) {
  console.log("\n=== Suite 5: Group SenderKey Bidirectional Interop (0x04 wire, ZaloGroup, Curve25519 sig) ===");

  const jsSender = ZaloJsGroupCipher.generate();
  const jsDistB64 = abToB64(jsSender.distributionBytes());
  const rProc = await rust.call({
    op: "group_receiver_process_dist",
    id: "grp_rx_from_js",
    distribution_b64: jsDistB64,
  });
  assert.equal(rProc.key_id, jsSender.keyId);

  const g0 = await jsSender.encryptWireB64("Group JS->Rust #0");
  const g1 = await jsSender.encryptWireB64("Group JS->Rust #1 (tiếng Việt)");
  const g2 = await jsSender.encryptWireB64("Group JS->Rust #2 (early)");

  assert.equal(
    (await rust.call({ op: "group_receiver_decrypt_wire_b64", id: "grp_rx_from_js", wire_b64: g2 })).plaintext_utf8,
    "Group JS->Rust #2 (early)"
  );
  assert.equal(
    (await rust.call({ op: "group_receiver_decrypt_wire_b64", id: "grp_rx_from_js", wire_b64: g0 })).plaintext_utf8,
    "Group JS->Rust #0"
  );
  assert.equal(
    (await rust.call({ op: "group_receiver_decrypt_wire_b64", id: "grp_rx_from_js", wire_b64: g1 })).plaintext_utf8,
    "Group JS->Rust #1 (tiếng Việt)"
  );
  check("Group JS Sender -> Rust Receiver: 33B signingKey + ZaloGroup IV/Key + out-of-order + Curve25519 sig");

  const rSender = await rust.call({ op: "group_sender_new", id: "grp_tx_from_rust" });
  const jsReceiver = ZaloJsGroupCipher.fromDistribution(b64ToAb(rSender.distribution_b64));
  assert.equal(jsReceiver.keyId, rSender.key_id);

  const rg0 = (await rust.call({
    op: "group_sender_encrypt_wire_b64",
    id: "grp_tx_from_rust",
    plaintext_b64: Buffer.from("Group Rust->JS #0").toString("base64"),
  })).wire_b64;
  const rg1 = (await rust.call({
    op: "group_sender_encrypt_wire_b64",
    id: "grp_tx_from_rust",
    plaintext_b64: Buffer.from("Group Rust->JS #1").toString("base64"),
  })).wire_b64;
  const rg2 = (await rust.call({
    op: "group_sender_encrypt_wire_b64",
    id: "grp_tx_from_rust",
    plaintext_b64: Buffer.from("Group Rust->JS #2").toString("base64"),
  })).wire_b64;

  assert.equal(await jsReceiver.decryptWireB64(rg2), "Group Rust->JS #2");
  assert.equal(await jsReceiver.decryptWireB64(rg0), "Group Rust->JS #0");
  assert.equal(await jsReceiver.decryptWireB64(rg1), "Group Rust->JS #1");

  const tampered = Buffer.from(rg0, "base64");
  tampered[tampered.length - 3] ^= 0x40;
  await assert.rejects(jsReceiver.decryptWireB64(tampered.toString("base64")), /Invalid signature/);
  check("Group Rust Sender -> JS Receiver: strict Curve25519 sig + ZaloGroup IV/Key + out-of-order + tamper rejection");
}

async function runSuite6SafetyNumbers(rust) {
  console.log("\n=== Suite 6: FingerprintGenerator(5200) Safety Numbers ===");
  const fpGen = new libsignal.FingerprintGenerator(5200);
  const cases = [
    ["1000001", "2000002"],
    ["9999999", "1111111"],
    ["alice_linux", "bob_pc"],
    ["zalo_user_a", "zalo_user_b"],
    ["0", "98765432101234"],
    ["u_minh_anh", "me_linux_01"],
  ];
  for (const [uidA, uidB] of cases) {
    const kpA = await libsignal.KeyHelper.generateIdentityKeyPair();
    const kpB = await libsignal.KeyHelper.generateIdentityKeyPair();
    const jsFpAB = await fpGen.createFor(uidA, kpA.pubKey, uidB, kpB.pubKey);
    const jsFpBA = await fpGen.createFor(uidB, kpB.pubKey, uidA, kpA.pubKey);
    assert.equal(jsFpAB, jsFpBA);
    assert.equal(jsFpAB.length, 60);

    const rustFpAB = await rust.call({
      op: "safety_number",
      local_uid: uidA,
      local_ik_b64: abToB64(kpA.pubKey),
      remote_uid: uidB,
      remote_ik_b64: abToB64(kpB.pubKey),
    });
    const rustFpBA = await rust.call({
      op: "safety_number",
      local_uid: uidB,
      local_ik_b64: abToB64(kpB.pubKey),
      remote_uid: uidA,
      remote_ik_b64: abToB64(kpA.pubKey),
    });
    assert.equal(rustFpAB.raw, jsFpAB, `Safety Number mismatch for ${uidA}/${uidB}`);
    assert.equal(rustFpBA.raw, jsFpAB, `Swapped Safety Number mismatch for ${uidA}/${uidB}`);
    assert.equal(rustFpAB.grouped.replace(/\s+/g, ""), jsFpAB);
    assert.equal(rustFpAB.grouped.split(" ").length, 12);
  }
  check(`6/6 Safety Number pairs (12 directional checks) 100% exact match with libsignal.FingerprintGenerator(5200)`);
}

async function main() {
  const rust = new RustBridge();
  try {
    await runSuite1CurveSignVerify(rust);
    await runSuite2DeterministicSeed(rust);
    await runSuite3OneToOne(rust, true);
    await runSuite3OneToOne(rust, false);
    await runSuite4SessionRecordJson(rust);
    await runSuite5GroupSenderKey(rust);
    await runSuite6SafetyNumbers(rust);
    console.log(`\nALL ${passedChecks} LIVE INTEROP SUITES/CHECKS PASSED (0 failures).`);
  } finally {
    rust.close();
  }
}

main().catch((err) => {
  console.error("\nINTEROP VERIFICATION FAILED:", err);
  process.exit(1);
});
