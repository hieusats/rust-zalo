#!/usr/bin/env node
"use strict";

// Core engine benchmark running inside the installed Zalo Electron AppImage's
// own Electron/Node runtime (`ELECTRON_RUN_AS_NODE=1 <mount>/zalo`).
// Uses Zalo's shipped native sqlite3 addon (SQLite + FTS5), bundled CryptoJS
// (`NFKh`), Electron's OpenSSL/WebCrypto + zlib, and bundled `libsignal-protocol.static.js`.

const assert = require("assert");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { performance } = require("perf_hooks");
const vm = require("vm");
const zlib = require("zlib");

const MOUNT_DIR = process.argv[2];
if (!MOUNT_DIR || !fs.existsSync(MOUNT_DIR)) {
  console.error("Usage: ELECTRON_RUN_AS_NODE=1 <mount>/zalo benchmark_electron_core.cjs <mount_dir>");
  process.exit(1);
}

const SQLITE_DIR = path.join(MOUNT_DIR, "app", "native", "nativelibs", "sqlite3");
const SQLITE_UTIL_JS = path.join(MOUNT_DIR, "app", "main-dist", "utility-process-sqlite.js");
const LIBSIGNAL_JS = path.join(MOUNT_DIR, "app", "pc-dist", "libs", "libsignal-protocol.static.js");
const PROTO_PATH = path.join(MOUNT_DIR, "app", "pc-dist", "signal", "MessageProtocol.proto");

const SAMPLE_JSON = '{"imei":"bench-imei","language":"vi","message":"Xin chào Zalo Rust"}';
const TARGET_MSG = "Hiệu suất Zalo viết lại bằng Rust chạy siêu nhanh trên Linux!";
const PARAM_CIPHER_KEY = "3FC4F0D2AB50057BCE0D90D9187A22B1";
const ZERO_IV = Buffer.alloc(16, 0);

function foldVietnamese(input) {
  return input
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[đĐ]/g, "d")
    .toLowerCase();
}

function deriveParamsEncryptorKey(apiType, imei, firstLaunchMs, zcidExt) {
  const rawZcid = `${apiType},${imei},${firstLaunchMs}`;
  const c = crypto.createCipheriv("aes-256-cbc", Buffer.from(PARAM_CIPHER_KEY, "utf8"), ZERO_IV);
  const zcid = Buffer.concat([c.update(rawZcid, "utf8"), c.final()]).toString("hex").toUpperCase();
  const md5Ext = crypto.createHash("md5").update(zcidExt, "utf8").digest("hex").toUpperCase();

  const splitEvenOdd = (s) => {
    const even = [];
    const odd = [];
    for (let i = 0; i < s.length; i++) {
      (i % 2 === 0 ? even : odd).push(s[i]);
    }
    return [even, odd];
  };
  const [evenMd5] = splitEvenOdd(md5Ext);
  const [evenZcid, oddZcid] = splitEvenOdd(zcid);
  oddZcid.reverse();
  return evenMd5.slice(0, 8).join("") + evenZcid.slice(0, 12).join("") + oddZcid.slice(0, 12).join("");
}

function loadBundledCryptoJS() {
  const src = fs.readFileSync(SQLITE_UTIL_JS, "utf8");
  const callIdx = src.indexOf("}({");
  assert.ok(callIdx > 0, "Could not locate webpack modules in utility-process-sqlite.js");
  const objStr = src.slice(callIdx + 2, src.lastIndexOf("})"));
  const mods = vm.runInNewContext("(" + objStr + "})", {
    console,
    Buffer,
    Uint8Array,
    process,
    require,
  });
  const cache = {};
  function req(id) {
    if (cache[id]) return cache[id].exports;
    const m = (cache[id] = { i: id, l: false, exports: {} });
    mods[id].call(m.exports, m, m.exports, req);
    m.l = true;
    return m.exports;
  }
  return req("NFKh");
}

function loadBundledLibsignal() {
  let code = fs.readFileSync(LIBSIGNAL_JS, "utf8").replace(/\0+$/, "");
  if (code.startsWith('undefined"')) {
    code = '"' + code;
  }
  global.window = global;
  global.self = global;
  if (!global.crypto) {
    global.crypto = crypto.webcrypto;
  }
  global.atob = (b) => Buffer.from(b, "base64").toString("binary");
  global.btoa = (s) => Buffer.from(s, "binary").toString("base64");
  vm.runInThisContext(code, { filename: "libsignal-protocol.static.js" });
  const toRealmAb = (str) => {
    const b = Buffer.from(str, "utf8");
    return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
  };
  return { libsignal: global.libsignal, toRealmAb };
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
  getIdentityKeyPair() { return Promise.resolve(this.identityKeyPair); }
  getLocalRegistrationId() { return Promise.resolve(this.registrationId); }
  isTrustedIdentity() { return Promise.resolve(true); }
  saveIdentity(id, key) { this.identities.set(id, key); return Promise.resolve(true); }
  getSessionTs() { return 0; }
  loadPreKey(id) { return Promise.resolve(this.preKeys.get(id)); }
  storePreKey(id, kp) { this.preKeys.set(id, kp); return Promise.resolve(); }
  removePreKey(id) { this.preKeys.delete(id); return Promise.resolve(); }
  loadSignedPreKey(id) { return Promise.resolve(this.signedPreKeys.get(id)); }
  storeSignedPreKey(id, kp) { this.signedPreKeys.set(id, kp); return Promise.resolve(); }
  removeSignedPreKey(id) { this.signedPreKeys.delete(id); return Promise.resolve(); }
  loadSession(id) { return Promise.resolve(this.sessions.get(id)); }
  storeSession(id, rec) { this.sessions.set(id, rec); return Promise.resolve(); }
  removeSession(id) { this.sessions.delete(id); return Promise.resolve(); }
  removeAllSessions(id) { this.sessions.delete(id); return Promise.resolve(); }
}

function dbRun(db, sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) reject(err);
      else resolve(this);
    });
  });
}

function dbGet(db, sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) reject(err);
      else resolve(row);
    });
  });
}

function dbAll(db, sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });
}

function stmtRun(stmt, params) {
  return new Promise((resolve, reject) => {
    stmt.run(params, (err) => (err ? reject(err) : resolve()));
  });
}

function stmtFinalize(stmt) {
  return new Promise((resolve, reject) => {
    stmt.finalize((err) => (err ? reject(err) : resolve()));
  });
}

function dbClose(db) {
  return new Promise((resolve, reject) => {
    db.close((err) => (err ? reject(err) : resolve()));
  });
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS message (
  msgId TEXT PRIMARY KEY,
  cliMsgId TEXT,
  toUid TEXT,
  msgType INTEGER,
  sendDttm INTEGER,
  message TEXT,
  status INTEGER,
  mentions TEXT,
  quote TEXT,
  fromUid TEXT,
  dName TEXT,
  localDttm INTEGER,
  ttl INTEGER DEFAULT 0,
  e2eeStatus INTEGER DEFAULT 0,
  isOutgoing INTEGER DEFAULT 0,
  isRecalled INTEGER DEFAULT 0,
  isPinned INTEGER DEFAULT 0,
  properties TEXT,
  localPath TEXT
);
CREATE TABLE IF NOT EXISTS reaction (
  msgId TEXT,
  userId TEXT,
  reaction TEXT,
  count INTEGER DEFAULT 1,
  PRIMARY KEY (msgId, userId, reaction)
);
CREATE TABLE IF NOT EXISTS star_message (
  msgId TEXT PRIMARY KEY,
  convId TEXT,
  starredAt INTEGER
);
CREATE TABLE IF NOT EXISTS Quotes (
  msgId TEXT PRIMARY KEY,
  convId TEXT,
  quoteData TEXT
);
CREATE TABLE IF NOT EXISTS mention (
  msgId TEXT,
  userId TEXT,
  PRIMARY KEY (msgId, userId)
);
CREATE INDEX IF NOT EXISTS idx_msg_conv_ts ON message(toUid, localDttm DESC);
CREATE INDEX IF NOT EXISTS idx_msg_conv_type_ts ON message(toUid, msgType, localDttm DESC);
CREATE INDEX IF NOT EXISTS idx_msg_type_ts ON message(msgType, localDttm DESC);
CREATE INDEX IF NOT EXISTS idx_reaction_msg ON reaction(msgId);
CREATE VIRTUAL TABLE IF NOT EXISTS message_fts USING fts5(
  msgId UNINDEXED,
  convId UNINDEXED,
  msgType UNINDEXED,
  fromUid UNINDEXED,
  senderFolded,
  contentFolded,
  extraFolded,
  timestampMs UNINDEXED,
  tokenize='unicode61'
);
`;

function dbFieldEncrypt(keyBuf, ivBuf, text) {
  if (!text) return "";
  const c = crypto.createCipheriv("aes-256-cbc", keyBuf, ivBuf);
  return "zenc:" + Buffer.concat([c.update(text, "utf8"), c.final()]).toString("base64");
}

function dbFieldDecrypt(keyBuf, ivBuf, text) {
  if (!text || !text.startsWith("zenc:")) return text || "";
  const d = crypto.createDecipheriv("aes-256-cbc", keyBuf, ivBuf);
  return Buffer.concat([d.update(Buffer.from(text.slice(5), "base64")), d.final()]).toString("utf8");
}

function buildMessages(count) {
  const msgs = new Array(count);
  for (let i = 0; i < count; i++) {
    msgs[i] = {
      msgId: `bench_${i}`,
      cliMsgId: `c_${i}`,
      convId: "bench_conv",
      fromUid: "u1",
      senderName: "Nguyễn Văn A",
      msgType: 1,
      content:
        i === 4242
          ? TARGET_MSG
          : `Tin nhắn kiểm thử hiệu suất số ${i} trong hệ thống`,
      timestampMs: 1700000000000 + i * 100,
      status: 3,
      isOutgoing: i % 2 === 0 ? 1 : 0,
    };
  }
  return msgs;
}

async function benchSqlite(sqlite3, msgs, mode) {
  const db = new sqlite3.Database(":memory:");
  for (const stmt of SCHEMA_SQL.split(";").map((s) => s.trim()).filter(Boolean)) {
    await dbRun(db, stmt);
  }
  const versionRow = await dbGet(db, "SELECT sqlite_version() AS v");

  const dbKey = crypto.createHash("sha256").update("bench-seed").digest();
  const dbIv = crypto.createHash("sha256").update("bench-seed-iv").digest().subarray(0, 16);

  const stmtMsg = db.prepare(`
    INSERT INTO message(
      msgId, cliMsgId, toUid, msgType, sendDttm, message, status,
      mentions, quote, fromUid, dName, localDttm, ttl, e2eeStatus,
      isOutgoing, isRecalled, isPinned, properties, localPath
    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(msgId) DO UPDATE SET
      cliMsgId=excluded.cliMsgId, msgType=excluded.msgType, sendDttm=excluded.sendDttm,
      message=excluded.message, status=excluded.status, mentions=excluded.mentions,
      quote=excluded.quote, dName=excluded.dName, localDttm=excluded.localDttm,
      ttl=excluded.ttl, e2eeStatus=excluded.e2eeStatus, isOutgoing=excluded.isOutgoing,
      isRecalled=excluded.isRecalled, isPinned=excluded.isPinned,
      properties=excluded.properties, localPath=excluded.localPath
  `);
  const stmtFtsDel = db.prepare("DELETE FROM message_fts WHERE msgId = ?");
  const stmtFtsIns = db.prepare(
    "INSERT INTO message_fts(msgId, convId, msgType, fromUid, senderFolded, contentFolded, extraFolded, timestampMs) VALUES (?,?,?,?,?,?,?,?)"
  );
  const stmtReactDel = db.prepare("DELETE FROM reaction WHERE msgId = ?");
  const stmtStarDel = db.prepare("DELETE FROM star_message WHERE msgId = ?");
  const stmtQuoteDel = db.prepare("DELETE FROM Quotes WHERE msgId = ?");
  const stmtMentionDel = db.prepare("DELETE FROM mention WHERE msgId = ?");

  const t0 = performance.now();
  await dbRun(db, "BEGIN TRANSACTION");
  for (let i = 0; i < msgs.length; i++) {
    const m = msgs[i];
    const encMsg = dbFieldEncrypt(dbKey, dbIv, m.content);
    const encName = dbFieldEncrypt(dbKey, dbIv, m.senderName);
    await stmtRun(stmtMsg, [
      m.msgId, m.cliMsgId, m.convId, m.msgType, m.timestampMs, encMsg, m.status,
      "[]", "", m.fromUid, encName, m.timestampMs, 0, 0,
      m.isOutgoing, 0, 0, "{}", "",
    ]);
    if (mode === "exact_upsert") {
      await stmtRun(stmtFtsDel, [m.msgId]);
    }
    await stmtRun(stmtFtsIns, [
      m.msgId, m.convId, m.msgType, m.fromUid,
      foldVietnamese(m.senderName), foldVietnamese(m.content), "", m.timestampMs,
    ]);
    if (mode === "exact_upsert") {
      await stmtRun(stmtReactDel, [m.msgId]);
      await stmtRun(stmtStarDel, [m.msgId]);
      await stmtRun(stmtQuoteDel, [m.msgId]);
      await stmtRun(stmtMentionDel, [m.msgId]);
    }
  }
  await dbRun(db, "COMMIT");
  const insertMs = performance.now() - t0;

  await stmtFinalize(stmtMsg);
  await stmtFinalize(stmtFtsDel);
  await stmtFinalize(stmtFtsIns);
  await stmtFinalize(stmtReactDel);
  await stmtFinalize(stmtStarDel);
  await stmtFinalize(stmtQuoteDel);
  await stmtFinalize(stmtMentionDel);

  const msgCount = (await dbGet(db, "SELECT COUNT(*) AS c FROM message")).c;
  const ftsCount = (await dbGet(db, "SELECT COUNT(*) AS c FROM message_fts")).c;
  assert.strictEqual(msgCount, msgs.length, `expected ${msgs.length} message rows`);
  assert.strictEqual(ftsCount, msgs.length, `expected ${msgs.length} fts rows`);

  const ftsSql = `
    SELECT m.msgId, m.toUid, m.dName, m.message, m.localDttm, bm25(message_fts) AS rank
    FROM message_fts
    JOIN message m ON m.msgId = message_fts.msgId
    WHERE message_fts MATCH ?
    ORDER BY rank ASC, m.localDttm DESC
    LIMIT 20
  `;
  const foldedTokens = foldVietnamese("hieu suat zalo viet lai")
    .split(/\s+/)
    .filter(Boolean)
    .map((t) => `"${t}"*`)
    .join(" AND ");

  const tFts0 = performance.now();
  const rows = await dbAll(db, ftsSql, [foldedTokens]);
  const decoded = rows.map((r) => ({
    msgId: r.msgId,
    content: dbFieldDecrypt(dbKey, dbIv, r.message),
    sender: dbFieldDecrypt(dbKey, dbIv, r.dName),
  }));
  const firstFtsUs = (performance.now() - tFts0) * 1000.0;

  assert.ok(decoded.length >= 1, "FTS5 query returned no hits");
  assert.strictEqual(decoded[0].msgId, "bench_4242");
  assert.strictEqual(decoded[0].content, TARGET_MSG);

  const warmSamplesUs = [];
  for (let i = 0; i < 100; i++) {
    const tw0 = performance.now();
    const r = await dbAll(db, ftsSql, [foldedTokens]);
    const pt = dbFieldDecrypt(dbKey, dbIv, r[0].message);
    const tw1 = performance.now();
    assert.strictEqual(pt, TARGET_MSG);
    warmSamplesUs.push((tw1 - tw0) * 1000.0);
  }
  warmSamplesUs.sort((a, b) => a - b);
  const warmMedianUs = warmSamplesUs[Math.floor(warmSamplesUs.length / 2)];

  await dbClose(db);
  return {
    sqliteVersion: versionRow.v,
    insertMs,
    insertPerSec: (msgs.length / insertMs) * 1000.0,
    firstFtsUs,
    warmMedianUs,
    verifiedRows: msgCount,
  };
}

function benchParamsEncryptorOpenSSL(keyStr) {
  const keyBuf = Buffer.from(keyStr, "utf8");
  const t0 = performance.now();
  for (let i = 0; i < 1000; i++) {
    const c = crypto.createCipheriv("aes-256-cbc", keyBuf, ZERO_IV);
    const enc = Buffer.concat([c.update(SAMPLE_JSON, "utf8"), c.final()]).toString("base64");
    const d = crypto.createDecipheriv("aes-256-cbc", keyBuf, ZERO_IV);
    const dec = Buffer.concat([d.update(Buffer.from(enc, "base64")), d.final()]).toString("utf8");
    if (dec !== SAMPLE_JSON) throw new Error("OpenSSL ParamsEncryptor mismatch");
  }
  return performance.now() - t0;
}

function benchParamsEncryptorCryptoJS(CryptoJS, keyStr) {
  const key = CryptoJS.enc.Utf8.parse(keyStr);
  const iv = CryptoJS.enc.Hex.parse("00000000000000000000000000000000");
  const opts = { iv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 };
  const t0 = performance.now();
  for (let i = 0; i < 1000; i++) {
    const enc = CryptoJS.AES.encrypt(SAMPLE_JSON, key, opts).toString();
    const dec = CryptoJS.AES.decrypt(enc, key, opts).toString(CryptoJS.enc.Utf8);
    if (dec !== SAMPLE_JSON) throw new Error("CryptoJS ParamsEncryptor mismatch");
  }
  return performance.now() - t0;
}

function benchWsOpenSSL(keyB64) {
  const t0 = performance.now();
  for (let i = 0; i < 1000; i++) {
    const key = Buffer.from(keyB64, "base64");
    const deflated = zlib.deflateSync(Buffer.from(SAMPLE_JSON, "utf8"));
    const iv = crypto.randomBytes(16);
    const aad = crypto.randomBytes(16);
    const c = crypto.createCipheriv("aes-256-gcm", key, iv);
    c.setAAD(aad);
    const ct = Buffer.concat([c.update(deflated), c.final()]);
    const tag = c.getAuthTag();
    const wire = Buffer.concat([iv, aad, ct, tag]).toString("base64");

    const key2 = Buffer.from(keyB64, "base64");
    const raw = Buffer.from(decodeURIComponent(wire), "base64");
    const iv2 = raw.subarray(0, 16);
    const aad2 = raw.subarray(16, 32);
    const body2 = raw.subarray(32, raw.length - 16);
    const tag2 = raw.subarray(raw.length - 16);
    const d = crypto.createDecipheriv("aes-256-gcm", key2, iv2);
    d.setAAD(aad2);
    d.setAuthTag(tag2);
    const decDeflated = Buffer.concat([d.update(body2), d.final()]);
    const dec = zlib.inflateSync(decDeflated).toString("utf8");
    if (dec !== SAMPLE_JSON) throw new Error("OpenSSL WS AES-GCM+zlib mismatch");
  }
  return performance.now() - t0;
}

async function benchWsWebCrypto(keyB64) {
  const subtle = crypto.webcrypto.subtle;
  const t0 = performance.now();
  for (let i = 0; i < 1000; i++) {
    const keyRaw = Buffer.from(keyB64, "base64");
    const deflated = zlib.deflateSync(Buffer.from(SAMPLE_JSON, "utf8"));
    const iv = crypto.randomBytes(16);
    const aad = crypto.randomBytes(16);
    const encKey = await subtle.importKey("raw", keyRaw, { name: "AES-GCM" }, false, ["encrypt"]);
    const ctBuf = Buffer.from(
      await subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, encKey, deflated)
    );
    const wire = Buffer.concat([iv, aad, ctBuf]).toString("base64");

    const keyRaw2 = Buffer.from(keyB64, "base64");
    const raw = Buffer.from(decodeURIComponent(wire), "base64");
    const iv2 = raw.subarray(0, 16);
    const aad2 = raw.subarray(16, 32);
    const ct2 = raw.subarray(32);
    const decKey = await subtle.importKey("raw", keyRaw2, { name: "AES-GCM" }, false, ["decrypt"]);
    const ptBuf = Buffer.from(
      await subtle.decrypt({ name: "AES-GCM", iv: iv2, additionalData: aad2, tagLength: 128 }, decKey, ct2)
    );
    const dec = zlib.inflateSync(ptBuf).toString("utf8");
    if (dec !== SAMPLE_JSON) throw new Error("WebCrypto WS AES-GCM+zlib mismatch");
  }
  return performance.now() - t0;
}

async function benchSignalE2ee(libsignal, toRealmAb) {
  const kh = libsignal.KeyHelper;
  const aliceStore = new InMemorySignalStore(await kh.generateIdentityKeyPair(), kh.generateRegistrationId());
  const bobId = await kh.generateIdentityKeyPair();
  const bobReg = kh.generateRegistrationId();
  const bobStore = new InMemorySignalStore(bobId, bobReg);
  const bobSpk = await kh.generateSignedPreKey(bobId, 1);
  const bobOpk = await kh.generatePreKey(1);
  await bobStore.storeSignedPreKey(bobSpk.keyId, bobSpk.keyPair);
  await bobStore.storePreKey(bobOpk.keyId, bobOpk.keyPair);

  const aliceAddr = new libsignal.SignalProtocolAddress("alice", 1);
  const bobAddr = new libsignal.SignalProtocolAddress("bob", 1);

  const builder = new libsignal.SessionBuilder(aliceStore, bobAddr);
  await builder.processPreKey({
    registrationId: bobReg,
    identityKey: bobId.pubKey,
    signedPreKey: {
      keyId: bobSpk.keyId,
      publicKey: bobSpk.keyPair.pubKey,
      signature: bobSpk.signature,
    },
    preKey: {
      keyId: bobOpk.keyId,
      publicKey: bobOpk.keyPair.pubKey,
    },
  });

  const aliceCipher = new libsignal.SessionCipher(aliceStore, bobAddr);
  const bobCipher = new libsignal.SessionCipher(bobStore, aliceAddr);

  const initEnv = await aliceCipher.encrypt(toRealmAb("init"));
  const initPt = Buffer.from(await bobCipher.decryptPreKeyWhisperMessage(initEnv.body, "binary")).toString("utf8");
  assert.strictEqual(initPt, "init");

  const ackEnv = await bobCipher.encrypt(toRealmAb("ack"));
  const ackPt = Buffer.from(await aliceCipher.decryptWhisperMessage(ackEnv.body, "binary")).toString("utf8");
  assert.strictEqual(ackPt, "ack");

  const t0 = performance.now();
  for (let i = 0; i < 500; i++) {
    const msg = `E2EE benchmark payload #${i}`;
    const env = await aliceCipher.encrypt(toRealmAb(msg));
    const pt = Buffer.from(await bobCipher.decryptWhisperMessage(env.body, "binary")).toString("utf8");
    if (pt !== msg) throw new Error(`Signal E2EE mismatch at #${i}`);
  }
  return performance.now() - t0;
}

async function main() {
  const sqlite3 = require(SQLITE_DIR);
  const CryptoJS = loadBundledCryptoJS();
  const { libsignal, toRealmAb } = loadBundledLibsignal();

  const msgs = buildMessages(5000);
  const sqliteUpsert = await benchSqlite(sqlite3, msgs, "exact_upsert");
  const sqliteInsertOnly = await benchSqlite(sqlite3, msgs, "insert_only");

  const keyStr = deriveParamsEncryptorKey(30, "bench-imei", 1700000000000, "deadbeef");
  const paramsOpenSSLMs = benchParamsEncryptorOpenSSL(keyStr);
  const paramsCryptoJsMs = benchParamsEncryptorCryptoJS(CryptoJS, keyStr);

  const wsKeyB64 = Buffer.alloc(32, 0x99).toString("base64");
  const wsOpenSSLMs = benchWsOpenSSL(wsKeyB64);
  const wsWebCryptoMs = await benchWsWebCrypto(wsKeyB64);

  const signalE2eeMs = await benchSignalE2ee(libsignal, toRealmAb);

  const result = {
    runtime: {
      electron: process.versions.electron,
      node: process.versions.node,
      v8: process.versions.v8,
      openssl: process.versions.openssl,
      sqlite: sqliteUpsert.sqliteVersion,
    },
    sqlite_upsert_5000_msgs_ms: sqliteUpsert.insertMs,
    sqlite_upsert_msgs_per_sec: sqliteUpsert.insertPerSec,
    sqlite_insert_only_5000_msgs_ms: sqliteInsertOnly.insertMs,
    sqlite_insert_only_msgs_per_sec: sqliteInsertOnly.insertPerSec,
    vietnamese_fts5_search_us: sqliteUpsert.firstFtsUs,
    vietnamese_fts5_search_warm100_median_us: sqliteUpsert.warmMedianUs,
    params_encryptor_cryptojs_1000_ops_ms: paramsCryptoJsMs,
    params_encryptor_openssl_1000_ops_ms: paramsOpenSSLMs,
    ws_aes_gcm_zlib_webcrypto_1000_ops_ms: wsWebCryptoMs,
    ws_aes_gcm_zlib_openssl_1000_ops_ms: wsOpenSSLMs,
    signal_e2ee_500_msgs_ms: signalE2eeMs,
    verified_counts: {
      sqlite_rows: sqliteUpsert.verifiedRows,
      params_ops: 1000,
      ws_ops: 1000,
      e2ee_ops: 500,
      errors: 0,
    },
  };

  const payload = JSON.stringify(result, null, 2) + "\n";
  const outPath = process.argv[3];
  if (outPath) {
    fs.writeFileSync(outPath, payload, "utf8");
  } else {
    process.stdout.write(payload);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
