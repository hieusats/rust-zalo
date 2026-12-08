#!/usr/bin/env node
/**
 * Deterministic Node.js <-> Rust wire, crypto, framing, endpoint, and DB-cipher interop suite.
 *
 * Cross-checks `crates/zalo-protocol` (via `cargo run -q -p zalo-protocol --example protocol_interop`)
 * against:
 *   1. Exact Zalo PC 26.11.12 JS algorithms (`fBUP`, `sync-v2-sub-worker`, `pUq9`, `9jfX`, `igA5`)
 *   2. Node.js WebCrypto (`crypto.subtle` PBKDF2-SHA256 AES-256-CBC + AES-GCM 16B IV/AAD)
 *   3. Literal decompiled CryptoJS (`NFKh`) loaded directly from `recovered-src/main-dist/utility-process-sqlite.js`
 */

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import vm from "node:vm";
import zlib from "node:zlib";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const RECOVERED_SQLITE_JS = "/home/hieusats/dev/zalo-re/recovered-src/main-dist/utility-process-sqlite.js";

const PARAM_CIPHER_KEY = "3FC4F0D2AB50057BCE0D90D9187A22B1";
const PASSWORD_CIPHER_KEY = "9fc5vEW3";
const ZERO_IV = Buffer.alloc(16, 0);
const ZALO_DB_P = [221, 179, 255, 0, 79, 11, 0, 70, 61, 94, 221, 189, 11, 233, 96, 177];

class RustBridge {
  constructor() {
    this.proc = spawn(
      "cargo",
      ["run", "--offline", "-q", "-p", "zalo-protocol", "--example", "protocol_interop"],
      { cwd: REPO_ROOT, stdio: ["pipe", "pipe", "inherit"] }
    );
    this.rl = readline.createInterface({ input: this.proc.stdout });
    this.queue = [];
    this.rl.on("line", (line) => {
      const waiter = this.queue.shift();
      if (waiter) waiter.resolve(JSON.parse(line));
    });
    this.proc.on("exit", (code) => {
      while (this.queue.length > 0) {
        this.queue.shift().reject(new Error(`protocol_interop exited with code ${code}`));
      }
    });
  }

  async call(req) {
    return new Promise((resolve, reject) => {
      this.queue.push({ resolve, reject });
      this.proc.stdin.write(JSON.stringify(req) + "\n");
    }).then((resp) => {
      if (!resp.ok) {
        throw new Error(`Rust op '${req.op}' failed: ${resp.error}`);
      }
      return resp.result;
    });
  }

  close() {
    this.proc.stdin.end();
    this.rl.close();
  }
}

function processStr(s) {
  const even = [];
  const odd = [];
  const chars = [...s];
  for (let i = 0; i < chars.length; i++) {
    (i % 2 === 0 ? even : odd).push(chars[i]);
  }
  return { even, odd };
}

function aesCbcEncrypt(keyBuf, ivBuf, plaintextStr, outEnc = "base64") {
  const algo =
    keyBuf.length === 16 ? "aes-128-cbc" : keyBuf.length === 24 ? "aes-192-cbc" : "aes-256-cbc";
  const cipher = crypto.createCipheriv(algo, keyBuf, ivBuf);
  return Buffer.concat([cipher.update(plaintextStr, "utf8"), cipher.final()]).toString(outEnc);
}

function aesCbcDecrypt(keyBuf, ivBuf, ciphertextBuf) {
  const algo =
    keyBuf.length === 16 ? "aes-128-cbc" : keyBuf.length === 24 ? "aes-192-cbc" : "aes-256-cbc";
  const decipher = crypto.createDecipheriv(algo, keyBuf, ivBuf);
  return Buffer.concat([decipher.update(ciphertextBuf), decipher.final()]).toString("utf8");
}

function jsSignKey(action, params) {
  const keys = Object.keys(params).sort();
  let s = "zsecure" + action;
  for (const k of keys) s += String(params[k]);
  return crypto.createHash("md5").update(s, "utf8").digest("hex");
}

function jsParamsEncryptor(apiType, imei, firstLaunchTimeMs, zcidExt) {
  const rawZcid = `${apiType},${imei},${firstLaunchTimeMs}`;
  const zcid = aesCbcEncrypt(Buffer.from(PARAM_CIPHER_KEY, "utf8"), ZERO_IV, rawZcid, "hex").toUpperCase();
  const md5Ext = crypto.createHash("md5").update(zcidExt, "utf8").digest("hex").toUpperCase();
  const { even: evenMd5 } = processStr(md5Ext);
  const { even: evenZcid, odd: oddZcid } = processStr(zcid);
  const encryptKey =
    evenMd5.slice(0, 8).join("") +
    evenZcid.slice(0, 12).join("") +
    oddZcid.reverse().slice(0, 12).join("");
  return { zcid, zcidExt, encVer: "v2", encryptKey };
}

function jsPasswordCipher(phone, imei, salt, password) {
  const seed = `${PASSWORD_CIPHER_KEY}-${phone}-${imei}-${salt}`;
  const digest = crypto.createHash("sha256").update(seed, "utf8").digest("hex").toUpperCase();
  const { even, odd } = processStr(digest);
  const enk = even.slice(0, 16).join("") + odd.reverse().slice(0, 16).join("");
  const combined = salt + [...password].reverse().join("");
  const encryptedPassword = aesCbcEncrypt(Buffer.from(enk, "utf8"), ZERO_IV, combined, "base64");
  return { salt, enk, encryptedPassword };
}

async function jsWsEncryptGcm(plaintext, mode, keyB64, useGzip = false) {
  const keyRaw = Buffer.from(keyB64, "base64");
  let body = Buffer.from(plaintext, "utf8");
  if (mode === 1) {
    body = useGzip ? zlib.gzipSync(body) : zlib.deflateSync(body);
    return body.toString("base64");
  }
  if (mode === 2) {
    body = useGzip ? zlib.gzipSync(body) : zlib.deflateSync(body);
  }
  const iv = crypto.randomBytes(16);
  const aad = crypto.randomBytes(16);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    keyRaw,
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const ctBuf = Buffer.from(
    await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      cryptoKey,
      body
    )
  );
  return Buffer.concat([iv, aad, ctBuf]).toString("base64");
}

async function jsWsDecryptGcm(encryptedData, mode, keyB64) {
  if (mode === 0) return encryptedData;
  if (mode === 1) {
    const raw = Buffer.from(encryptedData, "base64");
    const out = raw[0] === 0x1f && raw[1] === 0x8b ? zlib.gunzipSync(raw) : zlib.inflateSync(raw);
    return out.toString("utf8");
  }
  const keyRaw = Buffer.from(keyB64, "base64");
  const raw = Buffer.from(decodeURIComponent(encryptedData), "base64");
  const iv = raw.subarray(0, 16);
  const aad = raw.subarray(16, 32);
  const ct = raw.subarray(32);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    keyRaw,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
  const ptBuf = Buffer.from(
    await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      cryptoKey,
      ct
    )
  );
  if (mode === 3) return ptBuf.toString("utf8");
  const out = ptBuf[0] === 0x1f && ptBuf[1] === 0x8b ? zlib.gunzipSync(ptBuf) : zlib.inflateSync(ptBuf);
  return out.toString("utf8");
}

function jsBuildWsFrame(version, cmd, subCmd, envelopeObj) {
  const body = Buffer.from(JSON.stringify(envelopeObj), "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt8(version, 0);
  header.writeUInt16LE(cmd, 1);
  header.writeUInt8(subCmd, 3);
  return Buffer.concat([header, body]);
}

function jsBasicXor(text, key) {
  let k = 0;
  const out = [];
  for (let i = 0; i < text.length; i++) {
    out.push(String.fromCharCode(text.charCodeAt(i) ^ key.charCodeAt(k)));
    k++;
    if (k > key.length - 1) k = 0;
  }
  return out.join("");
}

async function jsDbV1WebCryptoEncrypt(secretKey, plaintext) {
  const saltIv = new Uint8Array(ZALO_DB_P);
  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secretKey),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const aesKey = await globalThis.crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltIv, iterations: 1000, hash: "SHA-256" },
    baseKey,
    { name: "AES-CBC", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  const exportedRaw = Buffer.from(await globalThis.crypto.subtle.exportKey("raw", aesKey)).toString("hex");
  const ct = await globalThis.crypto.subtle.encrypt(
    { name: "AES-CBC", iv: saltIv },
    aesKey,
    new TextEncoder().encode(plaintext)
  );
  return { derivedKeyHex: exportedRaw, ciphertextB64: Buffer.from(ct).toString("base64") };
}

function loadDecompiledCryptoJS() {
  assert.ok(
    fs.existsSync(RECOVERED_SQLITE_JS),
    `Expected decompiled Zalo PC bundle at ${RECOVERED_SQLITE_JS}`
  );
  const src = fs.readFileSync(RECOVERED_SQLITE_JS, "utf8");
  const callIdx = src.indexOf("}({");
  assert.ok(callIdx > 0, "Could not locate webpack module map in utility-process-sqlite.js");
  const objStr = src.slice(callIdx + 2, src.lastIndexOf("})"));
  const mods = vm.runInNewContext("(" + objStr + "})", {
    console,
    Buffer,
    Uint8Array,
    ArrayBuffer,
    DataView,
    Math,
    Date,
    Object,
    Array,
    Error,
    TypeError,
    RangeError,
    String,
    Number,
    Boolean,
    RegExp,
    JSON,
    crypto: globalThis.crypto,
    self: globalThis,
    global: globalThis,
    window: globalThis,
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

let passed = 0;
async function check(name, fn) {
  await fn();
  passed++;
  console.log(`  [PASS] ${name}`);
}

async function main() {
  console.log("Running deterministic Node.js <-> Rust Zalo PC 26.11.12 protocol interop suite...");
  const rust = new RustBridge();

  try {
    await check("ParamsEncryptor (zcid, encrypt_key, AES-256-CBC, signed_params, bidirectional decrypt)", async () => {
      const apiType = 30;
      const imei = "linux-interop-imei-261112";
      const firstLaunch = 1733635200123;
      const zcidExt = "f9e8d7c6b5";
      const action = "getlogininfo";
      const payload = JSON.stringify({ imei, language: "vi", computer_name: "arch-linux" });
      const clientVersion = 697;

      const js = jsParamsEncryptor(apiType, imei, firstLaunch, zcidExt);
      const jsEncJson = aesCbcEncrypt(Buffer.from(js.encryptKey, "utf8"), ZERO_IV, payload, "base64");
      const jsMap = {
        zcid: js.zcid,
        zcid_ext: js.zcidExt,
        enc_ver: js.encVer,
        params: jsEncJson,
        type: String(apiType),
        client_version: String(clientVersion),
      };
      const jsSk = jsSignKey(action, jsMap);

      const serverRespPlain = JSON.stringify({ error_code: 0, data: { uid: "88888", send2me_id: "99999" } });
      const serverRespEnc = encodeURIComponent(
        aesCbcEncrypt(Buffer.from(js.encryptKey, "utf8"), ZERO_IV, serverRespPlain, "base64")
      );

      const rs = await rust.call({
        op: "params_encryptor",
        api_type: apiType,
        imei,
        first_launch_time_ms: firstLaunch,
        zcid_ext: zcidExt,
        action,
        payload_json: payload,
        client_version: clientVersion,
        response_b64: serverRespEnc,
      });

      assert.equal(rs.zcid, js.zcid);
      assert.equal(rs.encrypt_key, js.encryptKey);
      assert.equal(rs.encrypted_json, jsEncJson);
      assert.equal(rs.signed_params.signkey, jsSk);
      assert.equal(rs.decrypted, serverRespPlain);
    });

    await check("sign_key sorted MD5 parity", async () => {
      const params = { z: "last", a: "first", imei: "abc-123", type: "30", client_version: "697" };
      const rs = await rust.call({ op: "sign_key", action: "getserverinfo", params });
      assert.equal(rs.signkey, jsSignKey("getserverinfo", params));
    });

    await check("PasswordCipher (SHA-256 salted enk + reversed password AES-256-CBC)", async () => {
      const js = jsPasswordCipher("0901234567", "imei-linux-01", "a1b2c3d4", "P@ssw0rd!TiengViet");
      const rs = await rust.call({
        op: "password_cipher",
        phone: "0901234567",
        imei: "imei-linux-01",
        salt: "a1b2c3d4",
        password: "P@ssw0rd!TiengViet",
      });
      assert.equal(rs.enk, js.enk);
      assert.equal(rs.encrypted_password, js.encryptedPassword);
    });

    for (const keyLen of [16, 24, 32]) {
      await check(`ZpwSekCipher (${keyLen * 8}-bit AES-CBC bidirectional + URI-encoded)`, async () => {
        const keyBuf = crypto.createHash("sha256").update(`sek-${keyLen}`).digest().subarray(0, keyLen);
        const keyB64 = keyBuf.toString("base64");
        const pt = JSON.stringify({ message: "Xin chào Zalo PC ❤️", keyLen });
        const jsCt = aesCbcEncrypt(keyBuf, ZERO_IV, pt, "base64");

        const rs = await rust.call({
          op: "zpw_sek",
          zpw_sek_b64: keyB64,
          plaintext: pt,
          ciphertext_b64: encodeURIComponent(jsCt),
        });
        assert.equal(rs.encoded, jsCt);
        assert.equal(rs.decoded, pt);
        assert.equal(aesCbcDecrypt(keyBuf, ZERO_IV, Buffer.from(rs.encoded, "base64")), pt);
      });
    }

    const wsKeyB64 = crypto.randomBytes(32).toString("base64");
    for (const cfg of [
      { label: "mode 1 zlib", mode: 1, gzip: false },
      { label: "mode 1 gzip", mode: 1, gzip: true },
      { label: "mode 2 AES-256-GCM + zlib", mode: 2, gzip: false },
      { label: "mode 2 AES-256-GCM + gzip", mode: 2, gzip: true },
      { label: "mode 3 AES-256-GCM raw UTF-8", mode: 3, gzip: false },
    ]) {
      await check(`WebSocket payload bidirectional interop (${cfg.label})`, async () => {
        const sample = JSON.stringify({
          error_code: 0,
          data: { msgs: [{ msgId: "m1", msgType: "webchat", content: `Hello ${cfg.label} Tiếng Việt 🚀` }] },
        });
        const nodeWire = await jsWsEncryptGcm(sample, cfg.mode, wsKeyB64, cfg.gzip);
        const wireArg = cfg.mode >= 2 ? encodeURIComponent(nodeWire) : nodeWire;
        const rsDec = await rust.call({
          op: "ws_decrypt",
          encrypted_data: wireArg,
          encrypt_mode: cfg.mode,
          cipher_key_b64: wsKeyB64,
        });
        assert.equal(rsDec.plaintext, sample);

        const rsEnc = await rust.call({
          op: "ws_encrypt",
          plaintext: sample,
          encrypt_mode: cfg.mode,
          cipher_key_b64: wsKeyB64,
          use_gzip: cfg.gzip,
        });
        const nodeDec = await jsWsDecryptGcm(rsEnc.encrypted_data, cfg.mode, wsKeyB64);
        assert.equal(nodeDec, sample);
      });
    }

    await check("WS 4-byte LE double-envelope unwrapping (mode 2 gzip) + AUTHEN key announcement", async () => {
      const innerEnvelope = {
        error_code: 0,
        error_message: "Successful.",
        data: {
          msgs: [{ msgId: "777", msgType: "chat.photo", content: { title: "Ảnh đẹp" } }],
        },
      };
      const encData = await jsWsEncryptGcm(JSON.stringify(innerEnvelope), 2, wsKeyB64, true);
      const outerFrame = jsBuildWsFrame(1, 501, 1, {
        error_code: 0,
        encrypt: 2,
        key: wsKeyB64,
        eventId: 1733635200999,
        data: encData,
      });
      const rs = await rust.call({
        op: "ws_decode_frame",
        frame_b64: outerFrame.toString("base64"),
      });
      assert.equal(rs.version, 1);
      assert.equal(rs.cmd, 501);
      assert.equal(rs.sub_cmd, 1);
      assert.equal(rs.error_code, 0);
      assert.equal(rs.new_cipher_key, wsKeyB64);
      assert.equal(rs.event_id, 1733635200999);
      assert.deepEqual(rs.data, innerEnvelope.data);
    });

    await check("WS inner kickout error_code 600 surfaced cleanly", async () => {
      const innerKick = {
        error_code: 600,
        error_message: "Session kicked out by another client",
        data: { kicked: true },
      };
      const encData = await jsWsEncryptGcm(JSON.stringify(innerKick), 3, wsKeyB64, false);
      const outerFrame = jsBuildWsFrame(1, 1, 1, {
        error_code: 0,
        encrypt: 3,
        data: encData,
      });
      const rs = await rust.call({
        op: "ws_decode_frame",
        frame_b64: outerFrame.toString("base64"),
        cipher_key_b64: wsKeyB64,
      });
      assert.equal(rs.error_code, 600);
      assert.equal(rs.error_message, "Session kicked out by another client");
      assert.equal(rs.data.error_code, 600);
      assert.equal(rs.data.data.kicked, true);
    });

    await check("msg_type::from_wire_str (all 20 Zalo wire strings + numeric) & cli_msg_type::from_msg_type", async () => {
      const cases = [
        ["webchat", 1, 1],
        ["chat.photo", 2, 32],
        ["chat.voice", 3, 31],
        ["chat.sticker", 4, 36],
        ["chat.doodle", 5, 37],
        ["chat.recommended", 6, 38],
        ["chat.gif", 7, 49],
        ["chat.location.new", 17, 43],
        ["chat.video.msg", 18, 44],
        ["share.file", 19, 46],
        ["chat.undo", 20, 45],
        ["chat.list.action", 21, 1],
        ["chat.ecard", 25, 1],
        ["group.poll", 26, 1],
        ["chat.webcontent", 52, 52],
        ["chat.webcontent.v2", 53, 61],
        ["chat.todo", 2506, 1],
        ["chat.delete", 2001, 1],
        ["chat.delete.everyone", 2001, 1],
        ["chat.e2ee.replace", 3005, 1],
        [11, 11, 32],
        [1805, 1805, 40],
        ["18", 18, 44],
      ];
      const rs = await rust.call({
        op: "msg_type_map",
        values: cases.map((c) => c[0]),
      });
      assert.deepEqual(rs.mapped, cases.map((c) => c[1]));
      assert.deepEqual(rs.cli_mapped, cases.map((c) => c[2]));
    });

    await check("ServiceEndpoints::apply_server_map (all 21+ zpw_service_map_v3 keys + E2EE/Chat endpoints)", async () => {
      const serviceMap = {
        chat: ["https://chat-live.zalo.me/"],
        chat_e2e: ["https://e2e-chat.zalo.me/"],
        group: ["https://group-live.zalo.me"],
        group_e2e: ["https://e2e-group.zalo.me"],
        voice_call: ["https://vc-live.zalo.me"],
        boards: ["https://boards-live.zalo.me"],
        friendLan: ["https://flan-live.zalo.me"],
        media_store_send2me: ["https://s2m-live.zalo.me"],
        up_file: ["https://upfile-live.zalo.me"],
        zcloud_up_file: ["https://zcup-live.zalo.me"],
        friend_board: ["https://fboard-live.zalo.me"],
        auto_reply: ["https://autoreply-live.zalo.me"],
        quick_message: ["https://qm-live.zalo.me"],
        recent_search: ["https://rsearch-live.zalo.me"],
        catalog: ["https://catalog-live.zalo.me"],
        ai_features: ["https://ai-live.zalo.me"],
        zcloud: ["https://zcld-live.zalo.me"],
        zfamily: ["https://zfml-live.zalo.me"],
        sync_action: ["https://sync-live.zalo.me"],
        banner: ["https://banner-live.zalo.me"],
        aext: ["https://aext-live.zalo.me"],
        group_cloud_message: ["https://gcm-live.zalo.me"],
      };
      const rs = await rust.call({
        op: "endpoints_map",
        base_domain: "zalo.me",
        service_map: serviceMap,
        ws_urls: ["wss://ws1.chat.zalo.me", "wss://ws2.chat.zalo.me"],
        check_paths: [
          "/api/e2ee/pc/message/sms",
          "/api/e2ee/pc/t/message/seen",
          "/api/e2ee/pc/group/sms",
          "/api/e2ee/pc/t/group/delivered",
          "/api/message/sticker",
          "/api/preloadconvers/get-last-seen",
          "/api/autoreply/list",
          "/api/recentsearch/list",
          "/api/prodcatalog/catalog/list",
          "/api/friendboard/list",
          "/api/sync_action/media",
          "/api/banner/v1/info",
          "/api/message/upload/photo",
          "/api/group/zcloud-upload/photo",
        ],
      });
      for (const [k, v] of Object.entries(serviceMap)) {
        assert.equal(rs.bases[k], v[0].replace(/\/$/, ""), `mismatch for key ${k}`);
      }
      assert.equal(rs.endpoints["/api/e2ee/pc/message/sms"].domain, "ChatE2ee");
      assert.equal(rs.endpoints["/api/e2ee/pc/message/sms"].qos_cmd, 16000);
      assert.equal(rs.endpoints["/api/e2ee/pc/message/sms"].url, "https://e2e-chat.zalo.me/api/e2ee/pc/message/sms");
      assert.equal(rs.endpoints["/api/e2ee/pc/t/message/seen"].domain, "ChatE2ee");
      assert.equal(rs.endpoints["/api/e2ee/pc/group/sms"].domain, "GroupE2ee");
      assert.equal(rs.endpoints["/api/e2ee/pc/t/group/delivered"].domain, "GroupE2ee");
      assert.equal(rs.endpoints["/api/message/sticker"].domain, "Chat");
      assert.equal(rs.endpoints["/api/preloadconvers/get-last-seen"].domain, "Chat");
      assert.equal(rs.endpoints["/api/autoreply/list"].domain, "AutoReply");
      assert.equal(rs.endpoints["/api/recentsearch/list"].domain, "RecentSearch");
      assert.equal(rs.endpoints["/api/prodcatalog/catalog/list"].domain, "Catalog");
      assert.equal(rs.endpoints["/api/friendboard/list"].domain, "FriendBoard");
      assert.equal(rs.endpoints["/api/sync_action/media"].domain, "SyncAction");
      assert.equal(rs.endpoints["/api/banner/v1/info"].domain, "Banner");
      assert.equal(rs.endpoints["/api/message/upload/photo"].domain, "UpFile");
      assert.equal(rs.endpoints["/api/group/zcloud-upload/photo"].domain, "ZCloudUpFile");
    });

    await check("Zalo PC DB v0 BasicEncryption (repeating UTF-16 charCode XOR)", async () => {
      const key = "9876543210abcdef";
      const val = { content: "Tin nhắn tiếng Việt 🇻🇳🚀", from: "u_1001" };
      const jsonStr = JSON.stringify(val);
      const jsEnc = jsBasicXor(jsonStr, key);

      const rs = await rust.call({
        op: "db_basic",
        key,
        plaintext: jsonStr,
        ciphertext: jsEnc,
        value: val,
        ciphertext_value: jsEnc,
      });
      assert.equal(rs.encrypted, jsEnc);
      assert.equal(rs.decrypted, jsonStr);
      assert.deepEqual(rs.decrypted_value, val);
      assert.equal(jsBasicXor(rs.encrypted, key), jsonStr);
    });

    await check("Zalo PC DB v1 AESCBCEncryption (WebCrypto PBKDF2-SHA256 1000-iter AES-256-CBC)", async () => {
      const secretKey = "zalo-uin-secret-261112";
      const pt = JSON.stringify({ content: "Encrypted via WebCrypto v1 ❤️", ts: 1733635200 });
      const js = await jsDbV1WebCryptoEncrypt(secretKey, pt);

      const rs = await rust.call({
        op: "db_v1_webcrypto",
        key: secretKey,
        plaintext: pt,
        ciphertext: js.ciphertextB64,
      });
      assert.equal(rs.derived_key_hex, js.derivedKeyHex);
      assert.equal(rs.encrypted, js.ciphertextB64);
      assert.equal(rs.decrypted, pt);
      assert.equal(rs.auto_decrypted, pt);
    });

    await check("Zalo PC DB v1 AESCBCEncryption (REAL decompiled utility-process-sqlite.js NFKh CryptoJS 38-round sync)", async () => {
      const CryptoJS = loadDecompiledCryptoJS();
      const saltWA = CryptoJS.lib.WordArray.create(ZALO_DB_P);

      for (const [secretKey, pt] of [
        ["test-secret-key", "\"Xin chào Zalo 26.11.12!\""],
        ["uin_84901234567", JSON.stringify({ text: "Exact 16B & multi-block test for CryptoJS 38 rounds! 🚀", ok: true })],
        ["k", "0123456789abcdef"],
      ]) {
        const keyWA = CryptoJS.PBKDF2(secretKey, saltWA, {
          keySize: 32,
          hasher: CryptoJS.algo.SHA1,
          iterations: 1,
        });
        const jsKeyHex = keyWA.toString(CryptoJS.enc.Hex);
        const jsCt = CryptoJS.AES.encrypt(pt, keyWA, {
          iv: saltWA,
          mode: CryptoJS.mode.CBC,
        }).ciphertext.toString(CryptoJS.enc.Base64);

        const rs = await rust.call({
          op: "db_v1_sync_compat",
          key: secretKey,
          plaintext: pt,
          ciphertext: jsCt,
        });
        assert.equal(rs.derived_key_hex, jsKeyHex);
        assert.equal(rs.encrypted, jsCt);
        assert.equal(rs.decrypted, pt);
        assert.equal(rs.auto_decrypted, pt);

        const jsDec = CryptoJS.AES.decrypt(rs.encrypted, keyWA, {
          iv: saltWA,
          mode: CryptoJS.mode.CBC,
        }).toString(CryptoJS.enc.Utf8);
        assert.equal(jsDec, pt);
      }
    });

    await check("Zalo PC SecureLocalStorage (igA5 z_ecrp_ UTF-16 XOR)", async () => {
      const dkey = "dkey_UIN_261112";
      const pt = "citv_payload_Tiếng_Việt";
      const jsStored = "z_ecrp_" + jsBasicXor(pt, dkey);

      const rs = await rust.call({
        op: "secure_ls",
        dkey,
        plaintext: pt,
        stored: jsStored,
      });
      assert.equal(rs.encrypted, jsStored);
      assert.equal(rs.decrypted, pt);
      assert.equal(rs.is_encrypted, true);
    });

    await check("All 28+ E2EE/offline WS commands & PC client constants parity", async () => {
      const rs = await rust.call({ op: "constants_check" });
      const expectedCmds = {
        PULL_MSG_1_1: 510,
        PULL_MSG_GROUP: 511,
        RECEIVE_GROUP_OFFLINE: 514,
        SESSION_OFFLINE: 516,
        SESSION_OFFLINE_WEB: 517,
        OFFLINE_ACK_ONE_ONE: 518,
        OFFLINE_ACK_GROUP: 519,
        CLEAR_UNREADS_GROUP: 524,
        PUSH_MISS_E2EE: 535,
        E2EE_SUBMIT_BUNDLE: 540,
        E2EE_GET_BUNDLE: 541,
        E2EE_SUBMIT_PREKEYS: 542,
        E2EE_INIT_SESSION: 543,
        E2EE_ACK_INIT_SESSION: 544,
        E2EE_DONE_PROCESS_SESSION: 545,
        E2EE_ACK_GROUP_SESSIONS_STALE: 546,
        E2EE_DELETE_KEY: 547,
        E2EE_NOTIFY_DELETE_KEY: 548,
        E2EE_REQUEST_PREKEYS: 549,
        E2EE_SUBDEVICE_UNSUPPORT: 550,
        E2EE_RECEIVE_ONEONE: 551,
        E2EE_RECEIVE_GROUP: 552,
        E2EE_DELIVER_SEEN_ONEONE: 553,
        E2EE_DELIVER_SEEN_GROUP: 554,
        E2EE_DELETE_QUEUE_ACK_ONEONE: 557,
        E2EE_DELETE_QUEUE_ACK_GROUP: 558,
        E2EE_ACK_PROCESS_INIT_GROUP_FAILED: 559,
        E2EE_CHECK_COMPATIBLE: 560,
        E2EE_INIT_SESSION_GROUP: 561,
        E2EE_CHECK_COMPATIBLE_GROUP: 562,
        E2EE_GET_LIST_USER_E2EE: 563,
        E2EE_GET_KEY_ID: 564,
        E2EE_DISABLE: 580,
        E2EE_ENABLE: 581,
        E2EE_DOWNGRADE_GROUP: 582,
      };
      assert.deepEqual(rs.signal_cmd, expectedCmds);
      assert.deepEqual(rs.client_type, {
        OS_CODE_MACOS: 6,
        OS_CODE_WINDOWS: 7,
        OS_CODE_LINUX: 8,
        PC_USER_AGENT: "ZaloPC-linux-25v697",
        ERR_KICKOUT: 600,
      });
    });

    console.log(`\nALL ${passed} Node.js <-> Rust protocol interop checks PASSED (0 failed).`);
  } finally {
    rust.close();
  }
}

main().catch((err) => {
  console.error("\nINTEROP FAILURE:", err);
  process.exit(1);
});
