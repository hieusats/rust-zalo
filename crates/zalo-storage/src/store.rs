//! High-performance 89-table SQLite storage engine with Zalo PC 26.11.12 PRAGMAs,
//! AES-256-CBC field encryption & Zalo PC cipher interop, Vietnamese FTS5 search,
//! full E2EE & feature CRUD persistence, and in-memory LRU resource cache.

use anyhow::{Context, Result};
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use zalo_protocol::constants::msg_type;
use zalo_protocol::models::*;

use crate::cipher::StorageCipher;
use crate::schema::{run_migrations, PRAGMAS_SQL, SCHEMA_SQL};
use crate::vietnamese::{
    compute_highlight_ranges, fold_vietnamese, make_centered_snippet, split_camel_case,
    to_fts5_phrase_query, to_fts5_query, vietnamese_sort_key,
};

/// Granular flag updates for `conversation` (only `Some(...)` fields are modified).
#[derive(Debug, Clone, Default)]
pub struct ConversationFlagsUpdate {
    pub pinned: Option<bool>,
    pub muted: Option<bool>,
    pub archived: Option<bool>,
    pub hidden: Option<bool>,
    pub is_other_tab: Option<bool>,
    pub unread_marked: Option<bool>,
    pub e2ee_enabled: Option<bool>,
    pub label_id: Option<Option<i32>>,
    pub label_ids: Option<Vec<i32>>,
    pub pinned_msg_id: Option<Option<String>>,
    pub pinned_msg_ids: Option<Vec<String>>,
    pub auto_delete_ttl_secs: Option<i64>,
}

/// Filter parameters for rich FTS5 message search.
#[derive(Debug, Clone, Default)]
pub struct SearchFilter {
    pub conv_id: Option<String>,
    pub from_uid: Option<String>,
    pub msg_types: Vec<i32>,
    pub time_from: Option<i64>,
    pub time_to: Option<i64>,
    pub phrase_prefix: bool,
}

/// Persisted E2EE identity + registration record (`e2ee_identity` + `e2ee_registration`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredE2eeIdentity {
    pub user_id: String,
    pub identity_id: String,
    pub registration_id: u32,
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

/// Persisted one-time prekey record (`e2ee_prekey`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredE2eePreKey {
    pub prekey_id: u32,
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

/// Persisted signed prekey record (`e2ee_signed_prekey`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredE2eeSignedPreKey {
    pub signed_prekey_id: u32,
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Stored image entry (`image` table).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredImageItem {
    pub media_id: String,
    pub conv_id: String,
    pub url: String,
    pub local_path: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub send_dttm: i64,
}

/// Stored file attachment entry (`file` table).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredFileItem {
    pub media_id: String,
    pub conv_id: String,
    pub cli_msg_id: String,
    pub from_uid: String,
    pub name: String,
    pub msg_type: i32,
    pub url: Option<String>,
    pub mime_type: String,
    pub send_dttm: i64,
    pub local_path: Option<String>,
    pub size_bytes: u64,
}

/// Stored shared link entry (`link` + `link_history`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredLinkItem {
    pub url: String,
    pub conv_id: String,
    pub title: String,
    pub description: String,
    pub thumb_url: String,
    pub timestamp_ms: i64,
}

/// Aggregated media, files, and links shared inside a conversation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvMediaFilesLinks {
    pub media: Vec<StoredImageItem>,
    pub files: Vec<StoredFileItem>,
    pub links: Vec<StoredLinkItem>,
}

/// ZCloud / Cloud of My Own item (`zcloud` + `zcloud_upload`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZCloudItem {
    pub id: String,
    pub title: String,
    pub item_type: String,
    pub local_path: Option<String>,
    pub url: Option<String>,
    pub size_bytes: u64,
    pub status: i32,
    pub created_ms: i64,
}

/// Conversation delivery/seen receipt bookmark (`ConvMsgStatus`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvMsgReceipt {
    pub conv_id: String,
    pub last_delivered_id: Option<String>,
    pub last_seen_id: Option<String>,
    pub data: Option<String>,
}

/// Sync gap record (`missing_message_range`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingMessageRange {
    pub id: i64,
    pub conv_id: String,
    pub from_id: String,
    pub to_id: String,
}

/// Per-conversation AI translation preference (`ai_translation_settings`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiTranslationSettings {
    pub conv_id: String,
    pub target_lang: String,
    pub auto_translate: bool,
}

type RawMessageRow = (
    String,
    String,
    String,
    String,
    String,
    i32,
    String,
    i64,
    i32,
    bool,
    bool,
    bool,
    i32,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
    Option<String>,
);

pub struct ZaloStorage {
    conn: Mutex<Connection>,
    cipher: RwLock<StorageCipher>,
    res_cache: Mutex<LruCache<String, Vec<u8>>>,
    db_path: PathBuf,
    fts_recreated_on_open: AtomicBool,
    data_rev: AtomicU64,
    has_ttl_msgs: AtomicBool,
}

impl ZaloStorage {
    /// Open or initialize the SQLite database with Zalo PC 26.11.12 + Linux performance tuning.
    pub fn open(path: impl AsRef<Path>, encryption_seed: &str) -> Result<Self> {
        let db_path = path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).ok();
            }
        }
        let conn = Connection::open(&db_path).context("open sqlite database")?;
        let fts_recreated = Self::configure_and_init(&conn)?;
        let has_ttl = Self::query_has_ttl(&conn).unwrap_or(false);
        let store = Self {
            conn: Mutex::new(conn),
            cipher: RwLock::new(StorageCipher::new(encryption_seed)),
            res_cache: Mutex::new(LruCache::new(NonZeroUsize::new(512).unwrap())),
            db_path,
            fts_recreated_on_open: AtomicBool::new(fts_recreated),
            data_rev: AtomicU64::new(1),
            has_ttl_msgs: AtomicBool::new(has_ttl),
        };
        if fts_recreated {
            store.rebuild_fts_index()?;
        }
        Ok(store)
    }

    pub fn open_in_memory(encryption_seed: &str) -> Result<Self> {
        let conn = Connection::open_in_memory().context("open in-memory sqlite")?;
        let fts_recreated = Self::configure_and_init(&conn)?;
        let has_ttl = Self::query_has_ttl(&conn).unwrap_or(false);
        let store = Self {
            conn: Mutex::new(conn),
            cipher: RwLock::new(StorageCipher::new(encryption_seed)),
            res_cache: Mutex::new(LruCache::new(NonZeroUsize::new(256).unwrap())),
            db_path: PathBuf::from(":memory:"),
            fts_recreated_on_open: AtomicBool::new(fts_recreated),
            data_rev: AtomicU64::new(1),
            has_ttl_msgs: AtomicBool::new(has_ttl),
        };
        if fts_recreated {
            store.rebuild_fts_index()?;
        }
        Ok(store)
    }

    /// Monotonically increasing write-revision counter bumped on every data mutation
    /// (messages, pins, polls, friends, groups, conversations, media, labels, clear_user_data).
    pub fn data_rev(&self) -> u64 {
        self.data_rev.load(Ordering::Acquire)
    }

    #[inline]
    fn bump_data_rev(&self) {
        self.data_rev.fetch_add(1, Ordering::AcqRel);
    }

    /// Cheap lock-free check indicating whether any ephemeral TTL messages exist in SQLite.
    pub fn has_ttl_messages(&self) -> bool {
        self.has_ttl_msgs.load(Ordering::Acquire)
    }

    fn query_has_ttl(conn: &Connection) -> Result<bool> {
        let exists: i64 = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM TTLItem LIMIT 1) OR EXISTS(SELECT 1 FROM ttlmsg LIMIT 1)",
            [],
            |r| r.get(0),
        )?;
        Ok(exists != 0)
    }

    fn configure_and_init(conn: &Connection) -> Result<bool> {
        conn.execute_batch(PRAGMAS_SQL)
            .context("apply sqlite performance pragmas")?;
        conn.execute_batch(SCHEMA_SQL)
            .context("apply 89-table Zalo SQLite schema")?;
        let fts_recreated = run_migrations(conn).context("run schema migrations")?;
        Ok(fts_recreated)
    }

    /// Rebuild `message_fts` from existing non-recalled rows (used when migrating older DBs).
    pub fn rebuild_fts_index(&self) -> Result<usize> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM message_fts", [])?;
        let rows: Vec<(String, String, i32, String, String, String, Option<String>, i64)> = {
            let mut stmt = tx.prepare(
                "SELECT msgId, COALESCE(toUid,''), msgType, COALESCE(fromUid,''),
                        COALESCE(dName,''), COALESCE(message,''), properties, localDttm
                 FROM message
                 WHERE isRecalled = 0 AND msgType NOT IN (?1, ?2)",
            )?;
            let mapped = stmt.query_map(params![msg_type::UNDO, msg_type::DELETE], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })?;
            mapped.collect::<rusqlite::Result<Vec<_>>>()?
        };

        let mut indexed = 0usize;
        {
            let cipher = self.cipher.read();
            let mut ins = tx.prepare_cached(
                "INSERT INTO message_fts(msgId, convId, msgType, fromUid, senderFolded, contentFolded, extraFolded, timestampMs)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for (msg_id, conv_id, mtype, from_uid, dname, enc_msg, props_s, ts) in rows {
                let content = cipher.decrypt_field(&enc_msg).unwrap_or(enc_msg);
                let extra_text = extract_extra_text_from_props(&content, props_s.as_deref());
                let sender_folded = fold_vietnamese(&dname);
                let content_folded = fold_vietnamese(&content);
                let extra_folded = fold_vietnamese(&extra_text);
                if !content_folded.is_empty() || !extra_folded.is_empty() {
                    ins.execute(params![
                        msg_id,
                        conv_id,
                        mtype,
                        from_uid,
                        sender_folded,
                        content_folded,
                        extra_folded,
                        ts
                    ])?;
                    indexed += 1;
                }
            }
        }
        tx.commit()?;
        Ok(indexed)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn rekey_cipher(&self, secret: &str) {
        self.cipher.write().rekey(secret);
        if !secret.trim().is_empty() && self.fts_recreated_on_open.swap(false, Ordering::AcqRel) {
            let _ = self.rebuild_fts_index();
        }
    }

    pub fn encrypt_field(&self, plaintext: &str) -> Result<String> {
        self.cipher.read().encrypt_field(plaintext)
    }

    pub fn decrypt_field(&self, stored: &str) -> Result<String> {
        self.cipher.read().decrypt_field(stored)
    }

    /// Decrypt a Zalo PC v0 (`BasicEncryption` repeating UTF-16 XOR) DB value.
    pub fn decrypt_zalo_pc_v0(&self, stored: &str) -> Result<String> {
        self.cipher.read().decrypt_zalo_pc_v0(stored)
    }

    /// Decrypt a Zalo PC v1 (`AESCBCEncryption` WebCrypto or CryptoJS sync) DB value.
    pub fn decrypt_zalo_pc_v1(&self, stored: &str) -> Result<String> {
        self.cipher.read().decrypt_zalo_pc_v1(stored)
    }

    /// Decrypt a Zalo PC `SecureLocalStorage` (`z_ecrp_`) value.
    pub fn decrypt_zalo_pc_secure_ls(&self, stored: &str) -> Result<String> {
        self.cipher.read().decrypt_zalo_pc_secure_ls(stored)
    }

    /// Count all user tables created in SQLite (excluding sqlite_* and FTS shadow tables).
    pub fn count_tables(&self) -> Result<usize> {
        let conn = self.conn.lock();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'message_fts%'",
            [],
            |r| r.get(0),
        )?;
        Ok(count as usize)
    }

    // ---- Meta & Encrypted Secrets / Session ----

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock();
        let val = conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?;
        Ok(val)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn set_base_secret(&self, key: &str, plaintext: &str) -> Result<()> {
        let enc = self.cipher.read().encrypt_base_field(plaintext)?;
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT INTO "async-store"(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value"#,
            params![key, enc],
        )?;
        Ok(())
    }

    pub fn set_secret(&self, key: &str, plaintext: &str) -> Result<()> {
        let enc = self.cipher.read().encrypt_field(plaintext)?;
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT INTO "async-store"(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value"#,
            params![key, enc],
        )?;
        Ok(())
    }

    pub fn get_secret(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .query_row(
                r#"SELECT value FROM "async-store" WHERE key = ?1"#,
                [key],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(self.cipher.read().decrypt_field(&s)?)),
            None => Ok(None),
        }
    }

    pub fn save_session(&self, session: &LoginSession) -> Result<()> {
        let json = serde_json::to_string(session)?;
        self.set_base_secret("login_session_v1", &json)
    }

    pub fn load_session(&self) -> Result<Option<LoginSession>> {
        match self.get_secret("login_session_v1")? {
            Some(s) => Ok(serde_json::from_str(&s).ok()),
            None => Ok(None),
        }
    }

    pub fn clear_session(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            r#"DELETE FROM "async-store" WHERE key = 'login_session_v1'"#,
            [],
        )?;
        Ok(())
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<()> {
        let json = serde_json::to_string(settings)?;
        self.set_meta("app_settings_v1", &json)
    }

    pub fn load_settings(&self) -> Result<AppSettings> {
        match self.get_meta("app_settings_v1")? {
            Some(s) => Ok(serde_json::from_str(&s).unwrap_or_default()),
            None => Ok(AppSettings::default()),
        }
    }

    /// Clean account reset for logout: wipes all account/chat/E2EE/cache tables while
    /// preserving `meta` (`app_settings_v1`, theme, language, preferences).
    pub fn clear_user_data(&self) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let tables_to_clear = [
            "\"async-store\"",
            "\"info-cache\"",
            "\"retry-cache\"",
            "\"db-stchecksum\"",
            "conversation",
            "message",
            "message_fts",
            "ConvMsgStatus",
            "MsgInfo",
            "MsgUrgency",
            "Quotes",
            "ThreadHis",
            "ThreadMsg",
            "preview_message",
            "missing_message_range",
            "TTLItem",
            "ttlmsg",
            "unread_conv",
            "unreadInfo",
            "unread_react",
            "star_message",
            "mention",
            "reaction",
            "friend",
            "friends_info",
            "\"friend-blocked\"",
            "alias",
            "global_noiseid",
            "avatar",
            "ava_history",
            "\"group\"",
            "group_info",
            "group_topics",
            "topic_v2",
            "board_suggest",
            "reminder_extra",
            "label",
            "poll",
            "todo",
            "quick_message",
            "link",
            "link_history",
            "file",
            "image",
            "utils_media",
            "uploaded_file_thumb",
            "SyncDownload",
            "download_retry",
            "cloud_segment",
            "zcloud",
            "zcloud_upload",
            "res",
            "ref",
            "temp_blob",
            "sticker",
            "\"sticker-usage\"",
            "e2ee_identity",
            "e2ee_prekey",
            "e2ee_signed_prekey",
            "e2ee_session",
            "e2ee_group",
            "e2ee_meta",
            "e2ee_metadata",
            "e2ee_deciphered",
            "e2ee_hash",
            "e2ee_registration",
            "device_list",
            "trust_identity",
            "enclave_keyring",
            "enclave_root",
            "idx_queue",
            "stidx",
            "stcont",
            "stkw",
            "ai_translation_consent",
            "ai_translation_settings",
            "notifications",
            "refresh_token",
        ];
        for tbl in tables_to_clear {
            tx.execute(&format!("DELETE FROM {tbl}"), [])?;
        }
        tx.execute(
            "DELETE FROM meta WHERE key IN ('session_send2me_id', 'recent_emojis_v1')",
            [],
        )?;
        tx.commit()?;
        self.res_cache.lock().clear();
        self.cipher.write().reset_to_base();
        self.fts_recreated_on_open.store(false, Ordering::Release);
        self.has_ttl_msgs.store(false, Ordering::Release);
        self.bump_data_rev();
        Ok(())
    }

    // ---- Conversations ----

    pub fn upsert_conversation(&self, c: &Conversation) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let search_key = fold_vietnamese(&c.title);
        tx.execute(
            "INSERT INTO conversation(
                userId, title, avatarUrl, isGroup, isCloud, infoCheckSearch,
                lastPreview, lastSender, lastTimeMs, pinned, muted, archived,
                e2eeEnabled, label, pinnedMsgId, draftText, autoDeleteTtl
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
             ON CONFLICT(userId) DO UPDATE SET
                title=excluded.title, avatarUrl=excluded.avatarUrl,
                isGroup=excluded.isGroup, isCloud=excluded.isCloud,
                infoCheckSearch=excluded.infoCheckSearch,
                lastPreview=excluded.lastPreview, lastSender=excluded.lastSender,
                lastTimeMs=excluded.lastTimeMs, pinned=excluded.pinned,
                muted=excluded.muted, archived=excluded.archived,
                e2eeEnabled=excluded.e2eeEnabled, label=excluded.label,
                pinnedMsgId=excluded.pinnedMsgId, draftText=excluded.draftText,
                autoDeleteTtl=excluded.autoDeleteTtl",
            params![
                c.id,
                c.title,
                c.avatar_url,
                c.is_group as i32,
                c.is_cloud as i32,
                search_key,
                c.last_message_preview,
                c.last_message_sender,
                c.last_message_time_ms,
                c.pinned as i32,
                c.muted as i32,
                c.archived as i32,
                c.e2ee_enabled as i32,
                c.label_id,
                c.pinned_msg_id,
                c.draft_text,
                c.auto_delete_ttl_secs,
            ],
        )?;
        tx.execute(
            "INSERT INTO unread_conv(userId, count) VALUES (?1, ?2) ON CONFLICT(userId) DO UPDATE SET count = excluded.count",
            params![c.id, c.unread_count as i64],
        )?;
        tx.commit()?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn list_conversations(&self) -> Result<Vec<Conversation>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT c.userId, c.title, c.avatarUrl, c.isGroup, c.isCloud,
                    c.lastPreview, c.lastSender, c.lastTimeMs, c.pinned, c.muted,
                    c.archived, c.e2eeEnabled, c.label, c.pinnedMsgId, c.draftText,
                    c.autoDeleteTtl, COALESCE(u.count, 0),
                    CASE WHEN c.isGroup = 0 AND c.isCloud = 0 THEN COALESCE(f.isOnline, 0) ELSE 0 END
             FROM conversation c
             LEFT JOIN unread_conv u ON c.userId = u.userId
             LEFT JOIN friend f ON f.userId = c.userId
             ORDER BY c.pinned DESC, c.lastTimeMs DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Conversation {
                id: r.get(0)?,
                title: r.get(1)?,
                avatar_url: r.get(2)?,
                is_group: r.get::<_, i32>(3)? != 0,
                is_cloud: r.get::<_, i32>(4)? != 0,
                is_online: r.get::<_, i32>(17)? != 0,
                last_message_preview: r.get(5)?,
                last_message_sender: r.get(6)?,
                last_message_time_ms: r.get(7)?,
                pinned: r.get::<_, i32>(8)? != 0,
                muted: r.get::<_, i32>(9)? != 0,
                archived: r.get::<_, i32>(10)? != 0,
                e2ee_enabled: r.get::<_, i32>(11)? != 0,
                label_id: r.get(12)?,
                pinned_msg_id: r.get(13)?,
                draft_text: r.get(14)?,
                auto_delete_ttl_secs: r.get(15)?,
                unread_count: r.get::<_, i64>(16)? as u32,
                typing_users: vec![],
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn update_conversation_draft(&self, conv_id: &str, draft_text: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE conversation SET draftText = ?1 WHERE userId = ?2",
            params![draft_text, conv_id],
        )?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn set_conversation_flags(
        &self,
        conv_id: &str,
        flags: &ConversationFlagsUpdate,
    ) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        if let Some(v) = flags.pinned {
            tx.execute(
                "UPDATE conversation SET pinned = ?1 WHERE userId = ?2",
                params![v as i32, conv_id],
            )?;
        }
        if let Some(v) = flags.muted {
            tx.execute(
                "UPDATE conversation SET muted = ?1 WHERE userId = ?2",
                params![v as i32, conv_id],
            )?;
        }
        if let Some(v) = flags.archived {
            tx.execute(
                "UPDATE conversation SET archived = ?1 WHERE userId = ?2",
                params![v as i32, conv_id],
            )?;
        }
        if let Some(v) = flags.hidden {
            tx.execute(
                "UPDATE conversation SET hidden = ?1 WHERE userId = ?2",
                params![v as i32, conv_id],
            )?;
        }
        if let Some(v) = flags.is_other_tab {
            tx.execute(
                "UPDATE conversation SET isOtherTab = ?1 WHERE userId = ?2",
                params![v as i32, conv_id],
            )?;
        }
        if let Some(v) = flags.unread_marked {
            tx.execute(
                "UPDATE conversation SET unreadMarked = ?1 WHERE userId = ?2",
                params![v as i32, conv_id],
            )?;
        }
        if let Some(v) = flags.e2ee_enabled {
            tx.execute(
                "UPDATE conversation SET e2eeEnabled = ?1 WHERE userId = ?2",
                params![v as i32, conv_id],
            )?;
        }
        if let Some(label_id) = flags.label_id {
            tx.execute(
                "UPDATE conversation SET label = ?1 WHERE userId = ?2",
                params![label_id, conv_id],
            )?;
        }
        if let Some(ref label_ids) = flags.label_ids {
            let json = serde_json::to_string(label_ids)?;
            tx.execute(
                "UPDATE conversation SET labelIds = ?1 WHERE userId = ?2",
                params![json, conv_id],
            )?;
        }
        if let Some(ref pinned_msg_id) = flags.pinned_msg_id {
            tx.execute(
                "UPDATE conversation SET pinnedMsgId = ?1 WHERE userId = ?2",
                params![pinned_msg_id.as_deref(), conv_id],
            )?;
        }
        if let Some(ref pinned_msg_ids) = flags.pinned_msg_ids {
            let json = serde_json::to_string(pinned_msg_ids)?;
            tx.execute(
                "UPDATE conversation SET pinnedMsgIds = ?1 WHERE userId = ?2",
                params![json, conv_id],
            )?;
        }
        if let Some(ttl) = flags.auto_delete_ttl_secs {
            tx.execute(
                "UPDATE conversation SET autoDeleteTtl = ?1 WHERE userId = ?2",
                params![ttl, conv_id],
            )?;
        }
        tx.commit()?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn get_conversation_meta(&self, conv_id: &str) -> Result<ConversationMeta> {
        let conn = self.conn.lock();
        let row: Option<(i32, i32, Option<String>, Option<String>, i32)> = conn
            .query_row(
                "SELECT COALESCE(hidden, 0), COALESCE(isOtherTab, 0), pinnedMsgIds, labelIds, COALESCE(unreadMarked, 0)
                 FROM conversation WHERE userId = ?1",
                [conv_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        Ok(match row {
            Some((hidden, is_other_tab, pinned_ids_s, label_ids_s, unread_marked)) => {
                ConversationMeta {
                    hidden: hidden != 0,
                    is_other_tab: is_other_tab != 0,
                    pinned_msg_ids: pinned_ids_s
                        .and_then(|s| serde_json::from_str(&s).ok())
                        .unwrap_or_default(),
                    label_ids: label_ids_s
                        .and_then(|s| serde_json::from_str(&s).ok())
                        .unwrap_or_default(),
                    unread_marked: unread_marked != 0,
                }
            }
            None => ConversationMeta::default(),
        })
    }

    pub fn save_conversation_meta(&self, conv_id: &str, meta: &ConversationMeta) -> Result<()> {
        let pinned_json = serde_json::to_string(&meta.pinned_msg_ids)?;
        let labels_json = serde_json::to_string(&meta.label_ids)?;
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE conversation
             SET hidden = ?1, isOtherTab = ?2, pinnedMsgIds = ?3, labelIds = ?4, unreadMarked = ?5
             WHERE userId = ?6",
            params![
                meta.hidden as i32,
                meta.is_other_tab as i32,
                pinned_json,
                labels_json,
                meta.unread_marked as i32,
                conv_id,
            ],
        )?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn delete_conversation(&self, conv_id: &str) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM reaction WHERE msgId IN (SELECT msgId FROM message WHERE toUid = ?1)",
            [conv_id],
        )?;
        tx.execute(
            "DELETE FROM star_message WHERE convId = ?1 OR msgId IN (SELECT msgId FROM message WHERE toUid = ?1)",
            [conv_id],
        )?;
        tx.execute(
            "DELETE FROM Quotes WHERE convId = ?1 OR msgId IN (SELECT msgId FROM message WHERE toUid = ?1)",
            [conv_id],
        )?;
        tx.execute(
            "DELETE FROM mention WHERE msgId IN (SELECT msgId FROM message WHERE toUid = ?1)",
            [conv_id],
        )?;
        tx.execute(
            "DELETE FROM unread_react WHERE msgId IN (SELECT msgId FROM message WHERE toUid = ?1)",
            [conv_id],
        )?;
        tx.execute("DELETE FROM MsgInfo WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM MsgUrgency WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM TTLItem WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM ttlmsg WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM ConvMsgStatus WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM preview_message WHERE convId = ?1", [conv_id])?;
        tx.execute(
            "DELETE FROM missing_message_range WHERE convId = ?1",
            [conv_id],
        )?;
        tx.execute("DELETE FROM unreadInfo WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM file WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM image WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM link_history WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM poll WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM group_topics WHERE groupId = ?1", [conv_id])?;
        tx.execute("DELETE FROM topic_v2 WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM reminder_extra WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM message_fts WHERE convId = ?1", [conv_id])?;
        tx.execute("DELETE FROM message WHERE toUid = ?1", [conv_id])?;
        tx.execute("DELETE FROM unread_conv WHERE userId = ?1", [conv_id])?;
        tx.execute("DELETE FROM conversation WHERE userId = ?1", [conv_id])?;
        let remaining_ttl = if self.has_ttl_msgs.load(Ordering::Acquire) {
            Some(Self::query_has_ttl(&tx)?)
        } else {
            None
        };
        tx.commit()?;
        if let Some(has_ttl) = remaining_ttl {
            self.has_ttl_msgs.store(has_ttl, Ordering::Release);
        }
        self.bump_data_rev();
        Ok(())
    }

    pub fn upsert_message(&self, m: &Message) -> Result<()> {
        self.upsert_messages_batch(std::slice::from_ref(m))
    }

    /// High-throughput transactional batch upsert sustaining full relational integrity
    /// across `message`, `message_fts`, `reaction`, `star_message`, `Quotes`, `mention`,
    /// `file`, `image`, `link`/`link_history`, `poll`, and `TTLItem`/`ttlmsg`.
    pub fn upsert_messages_batch(&self, msgs: &[Message]) -> Result<()> {
        if msgs.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let cipher = self.cipher.read();
        let tx = conn.transaction()?;
        let mut inserted_ttl = false;
        {
            let mut stmt_msg = tx.prepare_cached(
                "INSERT INTO message(
                    msgId, cliMsgId, toUid, msgType, sendDttm, message, status,
                    mentions, quote, fromUid, dName, localDttm, ttl, e2eeStatus,
                    isOutgoing, isRecalled, isPinned, properties, localPath
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)
                 ON CONFLICT(msgId) DO UPDATE SET
                    cliMsgId=excluded.cliMsgId,
                    msgType=excluded.msgType,
                    sendDttm=excluded.sendDttm,
                    message=excluded.message,
                    status=excluded.status,
                    mentions=excluded.mentions,
                    quote=excluded.quote,
                    dName=excluded.dName,
                    localDttm=excluded.localDttm,
                    ttl=excluded.ttl,
                    e2eeStatus=excluded.e2eeStatus,
                    isOutgoing=excluded.isOutgoing,
                    isRecalled=excluded.isRecalled,
                    isPinned=excluded.isPinned,
                    properties=excluded.properties,
                    localPath=excluded.localPath",
            )?;
            let mut stmt_fts_del = tx.prepare_cached("DELETE FROM message_fts WHERE msgId = ?1")?;
            let mut stmt_fts_ins = tx.prepare_cached(
                "INSERT INTO message_fts(msgId, convId, msgType, fromUid, senderFolded, contentFolded, extraFolded, timestampMs)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            )?;
            let mut stmt_react_del = tx.prepare_cached("DELETE FROM reaction WHERE msgId = ?1")?;
            let mut stmt_react_ins = tx.prepare_cached(
                "INSERT INTO reaction(msgId, userId, reaction, count) VALUES (?1,?2,?3,?4)
                 ON CONFLICT(msgId, userId, reaction) DO UPDATE SET count=excluded.count",
            )?;
            let mut stmt_star_ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO star_message(msgId, convId, starredAt) VALUES (?1,?2,?3)",
            )?;
            let mut stmt_star_del = tx.prepare_cached("DELETE FROM star_message WHERE msgId = ?1")?;
            let mut stmt_quote_ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO Quotes(msgId, convId, quoteData) VALUES (?1,?2,?3)",
            )?;
            let mut stmt_quote_del = tx.prepare_cached("DELETE FROM Quotes WHERE msgId = ?1")?;
            let mut stmt_mention_del = tx.prepare_cached("DELETE FROM mention WHERE msgId = ?1")?;
            let mut stmt_mention_ins = tx.prepare_cached(
                "INSERT OR IGNORE INTO mention(msgId, userId) VALUES (?1,?2)",
            )?;
            let mut stmt_file_ins = tx.prepare_cached(
                "INSERT INTO file(
                    mediaId, convId, cliMsgId, fromUid, content, type, src, extType,
                    sendDttm, ttl, modifiedTime, localPath, folderPath, thumbMetadata
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
                 ON CONFLICT(mediaId) DO UPDATE SET
                    convId=excluded.convId, cliMsgId=excluded.cliMsgId, fromUid=excluded.fromUid,
                    content=excluded.content, type=excluded.type, src=excluded.src,
                    extType=excluded.extType, sendDttm=excluded.sendDttm, ttl=excluded.ttl,
                    modifiedTime=excluded.modifiedTime, localPath=excluded.localPath,
                    thumbMetadata=excluded.thumbMetadata",
            )?;
            let mut stmt_img_ins = tx.prepare_cached(
                "INSERT INTO image(mediaId, convId, url, localPath, width, height, sendDttm)
                 VALUES (?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(mediaId) DO UPDATE SET
                    url=excluded.url, localPath=excluded.localPath,
                    width=excluded.width, height=excluded.height, sendDttm=excluded.sendDttm",
            )?;
            let mut stmt_link_ins = tx.prepare_cached(
                "INSERT INTO link(url, title, description, thumbUrl) VALUES (?1,?2,?3,?4)
                 ON CONFLICT(url) DO UPDATE SET
                    title=CASE WHEN excluded.title != '' THEN excluded.title ELSE link.title END,
                    description=CASE WHEN excluded.description != '' THEN excluded.description ELSE link.description END,
                    thumbUrl=CASE WHEN excluded.thumbUrl != '' THEN excluded.thumbUrl ELSE link.thumbUrl END",
            )?;
            let mut stmt_link_hist = tx.prepare_cached(
                "INSERT INTO link_history(url, convId, ts) VALUES (?1,?2,?3)
                 ON CONFLICT(url) DO UPDATE SET convId=excluded.convId, ts=excluded.ts",
            )?;
            let mut stmt_poll_ins = tx.prepare_cached(
                "INSERT INTO poll(id, convId, data) VALUES (?1,?2,?3)
                 ON CONFLICT(id) DO UPDATE SET convId=excluded.convId, data=excluded.data",
            )?;
            let mut stmt_ttl_item = tx.prepare_cached(
                "INSERT INTO TTLItem(id, convId, expireAt, data) VALUES (?1,?2,?3,?4)
                 ON CONFLICT(id) DO UPDATE SET convId=excluded.convId, expireAt=excluded.expireAt, data=excluded.data",
            )?;
            let mut stmt_ttl_msg = tx.prepare_cached(
                "INSERT INTO ttlmsg(msgId, convId, expireAt) VALUES (?1,?2,?3)
                 ON CONFLICT(msgId) DO UPDATE SET convId=excluded.convId, expireAt=excluded.expireAt",
            )?;

            for m in msgs {
                let enc_content = cipher.encrypt_field(&m.content)?;
                let quote_json = m
                    .quote
                    .as_ref()
                    .and_then(|q| serde_json::to_string(q).ok());
                let mentions_json = if m.mentions.is_empty() {
                    None
                } else {
                    serde_json::to_string(&m.mentions).ok()
                };
                let props = serde_json::json!({
                    "attachment": m.attachment,
                    "poll": m.poll,
                    "sticker_id": m.sticker_id,
                })
                .to_string();
                let enc_local_path = match m.attachment.as_ref().and_then(|a| a.local_path.as_deref())
                {
                    Some(lp) => Some(cipher.encrypt_field(lp)?),
                    None => None,
                };

                stmt_msg.execute(params![
                    m.msg_id,
                    m.cli_msg_id,
                    m.conv_id,
                    m.msg_type,
                    m.timestamp_ms.to_string(),
                    enc_content,
                    m.status,
                    mentions_json,
                    quote_json,
                    m.from_uid,
                    m.sender_name,
                    m.timestamp_ms,
                    m.ttl_secs,
                    m.e2ee_status,
                    m.is_outgoing as i32,
                    m.is_recalled as i32,
                    m.is_pinned as i32,
                    props,
                    enc_local_path,
                ])?;

                stmt_fts_del.execute([&m.msg_id])?;
                let is_deleted_or_recalled = m.is_recalled
                    || m.msg_type == msg_type::UNDO
                    || m.msg_type == msg_type::DELETE;
                if !is_deleted_or_recalled {
                    let sender_folded = fold_vietnamese(&m.sender_name);
                    let content_folded = fold_vietnamese(&m.content);
                    let extra_raw = build_message_extra_text(m);
                    let extra_folded = fold_vietnamese(&extra_raw);
                    if !content_folded.is_empty() || !extra_folded.is_empty() {
                        stmt_fts_ins.execute(params![
                            m.msg_id,
                            m.conv_id,
                            m.msg_type,
                            m.from_uid,
                            sender_folded,
                            content_folded,
                            extra_folded,
                            m.timestamp_ms,
                        ])?;
                    }
                }

                stmt_react_del.execute([&m.msg_id])?;
                for r in &m.reactions {
                    stmt_react_ins.execute(params![m.msg_id, r.user_id, r.icon, r.count])?;
                }

                if m.is_starred {
                    stmt_star_ins.execute(params![m.msg_id, m.conv_id, m.timestamp_ms])?;
                } else {
                    stmt_star_del.execute([&m.msg_id])?;
                }

                if let Some(ref qj) = quote_json {
                    stmt_quote_ins.execute(params![m.msg_id, m.conv_id, qj])?;
                } else {
                    stmt_quote_del.execute([&m.msg_id])?;
                }

                stmt_mention_del.execute([&m.msg_id])?;
                for ment in &m.mentions {
                    stmt_mention_ins.execute(params![m.msg_id, ment.uid])?;
                }

                if let Some(ref att) = m.attachment {
                    let media_id = if att.id.is_empty() {
                        m.msg_id.as_str()
                    } else {
                        att.id.as_str()
                    };
                    let att_meta = serde_json::to_string(att).ok();
                    stmt_file_ins.execute(params![
                        media_id,
                        m.conv_id,
                        m.cli_msg_id,
                        m.from_uid,
                        att.name,
                        m.msg_type,
                        att.url.as_deref().unwrap_or(""),
                        att.mime_type,
                        m.timestamp_ms,
                        m.ttl_secs,
                        m.timestamp_ms,
                        enc_local_path.as_deref(),
                        Option::<&str>::None,
                        att_meta,
                    ])?;
                    let is_image = att.mime_type.starts_with("image/")
                        || matches!(
                            m.msg_type,
                            msg_type::PHOTO
                                | msg_type::PHOTO_2
                                | msg_type::GIF
                                | msg_type::PHOTO_GROUP
                        );
                    if is_image {
                        stmt_img_ins.execute(params![
                            media_id,
                            m.conv_id,
                            att.url.as_deref().unwrap_or(""),
                            enc_local_path.as_deref(),
                            att.width.map(|v| v as i64),
                            att.height.map(|v| v as i64),
                            m.timestamp_ms,
                        ])?;
                    }
                }

                if let Some(ref poll) = m.poll {
                    let poll_json = serde_json::to_string(poll)?;
                    stmt_poll_ins.execute(params![poll.id, m.conv_id, poll_json])?;
                }

                if !is_deleted_or_recalled {
                    let urls = extract_urls(&m.content);
                    for url in urls {
                        let title = m
                            .attachment
                            .as_ref()
                            .filter(|a| a.url.as_deref() == Some(url.as_str()))
                            .map(|a| a.name.as_str())
                            .unwrap_or("");
                        let thumb = m
                            .attachment
                            .as_ref()
                            .and_then(|a| a.thumb_url.as_deref())
                            .unwrap_or("");
                        stmt_link_ins.execute(params![url, title, "", thumb])?;
                        stmt_link_hist.execute(params![url, m.conv_id, m.timestamp_ms])?;
                    }
                }

                if m.ttl_secs > 0 {
                    let expire_at = m
                        .timestamp_ms
                        .saturating_add(m.ttl_secs.saturating_mul(1000));
                    stmt_ttl_item.execute(params![
                        m.msg_id,
                        m.conv_id,
                        expire_at,
                        Option::<&str>::None
                    ])?;
                    stmt_ttl_msg.execute(params![m.msg_id, m.conv_id, expire_at])?;
                    inserted_ttl = true;
                }
            }
        }
        tx.commit()?;
        if inserted_ttl {
            self.has_ttl_msgs.store(true, Ordering::Release);
        }
        self.bump_data_rev();
        Ok(())
    }

    pub fn delete_message(&self, msg_id: &str) -> Result<()> {
        self.delete_messages_batch(&[msg_id.to_string()])
    }

    /// Delete messages and all associated rows from `message`, `message_fts`, `reaction`,
    /// `star_message`, `TTLItem`, `ttlmsg`, `Quotes`, `mention`, `MsgInfo`, `unread_react`,
    /// `file`, and `image`.
    pub fn delete_messages_batch(&self, msg_ids: &[String]) -> Result<()> {
        if msg_ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        {
            let mut del_msg = tx.prepare_cached("DELETE FROM message WHERE msgId = ?1")?;
            let mut del_fts = tx.prepare_cached("DELETE FROM message_fts WHERE msgId = ?1")?;
            let mut del_react = tx.prepare_cached("DELETE FROM reaction WHERE msgId = ?1")?;
            let mut del_star = tx.prepare_cached("DELETE FROM star_message WHERE msgId = ?1")?;
            let mut del_ttl_item = tx.prepare_cached("DELETE FROM TTLItem WHERE id = ?1")?;
            let mut del_ttl_msg = tx.prepare_cached("DELETE FROM ttlmsg WHERE msgId = ?1")?;
            let mut del_quotes = tx.prepare_cached("DELETE FROM Quotes WHERE msgId = ?1")?;
            let mut del_mention = tx.prepare_cached("DELETE FROM mention WHERE msgId = ?1")?;
            let mut del_info = tx.prepare_cached("DELETE FROM MsgInfo WHERE msgId = ?1")?;
            let mut del_unread_react =
                tx.prepare_cached("DELETE FROM unread_react WHERE msgId = ?1")?;
            let mut del_file = tx.prepare_cached("DELETE FROM file WHERE mediaId = ?1")?;
            let mut del_image = tx.prepare_cached("DELETE FROM image WHERE mediaId = ?1")?;

            for mid in msg_ids {
                del_msg.execute([mid])?;
                del_fts.execute([mid])?;
                del_react.execute([mid])?;
                del_star.execute([mid])?;
                del_ttl_item.execute([mid])?;
                del_ttl_msg.execute([mid])?;
                del_quotes.execute([mid])?;
                del_mention.execute([mid])?;
                del_info.execute([mid])?;
                del_unread_react.execute([mid])?;
                del_file.execute([mid])?;
                del_image.execute([mid])?;
            }
        }
        let remaining_ttl = if self.has_ttl_msgs.load(Ordering::Acquire) {
            Some(Self::query_has_ttl(&tx)?)
        } else {
            None
        };
        tx.commit()?;
        if let Some(has_ttl) = remaining_ttl {
            self.has_ttl_msgs.store(has_ttl, Ordering::Release);
        }
        self.bump_data_rev();
        Ok(())
    }

    /// Keyset pagination with composite `(localDttm, msgId)` tie-breaker so same-millisecond
    /// messages across page boundaries are never dropped, with batched reaction/star hydration
    /// (2 queries per page instead of N+1).
    pub fn get_messages_before(
        &self,
        conv_id: &str,
        before_ts: Option<i64>,
        before_msg_id: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<Message>, f64)> {
        let t0 = Instant::now();
        let conn = self.conn.lock();

        let mut raw_msgs = Vec::new();
        match (before_ts, before_msg_id) {
            (Some(ts), Some(mid)) => {
                let mut stmt = conn.prepare_cached(
                    "SELECT m.msgId, m.cliMsgId, m.toUid, m.fromUid, m.dName, m.msgType,
                            m.message, m.localDttm, m.status, m.isOutgoing, m.isRecalled,
                            m.isPinned, m.e2eeStatus, m.quote, m.mentions, m.properties, m.ttl,
                            m.localPath
                     FROM message m
                     WHERE m.toUid = ?1 AND (m.localDttm < ?2 OR (m.localDttm = ?2 AND m.msgId < ?3))
                     ORDER BY m.localDttm DESC, m.msgId DESC
                     LIMIT ?4",
                )?;
                let rows = stmt.query_map(params![conv_id, ts, mid, limit as i64], map_raw_msg)?;
                for row in rows {
                    raw_msgs.push(row?);
                }
            }
            (Some(ts), None) => {
                let mut stmt = conn.prepare_cached(
                    "SELECT m.msgId, m.cliMsgId, m.toUid, m.fromUid, m.dName, m.msgType,
                            m.message, m.localDttm, m.status, m.isOutgoing, m.isRecalled,
                            m.isPinned, m.e2eeStatus, m.quote, m.mentions, m.properties, m.ttl,
                            m.localPath
                     FROM message m
                     WHERE m.toUid = ?1 AND m.localDttm < ?2
                     ORDER BY m.localDttm DESC, m.msgId DESC
                     LIMIT ?3",
                )?;
                let rows = stmt.query_map(params![conv_id, ts, limit as i64], map_raw_msg)?;
                for row in rows {
                    raw_msgs.push(row?);
                }
            }
            (None, _) => {
                let mut stmt = conn.prepare_cached(
                    "SELECT m.msgId, m.cliMsgId, m.toUid, m.fromUid, m.dName, m.msgType,
                            m.message, m.localDttm, m.status, m.isOutgoing, m.isRecalled,
                            m.isPinned, m.e2eeStatus, m.quote, m.mentions, m.properties, m.ttl,
                            m.localPath
                     FROM message m
                     WHERE m.toUid = ?1
                     ORDER BY m.localDttm DESC, m.msgId DESC
                     LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![conv_id, limit as i64], map_raw_msg)?;
                for row in rows {
                    raw_msgs.push(row?);
                }
            }
        }

        raw_msgs.reverse();
        let out = self.hydrate_raw_messages(&conn, raw_msgs)?;
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        Ok((out, elapsed_us))
    }

    pub fn get_messages(
        &self,
        conv_id: &str,
        limit: usize,
        before_ts: Option<i64>,
    ) -> Result<(Vec<Message>, f64)> {
        self.get_messages_before(conv_id, before_ts, None, limit)
    }

    fn hydrate_raw_messages(
        &self,
        conn: &Connection,
        raw_msgs: Vec<RawMessageRow>,
    ) -> Result<Vec<Message>> {
        if raw_msgs.is_empty() {
            return Ok(Vec::new());
        }

        let mut reactions_by_msg: HashMap<String, Vec<Reaction>> =
            HashMap::with_capacity(raw_msgs.len());
        let mut starred_set: HashSet<String> = HashSet::new();

        // Batch fetch reactions and starred flags in chunks to respect SQLITE_MAX_VARIABLE_NUMBER.
        for chunk in raw_msgs.chunks(500) {
            let placeholders = (1..=chunk.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(",");
            let id_params: Vec<SqlValue> = chunk
                .iter()
                .map(|r| SqlValue::Text(r.0.clone()))
                .collect();

            let react_sql = format!(
                "SELECT msgId, userId, reaction, count FROM reaction WHERE msgId IN ({placeholders}) ORDER BY msgId, userId, reaction"
            );
            let mut stmt_react = conn.prepare(&react_sql)?;
            let react_rows = stmt_react.query_map(params_from_iter(id_params.iter()), |rr| {
                let mid: String = rr.get(0)?;
                Ok(Reaction {
                    msg_id: mid,
                    user_id: rr.get(1)?,
                    icon: rr.get(2)?,
                    count: rr.get::<_, i64>(3)? as u32,
                })
            })?;
            for r in react_rows {
                let react = r?;
                reactions_by_msg
                    .entry(react.msg_id.clone())
                    .or_default()
                    .push(react);
            }

            let star_sql = format!("SELECT msgId FROM star_message WHERE msgId IN ({placeholders})");
            let mut stmt_star = conn.prepare(&star_sql)?;
            let star_rows =
                stmt_star.query_map(params_from_iter(id_params.iter()), |sr| sr.get::<_, String>(0))?;
            for s in star_rows {
                starred_set.insert(s?);
            }
        }

        let cipher = self.cipher.read();
        let mut out = Vec::with_capacity(raw_msgs.len());
        for (
            msg_id,
            cli_msg_id,
            conv,
            from_uid,
            sender_name,
            msg_type,
            enc_msg,
            ts,
            status,
            is_out,
            is_recalled,
            is_pinned,
            e2ee_status,
            quote_s,
            mentions_s,
            props_s,
            ttl,
            enc_local_path,
        ) in raw_msgs
        {
            let content = cipher.decrypt_field(&enc_msg).unwrap_or(enc_msg);
            let quote = quote_s.and_then(|s| serde_json::from_str(&s).ok());
            let mentions = mentions_s
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            let props_val: serde_json::Value = props_s
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or(serde_json::Value::Null);
            let mut attachment: Option<Attachment> = props_val
                .get("attachment")
                .and_then(|v| serde_json::from_value(v.clone()).ok());
            if let (Some(ref mut att), Some(ref enc_lp)) = (&mut attachment, &enc_local_path) {
                if att.local_path.is_none() {
                    att.local_path = Some(cipher.decrypt_field(enc_lp).unwrap_or_else(|_| enc_lp.clone()));
                }
            }
            let poll = props_val
                .get("poll")
                .and_then(|v| serde_json::from_value(v.clone()).ok());
            let sticker_id = props_val
                .get("sticker_id")
                .and_then(|v| v.as_str().map(|s| s.to_string()));
            let is_starred = starred_set.contains(&msg_id);
            let reactions = reactions_by_msg.remove(&msg_id).unwrap_or_default();

            out.push(Message {
                msg_id,
                cli_msg_id,
                conv_id: conv,
                from_uid,
                sender_name,
                msg_type,
                content,
                timestamp_ms: ts,
                status,
                is_outgoing: is_out,
                is_recalled,
                is_starred,
                is_pinned,
                e2ee_status,
                quote,
                mentions,
                reactions,
                attachment,
                poll,
                sticker_id,
                ttl_secs: ttl,
            });
        }
        Ok(out)
    }

    pub fn get_message_by_id(&self, msg_id: &str) -> Result<Option<Message>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT m.msgId, m.cliMsgId, m.toUid, m.fromUid, m.dName, m.msgType,
                    m.message, m.localDttm, m.status, m.isOutgoing, m.isRecalled,
                    m.isPinned, m.e2eeStatus, m.quote, m.mentions, m.properties, m.ttl,
                    m.localPath
             FROM message m WHERE m.msgId = ?1",
        )?;
        let row = stmt.query_row([msg_id], map_raw_msg).optional()?;
        match row {
            Some(r) => Ok(self.hydrate_raw_messages(&conn, vec![r])?.into_iter().next()),
            None => Ok(None),
        }
    }

    pub fn get_message_by_cli_msg_id(&self, cli_msg_id: &str) -> Result<Option<Message>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT m.msgId, m.cliMsgId, m.toUid, m.fromUid, m.dName, m.msgType,
                    m.message, m.localDttm, m.status, m.isOutgoing, m.isRecalled,
                    m.isPinned, m.e2eeStatus, m.quote, m.mentions, m.properties, m.ttl,
                    m.localPath
             FROM message m WHERE m.cliMsgId = ?1 ORDER BY m.localDttm DESC LIMIT 1",
        )?;
        let row = stmt.query_row([cli_msg_id], map_raw_msg).optional()?;
        match row {
            Some(r) => Ok(self.hydrate_raw_messages(&conn, vec![r])?.into_iter().next()),
            None => Ok(None),
        }
    }

    pub fn update_message_status(&self, msg_id: &str, status: i32) -> Result<bool> {
        let conn = self.conn.lock();
        let mut changed = conn.execute(
            "UPDATE message SET status = ?1 WHERE msgId = ?2",
            params![status, msg_id],
        )?;
        if changed == 0 && !msg_id.is_empty() {
            changed = conn.execute(
                "UPDATE message SET status = ?1 WHERE cliMsgId = ?2",
                params![status, msg_id],
            )?;
        }
        if changed > 0 {
            self.bump_data_rev();
        }
        Ok(changed > 0)
    }

    pub fn mark_message_recalled(&self, msg_id: &str) -> Result<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let target_id: Option<String> = tx
            .query_row(
                "SELECT msgId FROM message WHERE msgId = ?1 OR (cliMsgId = ?1 AND cliMsgId != '') LIMIT 1",
                [msg_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(actual_id) = target_id else {
            return Ok(false);
        };
        let changed = tx.execute(
            "UPDATE message SET isRecalled = 1 WHERE msgId = ?1",
            [&actual_id],
        )?;
        tx.execute("DELETE FROM message_fts WHERE msgId = ?1", [&actual_id])?;
        tx.commit()?;
        if changed > 0 {
            self.bump_data_rev();
        }
        Ok(changed > 0)
    }

    pub fn upsert_reaction(&self, r: &Reaction) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO reaction(msgId, userId, reaction, count) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(msgId, userId, reaction) DO UPDATE SET count = excluded.count",
            params![r.msg_id, r.user_id, r.icon, r.count],
        )?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn remove_reaction(&self, msg_id: &str, user_id: &str, icon: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM reaction WHERE msgId = ?1 AND userId = ?2 AND reaction = ?3",
            params![msg_id, user_id, icon],
        )?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn list_starred_messages(
        &self,
        conv_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Message>> {
        let conn = self.conn.lock();
        let mut raw_msgs = Vec::new();
        if let Some(cid) = conv_id {
            let mut stmt = conn.prepare_cached(
                "SELECT m.msgId, m.cliMsgId, m.toUid, m.fromUid, m.dName, m.msgType,
                        m.message, m.localDttm, m.status, m.isOutgoing, m.isRecalled,
                        m.isPinned, m.e2eeStatus, m.quote, m.mentions, m.properties, m.ttl,
                        m.localPath
                 FROM star_message s
                 JOIN message m ON m.msgId = s.msgId
                 WHERE s.convId = ?1
                 ORDER BY s.starredAt DESC, m.msgId DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![cid, limit as i64], map_raw_msg)?;
            for row in rows {
                raw_msgs.push(row?);
            }
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT m.msgId, m.cliMsgId, m.toUid, m.fromUid, m.dName, m.msgType,
                        m.message, m.localDttm, m.status, m.isOutgoing, m.isRecalled,
                        m.isPinned, m.e2eeStatus, m.quote, m.mentions, m.properties, m.ttl,
                        m.localPath
                 FROM star_message s
                 JOIN message m ON m.msgId = s.msgId
                 ORDER BY s.starredAt DESC, m.msgId DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit as i64], map_raw_msg)?;
            for row in rows {
                raw_msgs.push(row?);
            }
        }
        self.hydrate_raw_messages(&conn, raw_msgs)
    }

    pub fn list_pinned_messages(&self, conv_id: &str) -> Result<Vec<Message>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT m.msgId, m.cliMsgId, m.toUid, m.fromUid, m.dName, m.msgType,
                    m.message, m.localDttm, m.status, m.isOutgoing, m.isRecalled,
                    m.isPinned, m.e2eeStatus, m.quote, m.mentions, m.properties, m.ttl,
                    m.localPath
             FROM message m
             WHERE m.toUid = ?1 AND m.isPinned != 0
             ORDER BY m.localDttm DESC, m.msgId DESC",
        )?;
        let rows = stmt.query_map([conv_id], map_raw_msg)?;
        let mut raw_msgs = Vec::new();
        for row in rows {
            raw_msgs.push(row?);
        }
        self.hydrate_raw_messages(&conn, raw_msgs)
    }

    pub fn list_conv_media_files_links(
        &self,
        conv_id: &str,
        limit: usize,
    ) -> Result<ConvMediaFilesLinks> {
        let conn = self.conn.lock();
        let cipher = self.cipher.read();
        let lim = limit as i64;

        let mut media = Vec::new();
        {
            let mut stmt = conn.prepare_cached(
                "SELECT mediaId, convId, COALESCE(url,''), localPath, width, height, COALESCE(sendDttm,0)
                 FROM image WHERE convId = ?1 ORDER BY sendDttm DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![conv_id, lim], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })?;
            for row in rows {
                let (media_id, cid, url, enc_lp, w, h, ts) = row?;
                let local_path = enc_lp.map(|lp| cipher.decrypt_field(&lp).unwrap_or(lp));
                media.push(StoredImageItem {
                    media_id,
                    conv_id: cid,
                    url,
                    local_path,
                    width: w.map(|v| v as u32),
                    height: h.map(|v| v as u32),
                    send_dttm: ts,
                });
            }
        }

        let mut files = Vec::new();
        {
            let mut stmt = conn.prepare_cached(
                "SELECT mediaId, convId, COALESCE(cliMsgId,''), COALESCE(fromUid,''),
                        COALESCE(content,''), COALESCE(type,0), src, COALESCE(extType,''),
                        COALESCE(sendDttm,0), localPath, thumbMetadata
                 FROM file WHERE convId = ?1 ORDER BY sendDttm DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![conv_id, lim], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i32>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                ))
            })?;
            for row in rows {
                let (
                    media_id,
                    cid,
                    cli_msg_id,
                    from_uid,
                    name,
                    mtype,
                    src,
                    ext_type,
                    ts,
                    enc_lp,
                    thumb_meta,
                ) = row?;
                let local_path = enc_lp.map(|lp| cipher.decrypt_field(&lp).unwrap_or(lp));
                let size_bytes = thumb_meta
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Attachment>(s).ok())
                    .map(|a| a.size_bytes)
                    .unwrap_or(0);
                files.push(StoredFileItem {
                    media_id,
                    conv_id: cid,
                    cli_msg_id,
                    from_uid,
                    name,
                    msg_type: mtype,
                    url: src.filter(|s| !s.is_empty()),
                    mime_type: ext_type,
                    send_dttm: ts,
                    local_path,
                    size_bytes,
                });
            }
        }

        let mut links = Vec::new();
        {
            let mut stmt = conn.prepare_cached(
                "SELECT lh.url, lh.convId, COALESCE(l.title,''), COALESCE(l.description,''),
                        COALESCE(l.thumbUrl,''), COALESCE(lh.ts,0)
                 FROM link_history lh
                 LEFT JOIN link l ON l.url = lh.url
                 WHERE lh.convId = ?1
                 ORDER BY lh.ts DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![conv_id, lim], |r| {
                Ok(StoredLinkItem {
                    url: r.get(0)?,
                    conv_id: r.get(1)?,
                    title: r.get(2)?,
                    description: r.get(3)?,
                    thumb_url: r.get(4)?,
                    timestamp_ms: r.get(5)?,
                })
            })?;
            for row in rows {
                links.push(row?);
            }
        }

        Ok(ConvMediaFilesLinks {
            media,
            files,
            links,
        })
    }

    pub fn count_messages(&self) -> Result<usize> {
        let conn = self.conn.lock();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM message", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    pub fn latest_msg_ids_by_conversation(&self) -> Result<Vec<(String, String)>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT toUid, msgId
             FROM (
                 SELECT toUid, msgId,
                        ROW_NUMBER() OVER (
                            PARTITION BY toUid
                            ORDER BY
                                CASE WHEN msgId GLOB '[0-9]*' AND msgId NOT GLOB '*[^0-9]*' THEN 0 ELSE 1 END ASC,
                                localDttm DESC,
                                LENGTH(msgId) DESC,
                                msgId DESC
                        ) AS rn
                 FROM message
                 WHERE toUid IS NOT NULL AND toUid != ''
                   AND msgId IS NOT NULL AND msgId != ''
             )
             WHERE rn = 1
             ORDER BY toUid ASC",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Rich Vietnamese diacritic-insensitive FTS5 full-text search supporting:
    /// - Token-prefix AND (`"tok1"* AND "tok2"*`) or exact phrase-prefix (`"tok1 tok2"*`)
    /// - Searching across `senderFolded`, `contentFolded`, AND `extraFolded` (filenames, OCR, links, polls, contact cards)
    /// - Filtering by conversation, sender (`from_uid`), message types, and date range (`time_from..=time_to`)
    /// - Returning centered snippets around the matched text
    pub fn search_messages_filtered(
        &self,
        query: &str,
        filter: &SearchFilter,
        limit: usize,
    ) -> Result<Vec<SearchResult>> {
        let fts_q = if filter.phrase_prefix {
            to_fts5_phrase_query(query)
        } else {
            to_fts5_query(query)
        };
        if fts_q.is_empty() || limit == 0 {
            return Ok(vec![]);
        }

        let mut sql = String::from(
            "SELECT f.msgId, f.convId, COALESCE(m.dName,''), COALESCE(m.message,''),
                    m.properties, m.msgType, m.localDttm
             FROM message_fts f
             JOIN message m ON m.msgId = f.msgId
             WHERE message_fts MATCH ?1",
        );
        let mut values: Vec<SqlValue> = vec![SqlValue::Text(fts_q)];

        if let Some(ref cid) = filter.conv_id {
            values.push(SqlValue::Text(cid.clone()));
            sql.push_str(&format!(" AND m.toUid = ?{}", values.len()));
        }
        if let Some(ref from_uid) = filter.from_uid {
            values.push(SqlValue::Text(from_uid.clone()));
            sql.push_str(&format!(" AND m.fromUid = ?{}", values.len()));
        }
        if !filter.msg_types.is_empty() {
            let mut ph = Vec::with_capacity(filter.msg_types.len());
            for &mt in &filter.msg_types {
                values.push(SqlValue::Integer(mt as i64));
                ph.push(format!("?{}", values.len()));
            }
            sql.push_str(&format!(" AND m.msgType IN ({})", ph.join(",")));
        }
        if let Some(t_from) = filter.time_from {
            values.push(SqlValue::Integer(t_from));
            sql.push_str(&format!(" AND m.localDttm >= ?{}", values.len()));
        }
        if let Some(t_to) = filter.time_to {
            values.push(SqlValue::Integer(t_to));
            sql.push_str(&format!(" AND m.localDttm <= ?{}", values.len()));
        }

        values.push(SqlValue::Integer(limit as i64));
        sql.push_str(&format!(
            " ORDER BY m.localDttm DESC, m.msgId DESC LIMIT ?{}",
            values.len()
        ));

        let conn = self.conn.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(values.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, i32>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?;

        let mut raw_rows = Vec::new();
        for r in rows {
            raw_rows.push(r?);
        }

        let cipher = self.cipher.read();
        let mut results = Vec::with_capacity(raw_rows.len());
        for (msg_id, conv_id, sender, enc_msg, props_s, mtype, ts) in raw_rows {
            let content = cipher.decrypt_field(&enc_msg).unwrap_or(enc_msg);
            let best_source = select_snippet_source(&content, props_s.as_deref(), query);
            let (snippet, _) = make_centered_snippet(&best_source, query, 160);
            let kind = match mtype {
                msg_type::FILE => SearchResultKind::File,
                msg_type::LINK_CLIENT => SearchResultKind::Link,
                _ => SearchResultKind::Message,
            };
            results.push(SearchResult {
                kind,
                id: msg_id,
                conv_id,
                title: sender,
                snippet,
                timestamp_ms: ts,
            });
        }
        Ok(results)
    }

    /// Convenience FTS5 search wrapper delegating to `search_messages_filtered`.
    pub fn search_messages_fts(
        &self,
        query: &str,
        conv_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SearchResult>> {
        let filter = SearchFilter {
            conv_id: conv_id.map(str::to_string),
            ..Default::default()
        };
        self.search_messages_filtered(query, &filter, limit)
    }

    /// Ultra-fast Vietnamese diacritic-insensitive FTS5 full-text search across messages & conversations
    /// (preserves original `(Vec<SearchResult>, elapsed_us)` signature).
    pub fn search_messages(
        &self,
        raw_query: &str,
        conv_filter: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<SearchResult>, f64)> {
        let t0 = Instant::now();
        let results = self.search_messages_fts(raw_query, conv_filter, limit)?;
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        Ok((results, elapsed_us))
    }

    pub fn upsert_friend(&self, f: &Friend) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO friend(userId, name, phone, avatarUrl, statusText, isOnline, lastOnlineMs, isCloseFriend)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(userId) DO UPDATE SET
               name=excluded.name, phone=excluded.phone, avatarUrl=excluded.avatarUrl,
               statusText=excluded.statusText, isOnline=excluded.isOnline,
               lastOnlineMs=excluded.lastOnlineMs, isCloseFriend=excluded.isCloseFriend",
            params![
                f.user_id,
                f.display_name,
                f.phone,
                f.avatar_url,
                f.status_text,
                f.is_online as i32,
                f.last_online_ms,
                f.is_close_friend as i32,
            ],
        )?;
        match f.alias.as_deref().filter(|a| !a.is_empty()) {
            Some(alias) => {
                tx.execute(
                    "INSERT INTO alias(userId, aliasName) VALUES (?1, ?2) ON CONFLICT(userId) DO UPDATE SET aliasName=excluded.aliasName",
                    params![f.user_id, alias],
                )?;
            }
            None => {
                tx.execute("DELETE FROM alias WHERE userId = ?1", [&f.user_id])?;
            }
        }
        if f.is_blocked {
            tx.execute(
                r#"INSERT OR IGNORE INTO "friend-blocked"(userId, blockedAt) VALUES (?1, ?2)"#,
                params![f.user_id, chrono::Utc::now().timestamp_millis()],
            )?;
        } else {
            tx.execute(
                r#"DELETE FROM "friend-blocked" WHERE userId = ?1"#,
                [&f.user_id],
            )?;
        }
        tx.commit()?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn get_friend(&self, user_id: &str) -> Result<Option<Friend>> {
        let conn = self.conn.lock();
        let friend = conn
            .query_row(
                r#"SELECT f.userId, f.name, a.aliasName, f.phone, f.avatarUrl, f.statusText,
                          f.isOnline, f.lastOnlineMs, f.isCloseFriend,
                          (SELECT COUNT(*) FROM "friend-blocked" b WHERE b.userId = f.userId)
                   FROM friend f
                   LEFT JOIN alias a ON a.userId = f.userId
                   WHERE f.userId = ?1"#,
                [user_id],
                map_friend_row,
            )
            .optional()?;
        Ok(friend)
    }

    pub fn delete_friend(&self, user_id: &str) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM friend WHERE userId = ?1", [user_id])?;
        tx.execute("DELETE FROM alias WHERE userId = ?1", [user_id])?;
        tx.execute(r#"DELETE FROM "friend-blocked" WHERE userId = ?1"#, [user_id])?;
        tx.execute("DELETE FROM friends_info WHERE userId = ?1", [user_id])?;
        tx.commit()?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn list_friends(&self) -> Result<Vec<Friend>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT f.userId, f.name, a.aliasName, f.phone, f.avatarUrl, f.statusText,
                      f.isOnline, f.lastOnlineMs, f.isCloseFriend,
                      (SELECT COUNT(*) FROM "friend-blocked" b WHERE b.userId = f.userId)
               FROM friend f
               LEFT JOIN alias a ON a.userId = f.userId
               ORDER BY COALESCE(NULLIF(a.aliasName, ''), f.name) ASC, f.userId ASC"#,
        )?;
        let rows = stmt.query_map([], map_friend_row)?;
        let mut out: Vec<Friend> = rows.filter_map(|r| r.ok()).collect();
        out.sort_by_cached_key(|f| (vietnamese_sort_key(f.effective_name()), f.user_id.clone()));
        Ok(out)
    }

    pub fn set_friend_blocked(&self, user_id: &str, blocked: bool) -> Result<()> {
        let conn = self.conn.lock();
        if blocked {
            conn.execute(
                r#"INSERT OR REPLACE INTO "friend-blocked"(userId, blockedAt) VALUES (?1, ?2)"#,
                params![user_id, chrono::Utc::now().timestamp_millis()],
            )?;
        } else {
            conn.execute(r#"DELETE FROM "friend-blocked" WHERE userId = ?1"#, [user_id])?;
        }
        self.bump_data_rev();
        Ok(())
    }

    pub fn list_blocked_friends(&self) -> Result<Vec<Friend>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT b.userId, COALESCE(f.name, b.userId), a.aliasName,
                      COALESCE(f.phone, ''), COALESCE(f.avatarUrl, ''), COALESCE(f.statusText, ''),
                      COALESCE(f.isOnline, 0), COALESCE(f.lastOnlineMs, 0),
                      COALESCE(f.isCloseFriend, 0), 1
               FROM "friend-blocked" b
               LEFT JOIN friend f ON f.userId = b.userId
               LEFT JOIN alias a ON a.userId = b.userId
               ORDER BY b.blockedAt DESC"#,
        )?;
        let rows = stmt.query_map([], map_friend_row)?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn set_friend_online(
        &self,
        user_id: &str,
        is_online: bool,
        last_online_ms: i64,
    ) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE friend SET isOnline = ?1, lastOnlineMs = ?2 WHERE userId = ?3",
            params![is_online as i32, last_online_ms, user_id],
        )?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn set_friend_is_oa(&self, user_id: &str, is_oa: bool) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE friend SET isOa = ?1 WHERE userId = ?2",
            params![is_oa as i32, user_id],
        )?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn get_friend_meta(&self, user_id: &str) -> Result<FriendMeta> {
        let conn = self.conn.lock();
        let is_oa: Option<i32> = conn
            .query_row(
                "SELECT COALESCE(isOa, 0) FROM friend WHERE userId = ?1",
                [user_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(FriendMeta {
            is_oa: is_oa.unwrap_or(0) != 0,
        })
    }

    pub fn upsert_friend_request(&self, req: &FriendRequest) -> Result<()> {
        let data = serde_json::to_string(req)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO friends_info(userId, data) VALUES (?1, ?2)
             ON CONFLICT(userId) DO UPDATE SET data = excluded.data",
            params![req.user_id, data],
        )?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn list_friend_requests(&self) -> Result<Vec<FriendRequest>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT data FROM friends_info")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out: Vec<FriendRequest> = rows
            .filter_map(|r| r.ok())
            .filter_map(|s| serde_json::from_str::<FriendRequest>(&s).ok())
            .collect();
        out.sort_by(|a, b| b.created_ms.cmp(&a.created_ms));
        Ok(out)
    }

    pub fn delete_friend_request(&self, user_id: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM friends_info WHERE userId = ?1", [user_id])?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn upsert_group(&self, g: &Group) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            r#"INSERT INTO "group"(userId, name, avatarUrl, memberCount, version)
               VALUES (?1,?2,?3,?4,?5)
               ON CONFLICT(userId) DO UPDATE SET name=excluded.name, avatarUrl=excluded.avatarUrl, memberCount=excluded.memberCount, version=excluded.version"#,
            params![g.group_id, g.name, g.avatar_url, g.member_count as i64, g.version],
        )?;
        let info_json = serde_json::to_string(g)?;
        tx.execute(
            "INSERT INTO group_info(groupId, data) VALUES (?1, ?2) ON CONFLICT(groupId) DO UPDATE SET data=excluded.data",
            params![g.group_id, info_json],
        )?;
        tx.commit()?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn list_groups(&self) -> Result<Vec<Group>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT g.userId, COALESCE(g.name,''), COALESCE(g.avatarUrl,''),
                      COALESCE(g.memberCount,0), COALESCE(g.version,0), gi.data
               FROM "group" g
               LEFT JOIN group_info gi ON gi.groupId = g.userId
               ORDER BY g.name ASC"#,
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        })?;
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for row in rows {
            let (gid, name, avatar_url, member_count, version, info_opt) = row?;
            seen.insert(gid.clone());
            if let Some(info_s) = info_opt {
                if let Ok(g) = serde_json::from_str::<Group>(&info_s) {
                    out.push(g);
                    continue;
                }
            }
            out.push(Group {
                group_id: gid,
                name,
                avatar_url,
                description: String::new(),
                creator_id: String::new(),
                member_count: member_count.max(0) as usize,
                members: vec![],
                invite_link: None,
                is_e2ee: false,
                version,
                visibility: 0,
            });
        }

        let mut stmt_extra = conn.prepare("SELECT groupId, data FROM group_info")?;
        let extra_rows =
            stmt_extra.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in extra_rows {
            if let Ok((gid, data)) = row {
                if !seen.contains(&gid) {
                    if let Ok(g) = serde_json::from_str::<Group>(&data) {
                        out.push(g);
                    }
                }
            }
        }
        out.sort_by_cached_key(|g| (vietnamese_sort_key(&g.name), g.group_id.clone()));
        Ok(out)
    }

    pub fn delete_group(&self, group_id: &str) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(r#"DELETE FROM "group" WHERE userId = ?1"#, [group_id])?;
        tx.execute("DELETE FROM group_info WHERE groupId = ?1", [group_id])?;
        tx.execute("DELETE FROM group_topics WHERE groupId = ?1", [group_id])?;
        tx.commit()?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn upsert_board_topic(&self, topic: &BoardTopic) -> Result<()> {
        let data = serde_json::to_string(topic)?;
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO topic_v2(id, convId, data) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET convId = excluded.convId, data = excluded.data",
            params![topic.id, topic.conv_id, data],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO group_topics(groupId, topicId) VALUES (?1, ?2)",
            params![topic.conv_id, topic.id],
        )?;
        if topic.is_reminder {
            let remind_at = topic.reminder_ms.unwrap_or(topic.created_ms);
            tx.execute(
                "INSERT INTO reminder_extra(id, convId, remindAt, data) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET convId=excluded.convId, remindAt=excluded.remindAt, data=excluded.data",
                params![topic.id, topic.conv_id, remind_at, data],
            )?;
        } else {
            tx.execute("DELETE FROM reminder_extra WHERE id = ?1", [&topic.id])?;
        }
        tx.commit()?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn list_board_topics(&self, conv_id: Option<&str>) -> Result<Vec<BoardTopic>> {
        let conn = self.conn.lock();
        let mut out: Vec<BoardTopic> = if let Some(cid) = conv_id {
            let mut stmt = conn.prepare("SELECT data FROM topic_v2 WHERE convId = ?1")?;
            let rows = stmt.query_map([cid], |r| r.get::<_, String>(0))?;
            rows.filter_map(|r| r.ok())
                .filter_map(|s| serde_json::from_str(&s).ok())
                .collect()
        } else {
            let mut stmt = conn.prepare("SELECT data FROM topic_v2")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.filter_map(|r| r.ok())
                .filter_map(|s| serde_json::from_str(&s).ok())
                .collect()
        };
        out.sort_by(|a, b| b.created_ms.cmp(&a.created_ms));
        Ok(out)
    }

    pub fn delete_board_topic(&self, id: &str) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM topic_v2 WHERE id = ?1", [id])?;
        tx.execute("DELETE FROM group_topics WHERE topicId = ?1", [id])?;
        tx.execute("DELETE FROM reminder_extra WHERE id = ?1", [id])?;
        tx.commit()?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn upsert_poll(&self, p: &Poll) -> Result<()> {
        let data = serde_json::to_string(p)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO poll(id, convId, data) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET convId = excluded.convId, data = excluded.data",
            params![p.id, p.conv_id, data],
        )?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn get_poll(&self, poll_id: &str) -> Result<Option<Poll>> {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .query_row("SELECT data FROM poll WHERE id = ?1", [poll_id], |r| r.get(0))
            .optional()?;
        Ok(raw.and_then(|s| serde_json::from_str(&s).ok()))
    }

    pub fn list_polls_for_conv(&self, conv_id: &str) -> Result<Vec<Poll>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT data FROM poll WHERE convId = ?1")?;
        let rows = stmt.query_map([conv_id], |r| r.get::<_, String>(0))?;
        let mut out: Vec<Poll> = rows
            .filter_map(|r| r.ok())
            .filter_map(|s| serde_json::from_str(&s).ok())
            .collect();
        out.sort_by(|a, b| b.created_ms.cmp(&a.created_ms));
        Ok(out)
    }

    pub fn upsert_todo(&self, t: &TodoItem) -> Result<()> {
        let conn = self.conn.lock();
        let data = serde_json::to_string(t)?;
        conn.execute(
            "INSERT INTO todo(id, convId, title, content, done, dueMs, data) VALUES (?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(id) DO UPDATE SET convId=excluded.convId, title=excluded.title, content=excluded.content, done=excluded.done, dueMs=excluded.dueMs, data=excluded.data",
            params![t.id, t.conv_id, t.title, t.description, t.done as i32, t.due_ms, data],
        )?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn list_todos(&self) -> Result<Vec<TodoItem>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT data FROM todo ORDER BY done ASC, dueMs ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows
            .filter_map(|r| r.ok())
            .filter_map(|s| serde_json::from_str(&s).ok())
            .collect())
    }

    pub fn delete_todo(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM todo WHERE id = ?1", [id])?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn upsert_quick_message(&self, q: &QuickMessage) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO quick_message(id, shortcut, content) VALUES (?1,?2,?3)
             ON CONFLICT(id) DO UPDATE SET shortcut=excluded.shortcut, content=excluded.content",
            params![q.id, q.shortcut, q.content],
        )?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn list_quick_messages(&self) -> Result<Vec<QuickMessage>> {
        let conn = self.conn.lock();
        let mut stmt =
            conn.prepare("SELECT id, shortcut, content FROM quick_message ORDER BY shortcut ASC")?;
        let rows = stmt.query_map([], |r| {
            Ok(QuickMessage {
                id: r.get(0)?,
                shortcut: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                content: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn delete_quick_message(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM quick_message WHERE id = ?1", [id])?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn upsert_label(&self, l: &ConvLabel) -> Result<()> {
        let conn = self.conn.lock();
        let hex_c = format!(
            "#{:02x}{:02x}{:02x}",
            l.color_rgb[0], l.color_rgb[1], l.color_rgb[2]
        );
        conn.execute(
            "INSERT INTO label(id, name, colorHex) VALUES (?1,?2,?3) ON CONFLICT(id) DO UPDATE SET name=excluded.name, colorHex=excluded.colorHex",
            params![l.id, l.name, hex_c],
        )?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn list_labels(&self) -> Result<Vec<ConvLabel>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT id, name, colorHex FROM label ORDER BY id ASC")?;
        let rows = stmt.query_map([], |r| {
            let hex_s: String = r
                .get::<_, Option<String>>(2)?
                .unwrap_or_else(|| "#0068ff".into());
            let rgb = parse_hex_rgb(&hex_s);
            Ok(ConvLabel {
                id: r.get(0)?,
                name: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                color_rgb: rgb,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn delete_label(&self, id: i32) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM label WHERE id = ?1", [id])?;
        tx.execute("UPDATE conversation SET label = NULL WHERE label = ?1", [id])?;
        tx.commit()?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn upsert_sticker_pack(&self, pack: &StickerCategory) -> Result<()> {
        let data = serde_json::to_string(pack)?;
        let pack_key = format!("pack:{}", pack.id);
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO sticker(id, cateId, data) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET cateId = excluded.cateId, data = excluded.data",
            params![pack_key, pack.id, data],
        )?;
        Ok(())
    }

    pub fn list_sticker_packs(&self) -> Result<Vec<StickerCategory>> {
        let conn = self.conn.lock();
        let mut stmt =
            conn.prepare("SELECT data FROM sticker WHERE id LIKE 'pack:%' ORDER BY cateId ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows
            .filter_map(|r| r.ok())
            .filter_map(|s| serde_json::from_str::<StickerCategory>(&s).ok())
            .collect())
    }

    pub fn record_sticker_usage(&self, sticker_id: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT INTO "sticker-usage"(stickerId, count, lastUsed) VALUES (?1, 1, ?2)
               ON CONFLICT(stickerId) DO UPDATE SET count = count + 1, lastUsed = excluded.lastUsed"#,
            params![sticker_id, chrono::Utc::now().timestamp_millis()],
        )?;
        Ok(())
    }

    pub fn list_recent_sticker_ids(&self, limit: usize) -> Result<Vec<String>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT stickerId FROM "sticker-usage" ORDER BY lastUsed DESC, count DESC LIMIT ?1"#,
        )?;
        let rows = stmt.query_map([limit as i64], |r| r.get::<_, String>(0))?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn upsert_zcloud_item(&self, item: &ZCloudItem) -> Result<()> {
        let data = serde_json::to_string(item)?;
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO zcloud(id, data) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![item.id, data],
        )?;
        if let Some(ref lp) = item.local_path {
            tx.execute(
                "INSERT INTO zcloud_upload(id, localPath, status, data) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET localPath=excluded.localPath, status=excluded.status, data=excluded.data",
                params![item.id, lp, item.status, data],
            )?;
        }
        tx.commit()?;
        self.bump_data_rev();
        Ok(())
    }

    pub fn list_zcloud_items(&self) -> Result<Vec<ZCloudItem>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT data FROM zcloud")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out: Vec<ZCloudItem> = rows
            .filter_map(|r| r.ok())
            .filter_map(|s| serde_json::from_str::<ZCloudItem>(&s).ok())
            .collect();
        out.sort_by(|a, b| b.created_ms.cmp(&a.created_ms));
        Ok(out)
    }

    pub fn save_e2ee_identity(&self, id: &StoredE2eeIdentity) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO e2ee_identity(userId, identityId, registrationId, publicKey, privateKey)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(userId) DO UPDATE SET
               identityId=excluded.identityId, registrationId=excluded.registrationId,
               publicKey=excluded.publicKey, privateKey=excluded.privateKey",
            params![
                id.user_id,
                id.identity_id,
                id.registration_id as i64,
                id.public_key,
                id.private_key,
            ],
        )?;
        tx.execute(
            "INSERT INTO e2ee_registration(userId, registrationId) VALUES (?1, ?2)
             ON CONFLICT(userId) DO UPDATE SET registrationId=excluded.registrationId",
            params![id.user_id, id.registration_id as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_e2ee_identity(&self, user_id: &str) -> Result<Option<StoredE2eeIdentity>> {
        let conn = self.conn.lock();
        let row = conn
            .query_row(
                "SELECT i.userId, COALESCE(i.identityId,''),
                        COALESCE(r.registrationId, i.registrationId, 0),
                        i.publicKey, i.privateKey
                 FROM e2ee_identity i
                 LEFT JOIN e2ee_registration r ON r.userId = i.userId
                 WHERE i.userId = ?1",
                [user_id],
                |r| {
                    Ok(StoredE2eeIdentity {
                        user_id: r.get(0)?,
                        identity_id: r.get(1)?,
                        registration_id: r.get::<_, i64>(2)? as u32,
                        public_key: r.get(3)?,
                        private_key: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn save_e2ee_prekeys(&self, user_id: &str, prekeys: &[StoredE2eePreKey]) -> Result<()> {
        if prekeys.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        {
            let mut del = tx.prepare_cached(
                "DELETE FROM e2ee_prekey WHERE userId = ?1 AND prekeyId = ?2",
            )?;
            let mut ins = tx.prepare_cached(
                "INSERT INTO e2ee_prekey(userId, prekeyId, publicKey, privateKey) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for pk in prekeys {
                del.execute(params![user_id, pk.prekey_id as i64])?;
                ins.execute(params![
                    user_id,
                    pk.prekey_id as i64,
                    pk.public_key,
                    pk.private_key
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_e2ee_prekeys(&self, user_id: &str) -> Result<Vec<StoredE2eePreKey>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT prekeyId, publicKey, privateKey FROM e2ee_prekey WHERE userId = ?1 ORDER BY prekeyId ASC",
        )?;
        let rows = stmt.query_map([user_id], |r| {
            Ok(StoredE2eePreKey {
                prekey_id: r.get::<_, i64>(0)? as u32,
                public_key: r.get(1)?,
                private_key: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_e2ee_prekey(&self, user_id: &str, prekey_id: u32) -> Result<bool> {
        let conn = self.conn.lock();
        let n = conn.execute(
            "DELETE FROM e2ee_prekey WHERE userId = ?1 AND prekeyId = ?2",
            params![user_id, prekey_id as i64],
        )?;
        Ok(n > 0)
    }

    pub fn save_e2ee_signed_prekey(
        &self,
        user_id: &str,
        spk: &StoredE2eeSignedPreKey,
    ) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM e2ee_signed_prekey WHERE userId = ?1 AND signedPreKeyId = ?2",
            params![user_id, spk.signed_prekey_id as i64],
        )?;
        tx.execute(
            "INSERT INTO e2ee_signed_prekey(userId, signedPreKeyId, publicKey, privateKey, signature)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                user_id,
                spk.signed_prekey_id as i64,
                spk.public_key,
                spk.private_key,
                spk.signature,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_e2ee_signed_prekey(
        &self,
        user_id: &str,
    ) -> Result<Option<StoredE2eeSignedPreKey>> {
        let conn = self.conn.lock();
        let row = conn
            .query_row(
                "SELECT signedPreKeyId, publicKey, privateKey, signature
                 FROM e2ee_signed_prekey
                 WHERE userId = ?1
                 ORDER BY signedPreKeyId DESC, id DESC
                 LIMIT 1",
                [user_id],
                |r| {
                    Ok(StoredE2eeSignedPreKey {
                        signed_prekey_id: r.get::<_, i64>(0)? as u32,
                        public_key: r.get(1)?,
                        private_key: r.get(2)?,
                        signature: r.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn save_e2ee_session(&self, peer_id: &str, blob: &[u8]) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO e2ee_session(userId, sessionBlob) VALUES (?1, ?2) ON CONFLICT(userId) DO UPDATE SET sessionBlob=excluded.sessionBlob",
            params![peer_id, blob],
        )?;
        Ok(())
    }

    pub fn load_e2ee_sessions(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT userId, sessionBlob FROM e2ee_session")?;
        let rows =
            stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn delete_e2ee_session(&self, peer_id: &str) -> Result<bool> {
        let conn = self.conn.lock();
        let n = conn.execute("DELETE FROM e2ee_session WHERE userId = ?1", [peer_id])?;
        Ok(n > 0)
    }

    pub fn save_e2ee_group(&self, group_id: &str, sender_key_blob: &[u8]) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO e2ee_group(groupId, senderKeyBlob) VALUES (?1, ?2)
             ON CONFLICT(groupId) DO UPDATE SET senderKeyBlob = excluded.senderKeyBlob",
            params![group_id, sender_key_blob],
        )?;
        Ok(())
    }

    pub fn load_e2ee_groups(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT groupId, senderKeyBlob FROM e2ee_group")?;
        let rows =
            stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn delete_e2ee_group(&self, group_id: &str) -> Result<bool> {
        let conn = self.conn.lock();
        let n = conn.execute("DELETE FROM e2ee_group WHERE groupId = ?1", [group_id])?;
        Ok(n > 0)
    }

    pub fn save_e2ee_metadata(&self, id: &str, data: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO e2ee_metadata(id, data) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![id, data],
        )?;
        Ok(())
    }

    pub fn load_e2ee_metadata(&self, id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock();
        let val = conn
            .query_row("SELECT data FROM e2ee_metadata WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(val)
    }

    pub fn save_device_list(&self, user_id: &str, devices_json: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO device_list(userId, devices) VALUES (?1, ?2)
             ON CONFLICT(userId) DO UPDATE SET devices = excluded.devices",
            params![user_id, devices_json],
        )?;
        Ok(())
    }

    pub fn load_device_list(&self, user_id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock();
        let val = conn
            .query_row(
                "SELECT devices FROM device_list WHERE userId = ?1",
                [user_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn save_e2ee_deciphered(&self, msg_id: &str, conv_id: &str, plaintext: &str) -> Result<()> {
        let enc = self.cipher.read().encrypt_field(plaintext)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO e2ee_deciphered(msgId, convId, plaintext) VALUES (?1, ?2, ?3)
             ON CONFLICT(msgId) DO UPDATE SET convId = excluded.convId, plaintext = excluded.plaintext",
            params![msg_id, conv_id, enc],
        )?;
        Ok(())
    }

    pub fn load_e2ee_deciphered(&self, msg_id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .query_row(
                "SELECT plaintext FROM e2ee_deciphered WHERE msgId = ?1",
                [msg_id],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(self.cipher.read().decrypt_field(&s)?)),
            None => Ok(None),
        }
    }

    pub fn has_e2ee_hash(&self, hash: &str) -> Result<bool> {
        let conn = self.conn.lock();
        let exists: Option<i64> = conn
            .query_row("SELECT 1 FROM e2ee_hash WHERE hash = ?1", [hash], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(exists.is_some())
    }

    pub fn record_e2ee_hash(&self, hash: &str, msg_id: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO e2ee_hash(hash, msgId) VALUES (?1, ?2)",
            params![hash, msg_id],
        )?;
        Ok(())
    }

    pub fn save_msg_receipt(&self, receipt: &ConvMsgReceipt) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO ConvMsgStatus(convId, lastDeliveredId, lastSeenId, data) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(convId) DO UPDATE SET
               lastDeliveredId=COALESCE(excluded.lastDeliveredId, ConvMsgStatus.lastDeliveredId),
               lastSeenId=COALESCE(excluded.lastSeenId, ConvMsgStatus.lastSeenId),
               data=COALESCE(excluded.data, ConvMsgStatus.data)",
            params![
                receipt.conv_id,
                receipt.last_delivered_id,
                receipt.last_seen_id,
                receipt.data,
            ],
        )?;
        Ok(())
    }

    pub fn load_msg_receipts(&self) -> Result<Vec<ConvMsgReceipt>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT convId, lastDeliveredId, lastSeenId, data FROM ConvMsgStatus ORDER BY convId ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ConvMsgReceipt {
                conv_id: r.get(0)?,
                last_delivered_id: r.get(1)?,
                last_seen_id: r.get(2)?,
                data: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn schedule_ttl_item(
        &self,
        msg_id: &str,
        conv_id: &str,
        expire_at_ms: i64,
        data: Option<&str>,
    ) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO TTLItem(id, convId, expireAt, data) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET convId=excluded.convId, expireAt=excluded.expireAt, data=excluded.data",
            params![msg_id, conv_id, expire_at_ms, data],
        )?;
        tx.execute(
            "INSERT INTO ttlmsg(msgId, convId, expireAt) VALUES (?1, ?2, ?3)
             ON CONFLICT(msgId) DO UPDATE SET convId=excluded.convId, expireAt=excluded.expireAt",
            params![msg_id, conv_id, expire_at_ms],
        )?;
        tx.commit()?;
        self.has_ttl_msgs.store(true, Ordering::Release);
        self.bump_data_rev();
        Ok(())
    }

    /// Purge all expired TTL messages (`expireAt <= now_ms`) across `message`, `message_fts`,
    /// `reaction`, `star_message`, `Quotes`, `mention`, `TTLItem`, `ttlmsg`, etc.
    /// Returns the list of purged message IDs.
    pub fn purge_expired_ttl_messages(&self, now_ms: i64) -> Result<Vec<String>> {
        if !self.has_ttl_msgs.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let expired_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT id FROM TTLItem WHERE expireAt <= ?1
                 UNION
                 SELECT msgId FROM ttlmsg WHERE expireAt <= ?1
                 ORDER BY 1 ASC",
            )?;
            let rows = stmt.query_map([now_ms], |r| r.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };

        if !expired_ids.is_empty() {
            let mut del_msg = tx.prepare_cached("DELETE FROM message WHERE msgId = ?1")?;
            let mut del_fts = tx.prepare_cached("DELETE FROM message_fts WHERE msgId = ?1")?;
            let mut del_react = tx.prepare_cached("DELETE FROM reaction WHERE msgId = ?1")?;
            let mut del_star = tx.prepare_cached("DELETE FROM star_message WHERE msgId = ?1")?;
            let mut del_quotes = tx.prepare_cached("DELETE FROM Quotes WHERE msgId = ?1")?;
            let mut del_mention = tx.prepare_cached("DELETE FROM mention WHERE msgId = ?1")?;
            let mut del_info = tx.prepare_cached("DELETE FROM MsgInfo WHERE msgId = ?1")?;
            let mut del_unread_react =
                tx.prepare_cached("DELETE FROM unread_react WHERE msgId = ?1")?;
            let mut del_file = tx.prepare_cached("DELETE FROM file WHERE mediaId = ?1")?;
            let mut del_image = tx.prepare_cached("DELETE FROM image WHERE mediaId = ?1")?;
            let mut del_ttl_item = tx.prepare_cached("DELETE FROM TTLItem WHERE id = ?1")?;
            let mut del_ttl_msg = tx.prepare_cached("DELETE FROM ttlmsg WHERE msgId = ?1")?;

            for mid in &expired_ids {
                del_msg.execute([mid])?;
                del_fts.execute([mid])?;
                del_react.execute([mid])?;
                del_star.execute([mid])?;
                del_quotes.execute([mid])?;
                del_mention.execute([mid])?;
                del_info.execute([mid])?;
                del_unread_react.execute([mid])?;
                del_file.execute([mid])?;
                del_image.execute([mid])?;
                del_ttl_item.execute([mid])?;
                del_ttl_msg.execute([mid])?;
            }
        }
        let remaining_ttl = Self::query_has_ttl(&tx)?;
        tx.commit()?;
        self.has_ttl_msgs.store(remaining_ttl, Ordering::Release);
        if !expired_ids.is_empty() {
            self.bump_data_rev();
        }
        Ok(expired_ids)
    }

    pub fn save_missing_range(&self, conv_id: &str, from_id: &str, to_id: &str) -> Result<i64> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO missing_message_range(convId, fromId, toId) VALUES (?1, ?2, ?3)",
            params![conv_id, from_id, to_id],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_missing_ranges(&self, conv_id: Option<&str>) -> Result<Vec<MissingMessageRange>> {
        let conn = self.conn.lock();
        let mut out = Vec::new();
        if let Some(cid) = conv_id {
            let mut stmt = conn.prepare(
                "SELECT id, convId, fromId, toId FROM missing_message_range WHERE convId = ?1 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([cid], |r| {
                Ok(MissingMessageRange {
                    id: r.get(0)?,
                    conv_id: r.get(1)?,
                    from_id: r.get(2)?,
                    to_id: r.get(3)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, convId, fromId, toId FROM missing_message_range ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(MissingMessageRange {
                    id: r.get(0)?,
                    conv_id: r.get(1)?,
                    from_id: r.get(2)?,
                    to_id: r.get(3)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn delete_missing_range(&self, id: i64) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM missing_message_range WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn save_ai_translation_settings(&self, settings: &AiTranslationSettings) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO ai_translation_settings(convId, targetLang, autoTranslate) VALUES (?1, ?2, ?3)
             ON CONFLICT(convId) DO UPDATE SET targetLang=excluded.targetLang, autoTranslate=excluded.autoTranslate",
            params![
                settings.conv_id,
                settings.target_lang,
                settings.auto_translate as i32
            ],
        )?;
        Ok(())
    }

    pub fn load_ai_translation_settings(
        &self,
        conv_id: &str,
    ) -> Result<Option<AiTranslationSettings>> {
        let conn = self.conn.lock();
        let row = conn
            .query_row(
                "SELECT convId, COALESCE(targetLang,'vi'), COALESCE(autoTranslate,0)
                 FROM ai_translation_settings WHERE convId = ?1",
                [conv_id],
                |r| {
                    Ok(AiTranslationSettings {
                        conv_id: r.get(0)?,
                        target_lang: r.get(1)?,
                        auto_translate: r.get::<_, i32>(2)? != 0,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    // ---- High-Performance LRU + SQLite Resource Cache (`res` & `ref`) ----

    pub fn put_resource(&self, path: &str, data: &[u8], mime: &str) -> Result<()> {
        self.res_cache.lock().put(path.to_string(), data.to_vec());
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO res(path, data, mime, updatedAt) VALUES (?1,?2,?3,?4)
             ON CONFLICT(path) DO UPDATE SET data=excluded.data, mime=excluded.mime, updatedAt=excluded.updatedAt",
            params![path, data, mime, chrono::Utc::now().timestamp_millis()],
        )?;
        conn.execute(
            "INSERT INTO ref(path, count) VALUES (?1, 1) ON CONFLICT(path) DO UPDATE SET count = count + 1",
            [path],
        )?;
        Ok(())
    }

    pub fn get_resource(&self, path: &str) -> Result<Option<Vec<u8>>> {
        if let Some(hit) = self.res_cache.lock().get(path) {
            return Ok(Some(hit.clone()));
        }
        let conn = self.conn.lock();
        let blob: Option<Vec<u8>> = conn
            .query_row("SELECT data FROM res WHERE path = ?1", [path], |r| r.get(0))
            .optional()?;
        if let Some(b) = &blob {
            self.res_cache.lock().put(path.to_string(), b.clone());
        }
        Ok(blob)
    }

    pub fn log_action(&self, action: i32, data: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO actionlog(action, data, ts) VALUES (?1, ?2, ?3)",
            params![action, data, chrono::Utc::now().timestamp_millis()],
        )?;
        Ok(())
    }

    pub fn vacuum(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        Ok(())
    }
}

fn map_raw_msg(r: &rusqlite::Row) -> rusqlite::Result<RawMessageRow> {
    Ok((
        r.get::<_, String>(0)?,
        r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        r.get::<_, i32>(5)?,
        r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        r.get::<_, i64>(7)?,
        r.get::<_, i32>(8)?,
        r.get::<_, i32>(9)? != 0,
        r.get::<_, i32>(10)? != 0,
        r.get::<_, i32>(11)? != 0,
        r.get::<_, i32>(12)?,
        r.get::<_, Option<String>>(13)?,
        r.get::<_, Option<String>>(14)?,
        r.get::<_, Option<String>>(15)?,
        r.get::<_, i64>(16)?,
        r.get::<_, Option<String>>(17)?,
    ))
}

fn map_friend_row(r: &rusqlite::Row) -> rusqlite::Result<Friend> {
    Ok(Friend {
        user_id: r.get(0)?,
        display_name: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        alias: r.get(2)?,
        phone: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        avatar_url: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        status_text: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        is_online: r.get::<_, i32>(6)? != 0,
        last_online_ms: r.get(7)?,
        is_close_friend: r.get::<_, i32>(8)? != 0,
        is_blocked: r.get::<_, i64>(9)? > 0,
    })
}

fn build_message_extra_text(m: &Message) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(ref att) = m.attachment {
        if !att.name.is_empty() {
            parts.push(att.name.clone());
            let camel = split_camel_case(&att.name);
            if camel != att.name {
                parts.push(camel);
            }
        }
        if let Some(ref ocr) = att.ocr_text {
            if !ocr.is_empty() {
                parts.push(ocr.clone());
            }
        }
        if let Some(ref url) = att.url {
            if !url.is_empty() {
                parts.push(url.clone());
            }
        }
    }
    if let Some(ref poll) = m.poll {
        if !poll.question.is_empty() {
            parts.push(poll.question.clone());
        }
        for opt in &poll.options {
            if !opt.text.is_empty() {
                parts.push(opt.text.clone());
            }
        }
    }
    for url in extract_urls(&m.content) {
        parts.push(url);
    }
    if m.msg_type == msg_type::CONTACT && !m.content.is_empty() {
        parts.push(m.content.clone());
    }
    parts.join(" ")
}

fn extract_extra_text_from_props(content: &str, props_s: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(s) = props_s {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(s) {
            if let Some(att) = val
                .get("attachment")
                .and_then(|v| serde_json::from_value::<Attachment>(v.clone()).ok())
            {
                if !att.name.is_empty() {
                    let camel = split_camel_case(&att.name);
                    if camel != att.name {
                        parts.push(camel);
                    }
                    parts.push(att.name);
                }
                if let Some(ocr) = att.ocr_text.filter(|t| !t.is_empty()) {
                    parts.push(ocr);
                }
                if let Some(url) = att.url.filter(|u| !u.is_empty()) {
                    parts.push(url);
                }
            }
            if let Some(poll) = val
                .get("poll")
                .and_then(|v| serde_json::from_value::<Poll>(v.clone()).ok())
            {
                if !poll.question.is_empty() {
                    parts.push(poll.question);
                }
                for opt in poll.options {
                    if !opt.text.is_empty() {
                        parts.push(opt.text);
                    }
                }
            }
        }
    }
    for url in extract_urls(content) {
        parts.push(url);
    }
    parts.join(" ")
}

fn select_snippet_source(content: &str, props_s: Option<&str>, query: &str) -> String {
    if !content.is_empty() && !compute_highlight_ranges(content, query).is_empty() {
        return content.to_string();
    }
    let mut candidates: Vec<String> = Vec::new();
    if let Some(s) = props_s {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(s) {
            if let Some(att) = val
                .get("attachment")
                .and_then(|v| serde_json::from_value::<Attachment>(v.clone()).ok())
            {
                if !att.name.is_empty() {
                    candidates.push(att.name);
                }
                if let Some(ocr) = att.ocr_text.filter(|t| !t.is_empty()) {
                    candidates.push(ocr);
                }
                if let Some(url) = att.url.filter(|u| !u.is_empty()) {
                    candidates.push(url);
                }
            }
            if let Some(poll) = val
                .get("poll")
                .and_then(|v| serde_json::from_value::<Poll>(v.clone()).ok())
            {
                let mut poll_summary = poll.question;
                for opt in poll.options {
                    if !opt.text.is_empty() {
                        if !poll_summary.is_empty() {
                            poll_summary.push_str(" • ");
                        }
                        poll_summary.push_str(&opt.text);
                    }
                }
                if !poll_summary.is_empty() {
                    candidates.push(poll_summary);
                }
            }
        }
    }
    for cand in &candidates {
        if !compute_highlight_ranges(cand, query).is_empty() {
            return cand.clone();
        }
    }
    if !content.is_empty() {
        content.to_string()
    } else {
        candidates.into_iter().next().unwrap_or_default()
    }
}

fn extract_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for raw_tok in text.split_whitespace() {
        let trimmed = raw_tok
            .trim_start_matches(|c| matches!(c, '(' | '[' | '{' | '<' | '"' | '\''))
            .trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '>' | '"' | '\''));
        if (trimmed.starts_with("https://") || trimmed.starts_with("http://")) && trimmed.len() > 10
        {
            if !urls.iter().any(|u| u == trimmed) {
                urls.push(trimmed.to_string());
            }
        }
    }
    urls
}

fn parse_hex_rgb(hex_s: &str) -> [u8; 3] {
    let clean = hex_s.trim_start_matches('#');
    if clean.len() == 6 {
        let r = u8::from_str_radix(&clean[0..2], 16).unwrap_or(0);
        let g = u8::from_str_radix(&clean[2..4], 16).unwrap_or(104);
        let b = u8::from_str_radix(&clean[4..6], 16).unwrap_or(255);
        return [r, g, b];
    }
    [0, 104, 255]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::TABLE_COUNT_EXPECTED;
    use zalo_protocol::crypto::{
        ZaloDbAesV1SyncCompat, ZaloDbAesV1WebCrypto, ZaloDbBasicCipher,
        ZaloSecureLocalStorageCipher,
    };

    fn make_msg(id: &str, conv_id: &str, ts: i64, content: &str) -> Message {
        Message {
            msg_id: id.into(),
            cli_msg_id: format!("cli_{id}"),
            conv_id: conv_id.into(),
            from_uid: "u_sender".into(),
            sender_name: "Nguyễn Minh Tuấn".into(),
            msg_type: msg_type::TEXT,
            content: content.into(),
            timestamp_ms: ts,
            status: msg_type::STATUS_DELIVERED,
            is_outgoing: false,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: None,
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        }
    }

    fn make_conv(id: &str, title: &str) -> Conversation {
        Conversation {
            id: id.into(),
            title: title.into(),
            avatar_url: String::new(),
            is_group: false,
            is_cloud: false,
            is_online: false,
            pinned: false,
            muted: false,
            archived: false,
            e2ee_enabled: false,
            unread_count: 0,
            label_id: None,
            last_message_preview: String::new(),
            last_message_sender: String::new(),
            last_message_time_ms: 1700000000000,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        }
    }

    #[test]
    fn test_all_89_tables_created() {
        let db = ZaloStorage::open_in_memory("test-seed").unwrap();
        let n = db.count_tables().unwrap();
        assert_eq!(n, TABLE_COUNT_EXPECTED, "expected all 89 recovered tables");
    }

    #[test]
    fn test_encrypted_messages_and_vietnamese_fts5_performance() {
        let db = ZaloStorage::open_in_memory("perf-seed").unwrap();
        let conv = Conversation {
            id: "u100".into(),
            title: "Nguyễn Minh Tuấn".into(),
            avatar_url: String::new(),
            is_group: false,
            is_cloud: false,
            is_online: true,
            pinned: true,
            muted: false,
            archived: false,
            e2ee_enabled: true,
            unread_count: 2,
            label_id: Some(1),
            last_message_preview: "Xin chào".into(),
            last_message_sender: "Tuấn".into(),
            last_message_time_ms: 1700000000000,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        };
        db.upsert_conversation(&conv).unwrap();

        let mut batch = Vec::with_capacity(2000);
        for i in 0..2000 {
            let content = if i == 1337 {
                "Báo cáo hiệu suất hệ thống Rust trên Linux tuyệt vời!".to_string()
            } else {
                format!("Tin nhắn thử nghiệm số {i} trong hội thoại Zalo")
            };
            batch.push(Message {
                msg_id: format!("m_{i}"),
                cli_msg_id: format!("c_{i}"),
                conv_id: "u100".into(),
                from_uid: "u100".into(),
                sender_name: "Nguyễn Minh Tuấn".into(),
                msg_type: 1,
                content,
                timestamp_ms: 1700000000000 + i as i64 * 1000,
                status: 3,
                is_outgoing: i % 2 == 0,
                is_recalled: false,
                is_starred: i == 1337,
                is_pinned: false,
                e2ee_status: 0,
                quote: None,
                mentions: vec![],
                reactions: vec![],
                attachment: None,
                poll: None,
                sticker_id: None,
                ttl_secs: 0,
            });
        }
        db.upsert_messages_batch(&batch).unwrap();
        assert_eq!(db.count_messages().unwrap(), 2000);

        let (hits, us) = db.search_messages("bao cao hieu suat", None, 20).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "m_1337");
        assert!(hits[0].snippet.contains("Rust trên Linux"));
        assert!(us < 50_000.0, "FTS5 search too slow: {us}us");

        let raw_col: String = db
            .conn
            .lock()
            .query_row("SELECT message FROM message WHERE msgId = 'm_1337'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(raw_col.starts_with("v1:"));
        assert!(!raw_col.contains("Linux"));

        let (page, _) = db.get_messages("u100", 50, None).unwrap();
        assert_eq!(page.len(), 50);
        assert_eq!(page.last().unwrap().msg_id, "m_1999");
    }

    #[test]
    fn test_reaction_add_multi_icon_and_removal_persists_across_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "zalo_storage_react_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("zalo.db");

        {
            let db = ZaloStorage::open(&db_path, "seed-react").unwrap();
            let mut m = make_msg("m_react", "c1", 1000, "Hello reactions");
            m.reactions = vec![
                Reaction {
                    msg_id: "m_react".into(),
                    user_id: "u1".into(),
                    icon: "❤️".into(),
                    count: 1,
                },
                Reaction {
                    msg_id: "m_react".into(),
                    user_id: "u1".into(),
                    icon: "😂".into(),
                    count: 2,
                },
            ];
            db.upsert_message(&m).unwrap();

            let loaded = db.get_message_by_id("m_react").unwrap().unwrap();
            assert_eq!(loaded.reactions.len(), 2);

            m.reactions.retain(|r| r.icon == "❤️");
            db.upsert_message(&m).unwrap();
        }

        {
            let db = ZaloStorage::open(&db_path, "seed-react").unwrap();
            assert_eq!(db.count_tables().unwrap(), TABLE_COUNT_EXPECTED);
            let loaded = db.get_message_by_id("m_react").unwrap().unwrap();
            assert_eq!(loaded.reactions.len(), 1);
            assert_eq!(loaded.reactions[0].icon, "❤️");

            let mut m = loaded;
            m.reactions.clear();
            db.upsert_message(&m).unwrap();
        }

        {
            let db = ZaloStorage::open(&db_path, "seed-react").unwrap();
            let loaded = db.get_message_by_id("m_react").unwrap().unwrap();
            assert!(loaded.reactions.is_empty());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_delete_message_and_conversation_leave_zero_orphans() {
        let db = ZaloStorage::open_in_memory("del-seed").unwrap();
        db.upsert_conversation(&make_conv("c1", "Chat One")).unwrap();

        let mut m = make_msg("m1", "c1", 1000, "Tin nhắn bí mật cần xóa");
        m.is_starred = true;
        m.reactions.push(Reaction {
            msg_id: "m1".into(),
            user_id: "u1".into(),
            icon: "👍".into(),
            count: 1,
        });
        m.quote = Some(QuoteRef {
            msg_id: "m0".into(),
            cli_msg_id: "cli_m0".into(),
            from_uid: "u2".into(),
            sender_name: "Bob".into(),
            preview: "Prior".into(),
            msg_type: 1,
            ts_ms: 900,
        });
        m.mentions.push(Mention {
            uid: "u2".into(),
            pos: 0,
            len: 4,
            display_name: "Bob".into(),
        });
        m.ttl_secs = 60;
        db.upsert_message(&m).unwrap();

        assert_eq!(db.search_messages_fts("bi mat", None, 10).unwrap().len(), 1);
        assert_eq!(db.list_starred_messages(Some("c1"), 10).unwrap().len(), 1);

        db.delete_message("m1").unwrap();
        assert!(db.get_message_by_id("m1").unwrap().is_none());
        assert!(db.search_messages_fts("bi mat", None, 10).unwrap().is_empty());
        assert!(db.list_starred_messages(Some("c1"), 10).unwrap().is_empty());

        let conn = db.conn.lock();
        for tbl in ["reaction", "star_message", "TTLItem", "Quotes", "mention"] {
            let cnt: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {tbl}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(cnt, 0, "orphan left in {tbl}");
        }
        drop(conn);

        let mut m2 = make_msg("m2", "c1", 2000, "Another message");
        m2.is_starred = true;
        m2.reactions.push(Reaction {
            msg_id: "m2".into(),
            user_id: "u1".into(),
            icon: "❤️".into(),
            count: 1,
        });
        db.upsert_message(&m2).unwrap();
        db.delete_conversation("c1").unwrap();
        let conn = db.conn.lock();
        for tbl in ["conversation", "message", "reaction", "star_message", "unread_conv"] {
            let cnt: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {tbl}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(cnt, 0, "orphan left in {tbl} after delete_conversation");
        }
    }

    #[test]
    fn test_composite_pagination_same_millisecond_zero_dropped() {
        let db = ZaloStorage::open_in_memory("page-seed").unwrap();
        let same_ts = 1_700_000_555_000i64;
        let msgs: Vec<Message> = (1..=5)
            .map(|i| make_msg(&format!("msg_{i:02}"), "c_same", same_ts, &format!("Body {i}")))
            .collect();
        db.upsert_messages_batch(&msgs).unwrap();

        let (p1, _) = db.get_messages_before("c_same", None, None, 2).unwrap();
        assert_eq!(
            p1.iter().map(|m| m.msg_id.as_str()).collect::<Vec<_>>(),
            vec!["msg_04", "msg_05"]
        );

        let (p2, _) = db
            .get_messages_before("c_same", Some(p1[0].timestamp_ms), Some(&p1[0].msg_id), 2)
            .unwrap();
        assert_eq!(
            p2.iter().map(|m| m.msg_id.as_str()).collect::<Vec<_>>(),
            vec!["msg_02", "msg_03"]
        );

        let (p3, _) = db
            .get_messages_before("c_same", Some(p2[0].timestamp_ms), Some(&p2[0].msg_id), 2)
            .unwrap();
        assert_eq!(
            p3.iter().map(|m| m.msg_id.as_str()).collect::<Vec<_>>(),
            vec!["msg_01"]
        );

        let mut collected: Vec<String> = Vec::new();
        collected.extend(p3.into_iter().map(|m| m.msg_id));
        collected.extend(p2.into_iter().map(|m| m.msg_id));
        collected.extend(p1.into_iter().map(|m| m.msg_id));
        assert_eq!(
            collected,
            vec!["msg_01", "msg_02", "msg_03", "msg_04", "msg_05"]
        );
    }

    #[test]
    fn test_friend_alias_clearing_and_conversation_online_presence() {
        let db = ZaloStorage::open_in_memory("friend-seed").unwrap();
        let mut f = Friend {
            user_id: "u_lan".into(),
            display_name: "Trần Thị Lan".into(),
            alias: Some("Chị Lan".into()),
            phone: "0909123456".into(),
            avatar_url: String::new(),
            status_text: String::new(),
            is_online: true,
            last_online_ms: 1700000000000,
            is_close_friend: true,
            is_blocked: false,
        };
        db.upsert_friend(&f).unwrap();
        assert_eq!(
            db.get_friend("u_lan").unwrap().unwrap().alias.as_deref(),
            Some("Chị Lan")
        );

        f.alias = None;
        db.upsert_friend(&f).unwrap();
        assert_eq!(db.get_friend("u_lan").unwrap().unwrap().alias, None);

        let conv = make_conv("u_lan", "Trần Thị Lan");
        db.upsert_conversation(&conv).unwrap();
        let convs = db.list_conversations().unwrap();
        assert_eq!(convs.len(), 1);
        assert!(convs[0].is_online, "1:1 conversation lost is_online presence");

        db.set_friend_blocked("u_lan", true).unwrap();
        assert_eq!(db.list_blocked_friends().unwrap().len(), 1);
        db.set_friend_is_oa("u_lan", true).unwrap();
        assert!(db.get_friend_meta("u_lan").unwrap().is_oa);
        db.delete_friend("u_lan").unwrap();
        assert!(db.get_friend("u_lan").unwrap().is_none());
    }

    #[test]
    fn test_full_e2ee_tables_persistence() {
        let db = ZaloStorage::open_in_memory("e2ee-seed").unwrap();

        let ident = StoredE2eeIdentity {
            user_id: "me_1".into(),
            identity_id: "id_abc".into(),
            registration_id: 4242,
            public_key: vec![1, 2, 3, 4],
            private_key: vec![5, 6, 7, 8],
        };
        db.save_e2ee_identity(&ident).unwrap();
        assert_eq!(db.load_e2ee_identity("me_1").unwrap(), Some(ident));

        let prekeys = vec![
            StoredE2eePreKey {
                prekey_id: 1,
                public_key: vec![10, 11],
                private_key: vec![12, 13],
            },
            StoredE2eePreKey {
                prekey_id: 2,
                public_key: vec![20, 21],
                private_key: vec![22, 23],
            },
        ];
        db.save_e2ee_prekeys("me_1", &prekeys).unwrap();
        db.save_e2ee_prekeys("me_1", &prekeys).unwrap();
        assert_eq!(db.load_e2ee_prekeys("me_1").unwrap().len(), 2);
        assert!(db.delete_e2ee_prekey("me_1", 1).unwrap());
        assert_eq!(db.load_e2ee_prekeys("me_1").unwrap().len(), 1);

        let spk = StoredE2eeSignedPreKey {
            signed_prekey_id: 9,
            public_key: vec![30, 31],
            private_key: vec![32, 33],
            signature: vec![34, 35, 36],
        };
        db.save_e2ee_signed_prekey("me_1", &spk).unwrap();
        assert_eq!(db.load_e2ee_signed_prekey("me_1").unwrap(), Some(spk));

        db.save_e2ee_session("peer_9", b"ratchet-bytes").unwrap();
        assert_eq!(db.load_e2ee_sessions().unwrap().len(), 1);
        assert!(db.delete_e2ee_session("peer_9").unwrap());
        assert!(db.load_e2ee_sessions().unwrap().is_empty());

        db.save_e2ee_group("g_1", b"sender-key-blob").unwrap();
        assert_eq!(
            db.load_e2ee_groups().unwrap(),
            vec![("g_1".into(), b"sender-key-blob".to_vec())]
        );

        db.save_e2ee_metadata("meta_k", r#"{"v":2}"#).unwrap();
        assert_eq!(
            db.load_e2ee_metadata("meta_k").unwrap().as_deref(),
            Some(r#"{"v":2}"#)
        );

        db.save_device_list("peer_9", r#"["dev1","dev2"]"#).unwrap();
        assert_eq!(
            db.load_device_list("peer_9").unwrap().as_deref(),
            Some(r#"["dev1","dev2"]"#)
        );

        db.save_e2ee_deciphered("m_e2ee", "peer_9", "Nội dung mật").unwrap();
        assert_eq!(
            db.load_e2ee_deciphered("m_e2ee").unwrap().as_deref(),
            Some("Nội dung mật")
        );

        assert!(!db.has_e2ee_hash("sha256_deadbeef").unwrap());
        db.record_e2ee_hash("sha256_deadbeef", "m_e2ee").unwrap();
        assert!(db.has_e2ee_hash("sha256_deadbeef").unwrap());
    }

    #[test]
    fn test_board_topics_friend_requests_polls_labels_ttl_drafts_flags_and_reset() {
        let db = ZaloStorage::open_in_memory("crud-seed").unwrap();
        db.upsert_conversation(&make_conv("g_1", "Nhóm Rust")).unwrap();

        db.update_conversation_draft("g_1", "Đang gõ dở...").unwrap();
        db.set_conversation_flags(
            "g_1",
            &ConversationFlagsUpdate {
                pinned: Some(true),
                muted: Some(true),
                archived: Some(true),
                hidden: Some(true),
                is_other_tab: Some(true),
                unread_marked: Some(true),
                label_id: Some(Some(3)),
                label_ids: Some(vec![3, 5]),
                pinned_msg_id: Some(Some("pm1".into())),
                pinned_msg_ids: Some(vec!["pm1".into(), "pm2".into()]),
                auto_delete_ttl_secs: Some(3600),
                ..Default::default()
            },
        )
        .unwrap();
        let conv = db.list_conversations().unwrap().pop().unwrap();
        assert_eq!(conv.draft_text, "Đang gõ dở...");
        assert!(conv.pinned && conv.muted && conv.archived);
        assert_eq!(conv.label_id, Some(3));
        assert_eq!(conv.pinned_msg_id.as_deref(), Some("pm1"));
        assert_eq!(conv.auto_delete_ttl_secs, 3600);
        let meta = db.get_conversation_meta("g_1").unwrap();
        assert!(meta.hidden && meta.is_other_tab && meta.unread_marked);
        assert_eq!(meta.label_ids, vec![3, 5]);
        assert_eq!(meta.pinned_msg_ids, vec!["pm1", "pm2"]);

        db.upsert_conversation(&conv).unwrap();
        let meta_after = db.get_conversation_meta("g_1").unwrap();
        assert_eq!(meta_after, meta);

        let topic = BoardTopic {
            id: "t1".into(),
            conv_id: "g_1".into(),
            title: "Họp tuần".into(),
            body: "Review PR".into(),
            author_name: "An".into(),
            is_reminder: true,
            reminder_ms: Some(1_700_005_000_000),
            created_ms: 1_700_000_000_000,
        };
        db.upsert_board_topic(&topic).unwrap();
        assert_eq!(db.list_board_topics(Some("g_1")).unwrap().len(), 1);
        db.delete_board_topic("t1").unwrap();
        assert!(db.list_board_topics(Some("g_1")).unwrap().is_empty());

        let req = FriendRequest {
            user_id: "u_new".into(),
            display_name: "Lê Văn Mới".into(),
            avatar_url: String::new(),
            message: "Kết bạn nhé!".into(),
            created_ms: 1_700_000_000_000,
            is_incoming: true,
        };
        db.upsert_friend_request(&req).unwrap();
        assert_eq!(db.list_friend_requests().unwrap().len(), 1);
        db.delete_friend_request("u_new").unwrap();
        assert!(db.list_friend_requests().unwrap().is_empty());

        let poll = Poll {
            id: "poll_1".into(),
            conv_id: "g_1".into(),
            question: "Ăn trưa món gì?".into(),
            creator_id: "u1".into(),
            creator_name: "An".into(),
            options: vec![
                PollOption {
                    id: "o1".into(),
                    text: "Phở bò".into(),
                    voter_ids: vec!["u1".into()],
                },
                PollOption {
                    id: "o2".into(),
                    text: "Bún chả".into(),
                    voter_ids: vec![],
                },
            ],
            allow_multi_choice: false,
            anonymous: false,
            closed: false,
            created_ms: 1_700_000_000_000,
            expire_ms: None,
        };
        db.upsert_poll(&poll).unwrap();
        assert_eq!(db.get_poll("poll_1").unwrap().unwrap().question, "Ăn trưa món gì?");
        assert_eq!(db.list_polls_for_conv("g_1").unwrap().len(), 1);

        db.upsert_label(&ConvLabel {
            id: 3,
            name: "Công việc".into(),
            color_rgb: [255, 0, 0],
        })
        .unwrap();
        assert_eq!(db.list_labels().unwrap().len(), 1);
        db.delete_label(3).unwrap();
        assert!(db.list_labels().unwrap().is_empty());
        assert_eq!(db.list_conversations().unwrap()[0].label_id, None);

        let pack = StickerCategory {
            id: 101,
            name: "Mèo béo".into(),
            stickers: vec![StickerItem {
                id: "stk_1".into(),
                cate_id: 101,
                sticker_type: 1,
                label: "Hi".into(),
                emoji_fallback: "👋".into(),
                url: None,
            }],
        };
        db.upsert_sticker_pack(&pack).unwrap();
        assert_eq!(db.list_sticker_packs().unwrap().len(), 1);
        db.record_sticker_usage("stk_1").unwrap();
        db.record_sticker_usage("stk_1").unwrap();
        assert_eq!(db.list_recent_sticker_ids(5).unwrap(), vec!["stk_1"]);

        let zc = ZCloudItem {
            id: "zc1".into(),
            title: "Hợp đồng.pdf".into(),
            item_type: "file".into(),
            local_path: Some("/tmp/hd.pdf".into()),
            url: Some("https://zcloud.zalo.me/1".into()),
            size_bytes: 1024,
            status: 1,
            created_ms: 1000,
        };
        db.upsert_zcloud_item(&zc).unwrap();
        assert_eq!(db.list_zcloud_items().unwrap(), vec![zc]);

        db.save_msg_receipt(&ConvMsgReceipt {
            conv_id: "g_1".into(),
            last_delivered_id: Some("m10".into()),
            last_seen_id: Some("m9".into()),
            data: None,
        })
        .unwrap();
        assert_eq!(db.load_msg_receipts().unwrap().len(), 1);

        let gap_id = db.save_missing_range("g_1", "m1", "m5").unwrap();
        assert_eq!(db.list_missing_ranges(Some("g_1")).unwrap().len(), 1);
        db.delete_missing_range(gap_id).unwrap();
        assert!(db.list_missing_ranges(Some("g_1")).unwrap().is_empty());

        let ai = AiTranslationSettings {
            conv_id: "g_1".into(),
            target_lang: "en".into(),
            auto_translate: true,
        };
        db.save_ai_translation_settings(&ai).unwrap();
        assert_eq!(db.load_ai_translation_settings("g_1").unwrap(), Some(ai));

        let mut m_exp = make_msg("m_exp", "g_1", 1_000, "Tự hủy sớm");
        m_exp.ttl_secs = 5;
        let mut m_keep = make_msg("m_keep", "g_1", 1_000, "Chưa hết hạn");
        m_keep.ttl_secs = 60;
        db.upsert_messages_batch(&[m_exp, m_keep]).unwrap();

        let purged = db.purge_expired_ttl_messages(10_000).unwrap();
        assert_eq!(purged, vec!["m_exp".to_string()]);
        assert!(db.get_message_by_id("m_exp").unwrap().is_none());
        assert!(db.get_message_by_id("m_keep").unwrap().is_some());

        let mut settings = AppSettings::default();
        settings.theme = AppTheme::Dark;
        settings.language = Language::English;
        db.save_settings(&settings).unwrap();
        db.clear_user_data().unwrap();
        assert!(db.list_conversations().unwrap().is_empty());
        assert_eq!(db.count_messages().unwrap(), 0);
        let reloaded_settings = db.load_settings().unwrap();
        assert_eq!(reloaded_settings.theme, AppTheme::Dark);
        assert_eq!(reloaded_settings.language, Language::English);
    }

    #[test]
    fn test_rich_fts5_filtered_search_and_recalled_exclusion() {
        let db = ZaloStorage::open_in_memory("fts-rich-seed").unwrap();

        let mut m_file = make_msg("m_file", "c1", 10_000, "");
        m_file.from_uid = "u_alice".into();
        m_file.sender_name = "Alice Nguyễn".into();
        m_file.msg_type = msg_type::FILE;
        m_file.attachment = Some(Attachment {
            id: "att_1".into(),
            name: "Hợp_Đồng_Dự_Án_2026.pdf".into(),
            mime_type: "application/pdf".into(),
            size_bytes: 2048,
            url: Some("https://cdn.zalo.me/files/hopdong2026.pdf".into()),
            thumb_url: None,
            local_path: Some("/home/user/hd.pdf".into()),
            width: None,
            height: None,
            duration_secs: None,
            ocr_text: Some("Chữ ký giám đốc Nguyễn Văn Hùng".into()),
            transfer_progress: None,
            group_layout_id: None,
            id_in_group: None,
            total_item_in_group: None,
        });

        let mut m_link = make_msg(
            "m_link",
            "c1",
            20_000,
            "Xem tài liệu tại https://docs.zalo-rust.dev/parity nhé!",
        );
        m_link.from_uid = "u_bob".into();
        m_link.sender_name = "Trần Bob".into();
        m_link.msg_type = msg_type::LINK_CLIENT;

        let mut m_poll = make_msg("m_poll", "c2", 30_000, "");
        m_poll.from_uid = "u_alice".into();
        m_poll.sender_name = "Alice Nguyễn".into();
        m_poll.msg_type = msg_type::POLL;
        m_poll.poll = Some(Poll {
            id: "p_lunch".into(),
            conv_id: "c2".into(),
            question: "Lịch du lịch Đà Nẵng".into(),
            creator_id: "u_alice".into(),
            creator_name: "Alice Nguyễn".into(),
            options: vec![PollOption {
                id: "o1".into(),
                text: "Tháng bảy đi biển Mỹ Khê".into(),
                voter_ids: vec![],
            }],
            allow_multi_choice: false,
            anonymous: false,
            closed: false,
            created_ms: 30_000,
            expire_ms: None,
        });

        let mut m_phrase = make_msg("m_phrase", "c1", 40_000, "Báo cáo doanh thu quý bốn");
        m_phrase.from_uid = "u_alice".into();

        db.upsert_messages_batch(&[m_file, m_link, m_poll, m_phrase])
            .unwrap();

        let f_hits = db.search_messages_fts("hop dong du an", None, 10).unwrap();
        assert_eq!(f_hits.len(), 1);
        assert_eq!(f_hits[0].id, "m_file");
        assert_eq!(f_hits[0].kind, SearchResultKind::File);

        let ocr_hits = db.search_messages_fts("giam doc hung", None, 10).unwrap();
        assert_eq!(ocr_hits.len(), 1);
        assert_eq!(ocr_hits[0].id, "m_file");

        let link_hits = db.search_messages_fts("zalo rust dev parity", None, 10).unwrap();
        assert_eq!(link_hits.len(), 1);
        assert_eq!(link_hits[0].id, "m_link");
        let mfl = db.list_conv_media_files_links("c1", 10).unwrap();
        assert_eq!(mfl.files.len(), 1);
        assert_eq!(mfl.links.len(), 1);

        let poll_hits = db.search_messages_fts("bien my khe", None, 10).unwrap();
        assert_eq!(poll_hits.len(), 1);
        assert_eq!(poll_hits[0].id, "m_poll");

        let filtered = db
            .search_messages_filtered(
                "bao cao",
                &SearchFilter {
                    conv_id: Some("c1".into()),
                    from_uid: Some("u_alice".into()),
                    msg_types: vec![msg_type::TEXT],
                    time_from: Some(35_000),
                    time_to: Some(45_000),
                    phrase_prefix: true,
                },
                10,
            )
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "m_phrase");

        let reversed_phrase = db
            .search_messages_filtered(
                "doanh thu bao cao",
                &SearchFilter {
                    phrase_prefix: true,
                    ..Default::default()
                },
                10,
            )
            .unwrap();
        assert!(reversed_phrase.is_empty());

        assert!(db.update_message_status("m_phrase", msg_type::STATUS_SEEN).unwrap());
        assert_eq!(
            db.get_message_by_cli_msg_id("cli_m_phrase")
                .unwrap()
                .unwrap()
                .status,
            msg_type::STATUS_SEEN
        );
        assert!(db.mark_message_recalled("m_phrase").unwrap());
        assert!(db.search_messages_fts("doanh thu", None, 10).unwrap().is_empty());
    }

    #[test]
    fn test_rekey_cipher_and_zalo_pc_v0_v1_secure_ls_interop() {
        let db = ZaloStorage::open_in_memory("initial-imei-seed").unwrap();
        db.set_secret("k1", "secret-before-login").unwrap();
        let m_before = make_msg("m_before", "c1", 1000, "Tin nhắn trước khi rekey");
        db.upsert_message(&m_before).unwrap();

        let dkey = "dkey_zalo_pc_26_11_12";
        db.rekey_cipher(dkey);

        assert_eq!(
            db.get_secret("k1").unwrap().as_deref(),
            Some("secret-before-login")
        );
        assert_eq!(
            db.get_message_by_id("m_before").unwrap().unwrap().content,
            "Tin nhắn trước khi rekey"
        );

        let m_after = make_msg("m_after", "c1", 2000, "Tin nhắn sau khi rekey");
        db.upsert_message(&m_after).unwrap();
        assert_eq!(
            db.get_message_by_id("m_after").unwrap().unwrap().content,
            "Tin nhắn sau khi rekey"
        );

        let v1_web = ZaloDbAesV1WebCrypto::new(dkey)
            .encrypt_str("Zalo PC WebCrypto message")
            .unwrap();
        let v1_sync = ZaloDbAesV1SyncCompat::new(dkey)
            .encrypt_str("Zalo PC SyncCompat message")
            .unwrap();
        let v0_xor = ZaloDbBasicCipher::new(dkey)
            .unwrap()
            .encrypt_str("Zalo PC Basic v0")
            .unwrap();
        let z_ecrp = ZaloSecureLocalStorageCipher::new(dkey)
            .unwrap()
            .encrypt("session_token_value")
            .unwrap();

        assert_eq!(db.decrypt_field(&v1_web).unwrap(), "Zalo PC WebCrypto message");
        assert_eq!(db.decrypt_field(&v1_sync).unwrap(), "Zalo PC SyncCompat message");
        assert_eq!(db.decrypt_field(&z_ecrp).unwrap(), "session_token_value");
        assert_eq!(db.decrypt_zalo_pc_v1(&v1_web).unwrap(), "Zalo PC WebCrypto message");
        assert_eq!(db.decrypt_zalo_pc_v1(&v1_sync).unwrap(), "Zalo PC SyncCompat message");
        assert_eq!(db.decrypt_zalo_pc_v0(&v0_xor).unwrap(), "Zalo PC Basic v0");
        assert_eq!(
            db.decrypt_zalo_pc_secure_ls(&z_ecrp).unwrap(),
            "session_token_value"
        );
        assert_eq!(db.decrypt_field("legacy plaintext").unwrap(), "legacy plaintext");
    }

    #[test]
    fn test_in_place_migration_from_legacy_schema_preserves_89_tables() {
        let dir = std::env::temp_dir().join(format!(
            "zalo_storage_migr_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("legacy.db");

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(SCHEMA_SQL).unwrap();
            conn.execute_batch(
                "DROP TABLE conversation;
                 CREATE TABLE conversation (
                     userId TEXT PRIMARY KEY,
                     title TEXT DEFAULT '',
                     avatarUrl TEXT DEFAULT '',
                     localType INTEGER DEFAULT 0,
                     outside INTEGER DEFAULT 0,
                     isGroup INTEGER DEFAULT 0,
                     isCloud INTEGER DEFAULT 0,
                     firstSmsLocalId TEXT,
                     respondedByMe INTEGER DEFAULT 0,
                     numMsg INTEGER DEFAULT 0,
                     infoCheckSearch TEXT,
                     syncFromMobile INTEGER DEFAULT 0,
                     lastActionId TEXT,
                     lastSmsLocalId TEXT,
                     lastPreview TEXT DEFAULT '',
                     lastSender TEXT DEFAULT '',
                     lastTimeMs INTEGER DEFAULT 0,
                     topOut TEXT,
                     topOutImprTimeOut TEXT,
                     topOutTimeOut TEXT,
                     pinned INTEGER DEFAULT 0,
                     muted INTEGER DEFAULT 0,
                     archived INTEGER DEFAULT 0,
                     e2eeEnabled INTEGER DEFAULT 0,
                     label INTEGER,
                     pinnedMsgId TEXT,
                     draftText TEXT DEFAULT '',
                     autoDeleteTtl INTEGER DEFAULT 0,
                     preLastSmsLocalId TEXT
                 );
                 INSERT INTO conversation(userId, title) VALUES ('c1', 'Legacy Chat');
                 DROP TABLE friend;
                 CREATE TABLE friend (
                     userId TEXT PRIMARY KEY,
                     name TEXT,
                     firstName TEXT,
                     lastName TEXT,
                     phone TEXT DEFAULT '',
                     avatarUrl TEXT DEFAULT '',
                     statusText TEXT DEFAULT '',
                     isOnline INTEGER DEFAULT 0,
                     lastOnlineMs INTEGER DEFAULT 0,
                     isCloseFriend INTEGER DEFAULT 0
                 );
                 INSERT INTO friend(userId, name, isOnline) VALUES ('u1', 'Tuấn', 1);
                 DROP TABLE reaction;
                 CREATE TABLE reaction (msgId TEXT, userId TEXT, reaction TEXT, count INTEGER DEFAULT 1, PRIMARY KEY (msgId, userId));
                 INSERT INTO reaction(msgId, userId, reaction, count) VALUES ('m1', 'u1', '❤️', 1);
                 DROP TABLE message_fts;
                 CREATE VIRTUAL TABLE message_fts USING fts5(msgId UNINDEXED, convId UNINDEXED, senderFolded, contentFolded, timestampMs UNINDEXED, tokenize='unicode61');
                 INSERT INTO message(msgId, toUid, fromUid, dName, msgType, message, localDttm, isRecalled)
                 VALUES ('m1', 'c1', 'u1', 'Tuấn', 1, 'Báo cáo cũ cần migrate', 1000, 0);",
            )
            .unwrap();
        }

        {
            let db = ZaloStorage::open(&db_path, "migr-seed").unwrap();
            assert_eq!(db.count_tables().unwrap(), TABLE_COUNT_EXPECTED);

            db.save_conversation_meta(
                "c1",
                &ConversationMeta {
                    hidden: true,
                    is_other_tab: true,
                    pinned_msg_ids: vec!["m1".into()],
                    label_ids: vec![2],
                    unread_marked: true,
                },
            )
            .unwrap();
            assert!(db.get_conversation_meta("c1").unwrap().hidden);
            db.set_friend_is_oa("u1", true).unwrap();
            assert!(db.get_friend_meta("u1").unwrap().is_oa);

            db.upsert_reaction(&Reaction {
                msg_id: "m1".into(),
                user_id: "u1".into(),
                icon: "🔥".into(),
                count: 1,
            })
            .unwrap();
            let msg = db.get_message_by_id("m1").unwrap().unwrap();
            assert_eq!(msg.reactions.len(), 2);

            let hits = db.search_messages_fts("bao cao cu", None, 10).unwrap();
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].id, "m1");
        }

        {
            let db = ZaloStorage::open(&db_path, "migr-seed").unwrap();
            assert_eq!(db.count_tables().unwrap(), TABLE_COUNT_EXPECTED);
            assert_eq!(db.get_message_by_id("m1").unwrap().unwrap().reactions.len(), 2);
            assert!(db.get_conversation_meta("c1").unwrap().hidden);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pragmas_secondary_indexes_and_control_zalo_rust_queries() {
        let dir = std::env::temp_dir().join(format!(
            "zalo_storage_pragma_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("zalo_v26.db");

        let db = ZaloStorage::open(&db_path, "pragma-seed").unwrap();
        db.save_settings(&AppSettings::default()).unwrap();
        db.upsert_conversation(&make_conv("c1", "Verify Conv")).unwrap();
        db.upsert_message(&make_msg("m1", "c1", 1000, "Kiểm tra FTS5")).unwrap();
        db.upsert_todo(&TodoItem {
            id: "td1".into(),
            title: "Task 1".into(),
            description: String::new(),
            creator_id: "me".into(),
            assignee_ids: vec![],
            conv_id: Some("c1".into()),
            due_ms: Some(2000),
            done: false,
            priority: 1,
            created_ms: 1000,
        })
        .unwrap();

        let conn = db.conn.lock();
        let jmode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(jmode.to_lowercase(), "wal");
        let jlimit: i64 = conn
            .query_row("PRAGMA journal_size_limit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(jlimit, 536_870_912);
        let wal_ckpt: i64 = conn
            .query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0))
            .unwrap();
        assert_eq!(wal_ckpt, 500);
        let analysis_lim: i64 = conn
            .query_row("PRAGMA analysis_limit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(analysis_lim, 400);

        let indexes: HashSet<String> = {
            let mut stmt = conn
                .prepare("SELECT name FROM sqlite_master WHERE type='index'")
                .unwrap();
            stmt.query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .filter_map(|x| x.ok())
                .collect()
        };
        for required_idx in [
            "idx_msg_cli",
            "idx_msg_status_ts",
            "idx_msg_conv_type_ts",
            "idx_msg_type_ts",
            "idx_star_ts",
            "idx_reaction_msg",
            "idx_todo_done_due",
            "idx_topic_conv",
            "idx_e2ee_prekey_uid",
            "idx_ttl_expire",
        ] {
            assert!(
                indexes.contains(required_idx),
                "missing secondary index: {required_idx}"
            );
        }

        let tbl_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'message_fts%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tbl_cnt, 89);
        let (cid, cf): (String, String) = conn
            .query_row("SELECT convId, contentFolded FROM message_fts LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(cid, "c1");
        assert_eq!(cf, "kiem tra fts5");
        let (u, e2, lp): (String, i32, String) = conn
            .query_row(
                "SELECT userId, e2eeEnabled, lastPreview FROM conversation LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((u.as_str(), e2, lp.as_str()), ("c1", 0, ""));
        let (uu, uc): (String, i64) = conn
            .query_row("SELECT userId, count FROM unread_conv LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((uu.as_str(), uc), ("c1", 0));
        let (tid, title, done): (String, String, i32) = conn
            .query_row("SELECT id, title, done FROM todo LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!((tid.as_str(), title.as_str(), done), ("td1", "Task 1", 0));
        let settings_json: String = conn
            .query_row("SELECT value FROM meta WHERE key='app_settings_v1'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(settings_json.contains("\"theme\""));

        drop(conn);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_upsert_message_updates_all_mutable_columns_and_star_toggle_and_camelcase_file() {
        let db = ZaloStorage::open_in_memory("mut-seed").unwrap();
        let mut m = make_msg("m_mut", "c1", 1000, "Initial content");
        m.is_starred = true;
        m.is_pinned = true;
        db.upsert_message(&m).unwrap();
        assert_eq!(db.list_starred_messages(Some("c1"), 10).unwrap().len(), 1);
        assert_eq!(db.list_pinned_messages("c1").unwrap().len(), 1);

        m.msg_type = msg_type::FILE;
        m.sender_name = "Trần Minh Đức".into();
        m.content = "Updated content".into();
        m.timestamp_ms = 2500;
        m.cli_msg_id = "cli_updated".into();
        m.status = msg_type::STATUS_READ;
        m.is_pinned = false;
        m.is_starred = false;
        m.ttl_secs = 120;
        m.e2ee_status = msg_type::E2EE;
        m.quote = Some(QuoteRef {
            msg_id: "q1".into(),
            cli_msg_id: "cq1".into(),
            from_uid: "u2".into(),
            sender_name: "Hoa".into(),
            preview: "Quoted".into(),
            msg_type: 1,
            ts_ms: 900,
        });
        m.mentions = vec![Mention {
            uid: "u2".into(),
            pos: 0,
            len: 3,
            display_name: "Hoa".into(),
        }];
        m.attachment = Some(Attachment {
            id: "att_cc".into(),
            name: "BaoCaoQ4Final.pdf".into(),
            mime_type: "application/pdf".into(),
            size_bytes: 4096,
            url: None,
            thumb_url: None,
            local_path: Some("/tmp/BaoCaoQ4Final.pdf".into()),
            width: None,
            height: None,
            duration_secs: None,
            ocr_text: None,
            transfer_progress: None,
            group_layout_id: None,
            id_in_group: None,
            total_item_in_group: None,
        });
        db.upsert_message(&m).unwrap();

        let loaded = db.get_message_by_id("m_mut").unwrap().unwrap();
        assert_eq!(loaded.msg_type, msg_type::FILE);
        assert_eq!(loaded.sender_name, "Trần Minh Đức");
        assert_eq!(loaded.content, "Updated content");
        assert_eq!(loaded.timestamp_ms, 2500);
        assert_eq!(loaded.cli_msg_id, "cli_updated");
        assert_eq!(loaded.status, msg_type::STATUS_READ);
        assert!(!loaded.is_pinned);
        assert!(!loaded.is_starred);
        assert_eq!(loaded.ttl_secs, 120);
        assert_eq!(loaded.e2ee_status, msg_type::E2EE);
        assert!(loaded.quote.is_some());
        assert_eq!(loaded.mentions.len(), 1);
        assert_eq!(
            loaded.attachment.as_ref().and_then(|a| a.local_path.as_deref()),
            Some("/tmp/BaoCaoQ4Final.pdf")
        );
        assert!(db.list_starred_messages(Some("c1"), 10).unwrap().is_empty());
        assert!(db.list_pinned_messages("c1").unwrap().is_empty());

        let hits = db.search_messages_fts("q4 final", None, 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "m_mut");

        let g = Group {
            group_id: "g_del".into(),
            name: "Nhóm Thử Nghiệm".into(),
            avatar_url: String::new(),
            description: "Desc".into(),
            creator_id: "u1".into(),
            member_count: 2,
            members: vec![],
            invite_link: None,
            is_e2ee: false,
            version: 1,
            visibility: 0,
        };
        db.upsert_group(&g).unwrap();
        assert_eq!(db.list_groups().unwrap().len(), 1);
        db.delete_group("g_del").unwrap();
        assert!(db.list_groups().unwrap().is_empty());
    }

    #[test]
    fn test_save_session_after_rekey_survives_cold_reopen_with_imei() {
        let dir = std::env::temp_dir().join(format!(
            "zalo_storage_dkey_reopen_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("zalo_v26.db");
        let imei = "imei-cold-reopen-01";
        let dkey = "dkey-account-secret-01";

        let session = LoginSession {
            uid: "u_99001".into(),
            imei: imei.into(),
            zpw_sek: "sek_token".into(),
            zpw_enk: "enk_token".into(),
            dkey: Some(dkey.into()),
            domain: "zalo.me".into(),
            cookies: HashMap::new(),
            endpoints: zalo_protocol::endpoints::ServiceEndpoints::for_domain("zalo.me"),
            is_demo: false,
            profile: UserProfile {
                uid: "u_99001".into(),
                display_name: "Test User".into(),
                ..Default::default()
            },
        };

        {
            let db = ZaloStorage::open(&db_path, imei).unwrap();
            db.rekey_cipher(dkey);
            db.save_session(&session).unwrap();
            db.upsert_message(&make_msg("m_dkey_1", "c1", 1000, "Tin mật mã hóa bằng dkey"))
                .unwrap();
        }

        {
            let db = ZaloStorage::open(&db_path, imei).unwrap();
            let loaded = db
                .load_session()
                .expect("load_session must decrypt login_session_v1 using base imei")
                .expect("expected persisted session after cold reopen");
            assert_eq!(loaded.uid, "u_99001");
            assert_eq!(loaded.dkey.as_deref(), Some(dkey));

            db.rekey_cipher(loaded.dkey.as_deref().unwrap());
            let msg = db.get_message_by_id("m_dkey_1").unwrap().unwrap();
            assert_eq!(msg.content, "Tin mật mã hóa bằng dkey");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_clear_user_data_resets_cipher_to_base_and_clears_per_account_meta() {
        let base_imei = "imei-base-reset-01";
        let db = ZaloStorage::open_in_memory(base_imei).unwrap();
        db.rekey_cipher("dkey-account-a");

        let ct_account_a = db.encrypt_field("account-a-only-secret").unwrap();
        db.set_meta("session_send2me_id", "s2m_account_a").unwrap();
        db.set_meta("recent_emojis_v1", r#"["🔥","🦀"]"#).unwrap();
        let mut settings = AppSettings::default();
        settings.theme = AppTheme::Dark;
        settings.language = Language::English;
        db.save_settings(&settings).unwrap();

        db.clear_user_data().unwrap();

        assert!(
            db.get_meta("session_send2me_id").unwrap().is_none(),
            "clear_user_data must remove per-account session_send2me_id"
        );
        assert!(
            db.get_meta("recent_emojis_v1").unwrap().is_none(),
            "clear_user_data must remove per-account recent_emojis_v1"
        );
        let kept = db.load_settings().unwrap();
        assert_eq!(kept.theme, AppTheme::Dark);
        assert_eq!(kept.language, Language::English);

        assert!(
            db.decrypt_field(&ct_account_a).is_err(),
            "clear_user_data must drop Account A's dkey from StorageCipher"
        );

        let ct_after_logout = db.encrypt_field("post-logout-plaintext").unwrap();
        let fresh_base = ZaloStorage::open_in_memory(base_imei).unwrap();
        assert_eq!(
            fresh_base
                .decrypt_field(&ct_after_logout)
                .expect("cipher primary must be reset to base imei after clear_user_data"),
            "post-logout-plaintext"
        );
    }

    #[test]
    fn test_fts_rebuilds_plaintext_after_rekey_on_migrated_db() {
        let dir = std::env::temp_dir().join(format!(
            "zalo_storage_fts_rekey_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("zalo_fts_rekey.db");
        let imei = "imei-fts-rekey-seed";
        let dkey = "dkey-fts-rekey-secret";

        {
            let db = ZaloStorage::open(&db_path, imei).unwrap();
            db.rekey_cipher(dkey);
            db.upsert_message(&make_msg(
                "m_fts_dkey",
                "c1",
                5000,
                "Báo cáo bảo mật đã mã hóa",
            ))
            .unwrap();
        }

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "DROP TABLE message_fts;
                 CREATE VIRTUAL TABLE message_fts USING fts5(
                     msgId UNINDEXED,
                     convId UNINDEXED,
                     senderFolded,
                     contentFolded,
                     timestampMs UNINDEXED,
                     tokenize='unicode61'
                 );",
            )
            .unwrap();
        }

        {
            let db = ZaloStorage::open(&db_path, imei).unwrap();
            db.rekey_cipher(dkey);
            let hits = db.search_messages_fts("bao cao bao mat", None, 10).unwrap();
            assert_eq!(
                hits.len(),
                1,
                "rekey_cipher after FTS schema upgrade must rebuild message_fts with decrypted plaintext"
            );
            assert_eq!(hits[0].id, "m_fts_dkey");
            let cipher_hits = db.search_messages_fts("v1", None, 10).unwrap();
            assert!(
                cipher_hits.is_empty(),
                "message_fts must not retain encrypted v1: ciphertext tokens"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_repro_list_friends_and_groups_sort_alphabetically_ignoring_online_status() {
        let db = ZaloStorage::open_in_memory("sort-friends-groups-seed").unwrap();
        let make_friend = |uid: &str, name: &str, online: bool| Friend {
            user_id: uid.into(),
            display_name: name.into(),
            alias: None,
            phone: String::new(),
            avatar_url: String::new(),
            status_text: String::new(),
            is_online: online,
            last_online_ms: 0,
            is_close_friend: false,
            is_blocked: false,
        };
        for f in [
            make_friend("f_duc", "Đức", true),
            make_friend("f_an", "An", false),
            make_friend("f_dung", "Dũng", false),
            make_friend("f_binh", "Bình", true),
        ] {
            db.upsert_friend(&f).unwrap();
        }
        let friend_ids: Vec<String> = db
            .list_friends()
            .unwrap()
            .into_iter()
            .map(|f| f.user_id)
            .collect();
        assert_eq!(
            friend_ids,
            vec!["f_an", "f_binh", "f_dung", "f_duc"],
            "list_friends must sort alphabetically by Vietnamese name (not isOnline DESC)"
        );

        for (gid, gname) in [
            ("g_duc", "Đức Team"),
            ("g_dung", "Dũng Team"),
            ("g_an", "An Team"),
        ] {
            db.upsert_group(&Group {
                group_id: gid.into(),
                name: gname.into(),
                avatar_url: String::new(),
                description: String::new(),
                creator_id: String::new(),
                member_count: 1,
                members: vec![],
                invite_link: None,
                is_e2ee: false,
                version: 1,
                visibility: 0,
            })
            .unwrap();
        }
        let group_ids: Vec<String> = db
            .list_groups()
            .unwrap()
            .into_iter()
            .map(|g| g.group_id)
            .collect();
        assert_eq!(
            group_ids,
            vec!["g_an", "g_dung", "g_duc"],
            "list_groups must sort cleanly in Vietnamese alphabetical order"
        );
    }

    #[test]
    fn test_latest_msg_ids_by_conversation_covers_all_convs_and_prefers_numeric() {
        let db = ZaloStorage::open_in_memory("latest-msg-ids-seed").unwrap();
        db.upsert_message(&make_msg("1001", "c_one", 1000, "old"))
            .unwrap();
        db.upsert_message(&make_msg("1009", "c_one", 2000, "newer"))
            .unwrap();
        db.upsert_message(&make_msg("msg_3000_99", "c_one", 3000, "local failed"))
            .unwrap();
        db.upsert_message(&make_msg("9999", "g_two", 5000, "tie a"))
            .unwrap();
        db.upsert_message(&make_msg("10000", "g_two", 5000, "tie b"))
            .unwrap();
        db.upsert_message(&make_msg("local_only_1", "c_local", 1000, "a"))
            .unwrap();
        db.upsert_message(&make_msg("local_only_2", "c_local", 2000, "b"))
            .unwrap();

        let latest = db.latest_msg_ids_by_conversation().unwrap();
        assert_eq!(
            latest,
            vec![
                ("c_local".to_string(), "local_only_2".to_string()),
                ("c_one".to_string(), "1009".to_string()),
                ("g_two".to_string(), "10000".to_string()),
            ]
        );
    }

    #[test]
    fn test_data_rev_and_has_ttl_messages_track_mutations() {
        let db = ZaloStorage::open_in_memory("data-rev-seed").unwrap();
        let mut rev = db.data_rev();
        assert!(rev >= 1, "initial data_rev must be >= 1");
        assert!(
            !db.has_ttl_messages(),
            "empty database must report has_ttl_messages == false"
        );

        db.upsert_conversation(&make_conv("c_rev", "Rev Chat"))
            .unwrap();
        let next = db.data_rev();
        assert!(next > rev, "upsert_conversation must increment data_rev");
        rev = next;

        let mut msg = make_msg("m_rev_1", "c_rev", 1000, "hello");
        db.upsert_message(&msg).unwrap();
        let next = db.data_rev();
        assert!(next > rev, "upsert_message must increment data_rev");
        rev = next;

        msg.is_pinned = true;
        db.upsert_message(&msg).unwrap();
        let next = db.data_rev();
        assert!(next > rev, "pinning a message must increment data_rev");
        rev = next;

        let poll = Poll {
            id: "poll_rev_1".into(),
            conv_id: "c_rev".into(),
            question: "Lunch?".into(),
            creator_id: "u1".into(),
            creator_name: "An".into(),
            options: vec![PollOption {
                id: "opt1".into(),
                text: "Pho".into(),
                voter_ids: vec![],
            }],
            allow_multi_choice: false,
            anonymous: false,
            closed: false,
            created_ms: 2000,
            expire_ms: None,
        };
        db.upsert_poll(&poll).unwrap();
        let next = db.data_rev();
        assert!(next > rev, "upsert_poll must increment data_rev");
        rev = next;

        let friend = Friend {
            user_id: "u_rev".into(),
            display_name: "Binh".into(),
            alias: None,
            phone: "0900000000".into(),
            avatar_url: "https://ava.example/binh.jpg".into(),
            status_text: String::new(),
            is_online: true,
            last_online_ms: 3000,
            is_close_friend: false,
            is_blocked: false,
        };
        db.upsert_friend(&friend).unwrap();
        let next = db.data_rev();
        assert!(next > rev, "upsert_friend must increment data_rev");
        rev = next;

        db.delete_message("m_rev_1").unwrap();
        let next = db.data_rev();
        assert!(next > rev, "delete_message must increment data_rev");
        rev = next;

        assert!(
            !db.has_ttl_messages(),
            "non-TTL writes must keep has_ttl_messages == false"
        );

        let mut ttl_msg = make_msg("m_ttl_1", "c_rev", 5000, "ephemeral");
        ttl_msg.ttl_secs = 5;
        db.upsert_message(&ttl_msg).unwrap();
        assert!(
            db.has_ttl_messages(),
            "inserting a TTL message must set has_ttl_messages == true"
        );
        let next = db.data_rev();
        assert!(next > rev, "TTL upsert_message must increment data_rev");
        rev = next;

        let purged = db.purge_expired_ttl_messages(15_000).unwrap();
        assert_eq!(purged, vec!["m_ttl_1".to_string()]);
        assert!(
            !db.has_ttl_messages(),
            "purging the last TTL message must reset has_ttl_messages == false"
        );
        let next = db.data_rev();
        assert!(
            next > rev,
            "purge_expired_ttl_messages deleting rows must increment data_rev"
        );
        rev = next;

        db.clear_user_data().unwrap();
        assert!(
            db.data_rev() > rev,
            "clear_user_data must increment data_rev"
        );
    }
}
