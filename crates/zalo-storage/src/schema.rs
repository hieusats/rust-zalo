//! Complete 89-table SQLite schema recovered from `main-dist/main.js`,
//! plus high-performance indexes and FTS5 Vietnamese full-text search index.

pub const TABLE_COUNT_EXPECTED: usize = 89;

pub const SCHEMA_SQL: &str = r#"
-- Core metadata & KV
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS metas (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS "async-store" (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS "info-cache" (key TEXT PRIMARY KEY, value TEXT, updatedAt INTEGER);
CREATE TABLE IF NOT EXISTS "retry-cache" (key TEXT PRIMARY KEY, value TEXT, retryCount INTEGER, updatedAt INTEGER);
CREATE TABLE IF NOT EXISTS "db-stchecksum" (key TEXT PRIMARY KEY, checksum TEXT, updatedAt INTEGER);

-- Conversations & messages
CREATE TABLE IF NOT EXISTS conversation (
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

CREATE TABLE IF NOT EXISTS message (
    msgId TEXT PRIMARY KEY,
    cliMsgId TEXT,
    toUid TEXT,
    msgType INTEGER DEFAULT 1,
    sendDttm TEXT,
    message TEXT,
    updateMemberIds TEXT,
    act TEXT,
    action TEXT,
    eventInfo TEXT,
    src INTEGER DEFAULT 0,
    status INTEGER DEFAULT 1,
    notify TEXT,
    mentions TEXT,
    quote TEXT,
    serverTime TEXT,
    fromUid TEXT,
    dName TEXT,
    localDttm INTEGER DEFAULT 0,
    ttl INTEGER DEFAULT 0,
    st INTEGER DEFAULT 0,
    at INTEGER DEFAULT 0,
    cmd INTEGER DEFAULT 0,
    originMsgType TEXT,
    subState INTEGER DEFAULT 0,
    e2eeStatus INTEGER DEFAULT 0,
    sequenseId INTEGER DEFAULT 0,
    isLocalMsgId INTEGER DEFAULT 0,
    isOutgoing INTEGER DEFAULT 0,
    isRecalled INTEGER DEFAULT 0,
    isPinned INTEGER DEFAULT 0,
    properties TEXT,
    originTs TEXT,
    subType INTEGER DEFAULT 0,
    localPath TEXT,
    folderPath TEXT,
    root INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ConvMsgStatus (convId TEXT PRIMARY KEY, lastDeliveredId TEXT, lastSeenId TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS MsgInfo (msgId TEXT PRIMARY KEY, convId TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS MsgUrgency (convId TEXT, msgId TEXT, level INTEGER, PRIMARY KEY (convId, msgId));
CREATE TABLE IF NOT EXISTS Quotes (msgId TEXT PRIMARY KEY, convId TEXT, quoteData TEXT);
CREATE TABLE IF NOT EXISTS ThreadHis (threadId TEXT PRIMARY KEY, convId TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS ThreadMsg (msgId TEXT PRIMARY KEY, threadId TEXT, convId TEXT, ts INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS preview_message (convId TEXT PRIMARY KEY, msgId TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS missing_message_range (id INTEGER PRIMARY KEY AUTOINCREMENT, convId TEXT, fromId TEXT, toId TEXT);
CREATE TABLE IF NOT EXISTS TTLItem (id TEXT PRIMARY KEY, convId TEXT, expireAt INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS ttlmsg (msgId TEXT PRIMARY KEY, convId TEXT, expireAt INTEGER);
CREATE TABLE IF NOT EXISTS unread_conv (userId TEXT PRIMARY KEY, count INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS unreadInfo (convId TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS unread_react (msgId TEXT PRIMARY KEY, count INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS star_message (msgId TEXT PRIMARY KEY, convId TEXT, starredAt INTEGER);
CREATE TABLE IF NOT EXISTS mention (msgId TEXT, userId TEXT, PRIMARY KEY (msgId, userId));
CREATE TABLE IF NOT EXISTS reaction (msgId TEXT, userId TEXT, reaction TEXT, count INTEGER DEFAULT 1, PRIMARY KEY (msgId, userId));

-- Friends, Groups, Profiles & Aliases
CREATE TABLE IF NOT EXISTS friend (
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
CREATE TABLE IF NOT EXISTS friends_info (userId TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS "friend-blocked" (userId TEXT PRIMARY KEY, blockedAt INTEGER);
CREATE TABLE IF NOT EXISTS alias (userId TEXT PRIMARY KEY, aliasName TEXT);
CREATE TABLE IF NOT EXISTS global_noiseid (noiseId TEXT PRIMARY KEY, userId TEXT);
CREATE TABLE IF NOT EXISTS avatar (userId TEXT PRIMARY KEY, avatarId TEXT, url TEXT);
CREATE TABLE IF NOT EXISTS ava_history (userId TEXT, avatarId TEXT, PRIMARY KEY (userId, avatarId));

CREATE TABLE IF NOT EXISTS "group" (
    userId TEXT PRIMARY KEY,
    name TEXT,
    lastName TEXT,
    avatarUrl TEXT DEFAULT '',
    memberCount INTEGER DEFAULT 0,
    version INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS group_info (groupId TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS group_topics (groupId TEXT, topicId TEXT, PRIMARY KEY (groupId, topicId));
CREATE TABLE IF NOT EXISTS topic_v2 (id TEXT PRIMARY KEY, convId TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS board_suggest (id TEXT PRIMARY KEY, convId TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS reminder_extra (id TEXT PRIMARY KEY, convId TEXT, remindAt INTEGER, data TEXT);

-- Labels, Polls, Todos, Quick Messages, Links
CREATE TABLE IF NOT EXISTS label (id INTEGER PRIMARY KEY, name TEXT, colorHex TEXT DEFAULT '#0068ff');
CREATE TABLE IF NOT EXISTS poll (id TEXT PRIMARY KEY, convId TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS todo (id TEXT PRIMARY KEY, convId TEXT, title TEXT, content TEXT, done INTEGER DEFAULT 0, dueMs INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS quick_message (id TEXT PRIMARY KEY, shortcut TEXT, content TEXT);
CREATE TABLE IF NOT EXISTS link (url TEXT PRIMARY KEY, title TEXT, description TEXT, thumbUrl TEXT);
CREATE TABLE IF NOT EXISTS link_history (url TEXT PRIMARY KEY, convId TEXT, ts INTEGER);

-- Media, Files, Downloads, ZCloud
CREATE TABLE IF NOT EXISTS file (
    mediaId TEXT PRIMARY KEY,
    convId TEXT,
    cliMsgId TEXT,
    fromUid TEXT,
    content TEXT,
    type INTEGER,
    src TEXT,
    extType TEXT,
    sendDttm INTEGER,
    ttl INTEGER,
    modifiedTime INTEGER,
    localPath TEXT,
    folderPath TEXT,
    thumbMetadata TEXT
);
CREATE TABLE IF NOT EXISTS image (mediaId TEXT PRIMARY KEY, convId TEXT, url TEXT, localPath TEXT, width INTEGER, height INTEGER, sendDttm INTEGER);
CREATE TABLE IF NOT EXISTS utils_media (id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS uploaded_file_thumb (hash TEXT PRIMARY KEY, thumbPath TEXT, metadata TEXT);
CREATE TABLE IF NOT EXISTS SyncDownload (id TEXT PRIMARY KEY, url TEXT, localPath TEXT, status INTEGER, progress REAL);
CREATE TABLE IF NOT EXISTS download_retry (id TEXT PRIMARY KEY, url TEXT, retries INTEGER, nextRetryAt INTEGER);
CREATE TABLE IF NOT EXISTS cloud_segment (id TEXT PRIMARY KEY, convId TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS zcloud (id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS zcloud_upload (id TEXT PRIMARY KEY, localPath TEXT, status INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS res (path TEXT PRIMARY KEY, data BLOB, mime TEXT, updatedAt INTEGER);
CREATE TABLE IF NOT EXISTS ref (path TEXT PRIMARY KEY, count INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS temp_blob (id TEXT PRIMARY KEY, data BLOB, expireAt INTEGER);

-- Stickers, Emojis, Effects, Cocos/ZInstant
CREATE TABLE IF NOT EXISTS sticker (id TEXT PRIMARY KEY, cateId INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS "sticker-usage" (stickerId TEXT PRIMARY KEY, count INTEGER DEFAULT 1, lastUsed INTEGER);
CREATE TABLE IF NOT EXISTS live_emoji (id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS effect_res (id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS "cocos-res" (id TEXT PRIMARY KEY, data BLOB);
CREATE TABLE IF NOT EXISTS zinstant_db (id TEXT PRIMARY KEY, data TEXT);

-- E2EE Signal Protocol & Trusted Devices & Enclave
CREATE TABLE IF NOT EXISTS e2ee_identity (userId TEXT PRIMARY KEY, identityId TEXT, registrationId INTEGER, publicKey BLOB, privateKey BLOB);
CREATE TABLE IF NOT EXISTS e2ee_prekey (id INTEGER PRIMARY KEY, userId TEXT, prekeyId INTEGER, publicKey BLOB, privateKey BLOB);
CREATE TABLE IF NOT EXISTS e2ee_signed_prekey (id INTEGER PRIMARY KEY, userId TEXT, signedPreKeyId INTEGER, publicKey BLOB, privateKey BLOB, signature BLOB);
CREATE TABLE IF NOT EXISTS e2ee_session (userId TEXT PRIMARY KEY, sessionBlob BLOB);
CREATE TABLE IF NOT EXISTS e2ee_group (groupId TEXT PRIMARY KEY, senderKeyBlob BLOB);
CREATE TABLE IF NOT EXISTS e2ee_meta (userId TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS e2ee_metadata (id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS e2ee_deciphered (msgId TEXT PRIMARY KEY, convId TEXT, plaintext TEXT);
CREATE TABLE IF NOT EXISTS e2ee_hash (hash TEXT PRIMARY KEY, msgId TEXT);
CREATE TABLE IF NOT EXISTS e2ee_registration (userId TEXT PRIMARY KEY, registrationId INTEGER);
CREATE TABLE IF NOT EXISTS device_list (userId TEXT PRIMARY KEY, devices TEXT);
CREATE TABLE IF NOT EXISTS trust_identity (deviceId TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS enclave_keyring (keyId TEXT PRIMARY KEY, wrappedKey BLOB);
CREATE TABLE IF NOT EXISTS enclave_root (id TEXT PRIMARY KEY, data BLOB);

-- Search Indexing Queues (stidx, stcont, stkw, idx_queue)
CREATE TABLE IF NOT EXISTS idx_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, entity TEXT, entityId TEXT, op INTEGER);
CREATE TABLE IF NOT EXISTS stidx (docId TEXT PRIMARY KEY, convId TEXT, tokens TEXT);
CREATE TABLE IF NOT EXISTS stcont (docId TEXT PRIMARY KEY, content TEXT);
CREATE TABLE IF NOT EXISTS stkw (keyword TEXT, docId TEXT, PRIMARY KEY (keyword, docId));

-- AI Translation, Catalog, Notifications, Telemetry, Modules
CREATE TABLE IF NOT EXISTS ai_translation_consent (userId TEXT PRIMARY KEY, consented INTEGER, updatedAt INTEGER);
CREATE TABLE IF NOT EXISTS ai_translation_settings (convId TEXT PRIMARY KEY, targetLang TEXT, autoTranslate INTEGER);
CREATE TABLE IF NOT EXISTS catalog_db (id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS product_db (id TEXT PRIMARY KEY, catalogId TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS notifications (id TEXT PRIMARY KEY, convId TEXT, data TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS actionlog (id INTEGER PRIMARY KEY AUTOINCREMENT, action INTEGER, data TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS qoslogv2 (ts INTEGER, cmdId INTEGER, type INTEGER, record TEXT, requestId INTEGER, PRIMARY KEY (ts, cmdId, type));
CREATE TABLE IF NOT EXISTS refresh_token (userId TEXT PRIMARY KEY, token TEXT);
CREATE TABLE IF NOT EXISTS modules (name TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS pages (name TEXT PRIMARY KEY, data TEXT);

-- High-Performance Indexes
CREATE INDEX IF NOT EXISTS idx_message_conv_time ON message(toUid, localDttm DESC);
CREATE INDEX IF NOT EXISTS idx_message_from ON message(fromUid);
CREATE INDEX IF NOT EXISTS idx_conv_order ON conversation(pinned DESC, lastTimeMs DESC);
CREATE INDEX IF NOT EXISTS idx_file_conv_time ON file(convId, sendDttm DESC);
CREATE INDEX IF NOT EXISTS idx_reaction_msg ON reaction(msgId);
CREATE INDEX IF NOT EXISTS idx_todo_done ON todo(done, dueMs);

-- Vietnamese Diacritic-Folded Full-Text Search (FTS5)
CREATE VIRTUAL TABLE IF NOT EXISTS message_fts USING fts5(
    msgId UNINDEXED,
    convId UNINDEXED,
    senderFolded,
    contentFolded,
    timestampMs UNINDEXED,
    tokenize='unicode61'
);
"#;
