//! Complete Zalo PC 26.11.12 HTTP API endpoint registry (recovered directly from app.asar).
//! Maps every `/api/*` endpoint to its logical service domain and QoS telemetry command ID.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ServiceDomain {
    Auth,
    Chat,
    ChatE2ee,
    Group,
    GroupE2ee,
    GroupPoll,
    Friend,
    Profile,
    Sticker,
    File,
    UpFile,
    ZCloudUpFile,
    MediaStore,
    VoiceCall,
    Conversation,
    GroupBoard,
    Board,
    FriendBoard,
    Label,
    Alias,
    LanFriend,
    Cloud,
    ZCloud,
    ZFamily,
    Reaction,
    AiFeatures,
    QuickMessage,
    AutoReply,
    RecentSearch,
    Catalog,
    SyncAction,
    Banner,
    Aext,
    SendToMeMediaStore,
}

#[derive(Debug, Clone, Copy)]
pub struct EndpointSpec {
    pub path: &'static str,
    pub domain: ServiceDomain,
    pub qos_cmd: i32,
}

/// Dynamic service map (populated from `zpw_service_map_v3` on login, with exact recovered defaults).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEndpoints {
    pub base_domain: String,
    pub auth: String,
    pub chat: String,
    #[serde(default)]
    pub chat_e2e: String,
    pub group: String,
    #[serde(default)]
    pub group_e2e: String,
    pub group_poll: String,
    pub friend: String,
    pub profile: String,
    pub sticker: String,
    pub file: String,
    #[serde(default)]
    pub up_file: String,
    #[serde(default)]
    pub zcloud_up_file: String,
    pub media_store: String,
    pub voice_call: String,
    pub conversation: String,
    pub group_board: String,
    pub board: String,
    #[serde(default)]
    pub friend_board: String,
    pub label: String,
    pub alias: String,
    pub lan_friend: String,
    pub cloud: String,
    #[serde(default)]
    pub zcloud: String,
    #[serde(default)]
    pub zfamily: String,
    pub reaction: String,
    #[serde(default)]
    pub ai_features: String,
    #[serde(default)]
    pub quick_message: String,
    #[serde(default)]
    pub auto_reply: String,
    #[serde(default)]
    pub recent_search: String,
    #[serde(default)]
    pub catalog: String,
    #[serde(default)]
    pub sync_action: String,
    #[serde(default)]
    pub banner: String,
    #[serde(default)]
    pub aext: String,
    pub send_to_me_media: String,
    pub uin: String,
    pub static_domain: String,
    pub ws_urls: Vec<String>,
    pub overrides: HashMap<String, Vec<String>>,
}

impl ServiceEndpoints {
    /// Create default endpoints for VN (`zalo.me`) or International (`zaloapp.com`).
    pub fn for_domain(domain: &str) -> Self {
        let d = domain.trim().trim_start_matches("https://").trim_end_matches('/');
        Self {
            base_domain: d.to_string(),
            auth: format!("https://wpa.{d}"),
            chat: format!("https://chat-wpa.{d}"),
            chat_e2e: format!("https://tt-chat-wpa.{d}"),
            group: format!("https://group-wpa.{d}"),
            group_e2e: format!("https://tt-group-wpa.{d}"),
            group_poll: format!("https://group-wpa.{d}"),
            friend: format!("https://friend-wpa.{d}"),
            profile: format!("https://profile-wpa.{d}"),
            sticker: format!("https://sticker-wpa.{d}"),
            file: format!("https://files-wpa.{d}"),
            up_file: format!("https://files-wpa.{d}"),
            zcloud_up_file: format!("https://files-wpa.{d}"),
            media_store: format!("https://media-wpa.{d}"),
            voice_call: format!("https://voicecall-wpa.{d}"),
            conversation: format!("https://convers-wpa.api.{d}"),
            group_board: format!("https://groupboard-wpa.api.{d}"),
            board: format!("https://board-wpa.api.{d}"),
            friend_board: format!("https://board-wpa.api.{d}"),
            label: format!("https://label-wpa.api.{d}"),
            alias: format!("https://alias-wpa.api.{d}"),
            lan_friend: format!("https://friendlan-wpa.api.{d}"),
            cloud: format!("https://group-cm.api.{d}"),
            zcloud: format!("https://zcld.chat.{d}"),
            zfamily: format!("https://zfml.chat.{d}"),
            reaction: format!("https://chat-wpa.{d}"),
            ai_features: format!("https://chat-wpa.{d}"),
            quick_message: format!("https://chat-wpa.{d}"),
            auto_reply: format!("https://chat-wpa.{d}"),
            recent_search: format!("https://chat-wpa.{d}"),
            catalog: format!("https://chat-wpa.{d}"),
            sync_action: format!("https://chat-wpa.{d}"),
            banner: format!("https://chat-wpa.{d}"),
            aext: format!("https://aextra-wpa.chat.{d}"),
            send_to_me_media: format!("https://mediasend2me-wpa.api.{d}"),
            uin: format!("https://chat.{d}"),
            static_domain: "https://stc-chat.zdn.vn".to_string(),
            ws_urls: vec![],
            overrides: HashMap::new(),
        }
    }

    /// Apply dynamic service URLs returned by `getLoginInfo` (`zpw_service_map_v3` & `zpw_ws`).
    pub fn apply_server_map(&mut self, service_map: &serde_json::Value, ws_list: Option<&[String]>) {
        if let Some(urls) = ws_list {
            if !urls.is_empty() {
                self.ws_urls = urls.to_vec();
            }
        }
        if let Some(obj) = service_map.as_object() {
            for (k, v) in obj {
                let list: Vec<String> = if let Some(arr) = v.as_array() {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.trim_end_matches('/').to_string()))
                        .collect()
                } else if let Some(single) = v.as_str() {
                    vec![single.trim_end_matches('/').to_string()]
                } else {
                    continue;
                };
                if let Some(first) = list.first() {
                    match k.as_str() {
                        "chat" => self.chat = first.clone(),
                        "chat_e2e" => self.chat_e2e = first.clone(),
                        "group" => self.group = first.clone(),
                        "group_e2e" => self.group_e2e = first.clone(),
                        "group_poll" => self.group_poll = first.clone(),
                        "friend" => self.friend = first.clone(),
                        "profile" => self.profile = first.clone(),
                        "sticker" => self.sticker = first.clone(),
                        "file" => self.file = first.clone(),
                        "up_file" => self.up_file = first.clone(),
                        "zcloud_up_file" => self.zcloud_up_file = first.clone(),
                        "media_store" => self.media_store = first.clone(),
                        "media_store_send2me" => self.send_to_me_media = first.clone(),
                        "voice_call" | "voicecall" => self.voice_call = first.clone(),
                        "conversation" => self.conversation = first.clone(),
                        "group_board" => self.group_board = first.clone(),
                        "boards" | "board" => self.board = first.clone(),
                        "friend_board" => self.friend_board = first.clone(),
                        "label" => self.label = first.clone(),
                        "alias" => self.alias = first.clone(),
                        "friendLan" => self.lan_friend = first.clone(),
                        "reaction" => self.reaction = first.clone(),
                        "group_cloud_message" => self.cloud = first.clone(),
                        "zcloud" => self.zcloud = first.clone(),
                        "zfamily" => self.zfamily = first.clone(),
                        "ai_features" => self.ai_features = first.clone(),
                        "quick_message" => self.quick_message = first.clone(),
                        "auto_reply" => self.auto_reply = first.clone(),
                        "recent_search" => self.recent_search = first.clone(),
                        "catalog" => self.catalog = first.clone(),
                        "sync_action" => self.sync_action = first.clone(),
                        "banner" => self.banner = first.clone(),
                        "aext" => self.aext = first.clone(),
                        _ => {}
                    }
                }
                self.overrides.insert(k.clone(), list);
            }
        }
    }

    #[inline]
    fn non_empty_or<'a>(primary: &'a str, fallback: &'a str) -> &'a str {
        if primary.is_empty() {
            fallback
        } else {
            primary
        }
    }

    pub fn base_for(&self, domain: ServiceDomain) -> &str {
        match domain {
            ServiceDomain::Auth => &self.auth,
            ServiceDomain::Chat => &self.chat,
            ServiceDomain::ChatE2ee => Self::non_empty_or(&self.chat_e2e, &self.chat),
            ServiceDomain::Group => &self.group,
            ServiceDomain::GroupE2ee => Self::non_empty_or(&self.group_e2e, &self.group),
            ServiceDomain::GroupPoll => &self.group_poll,
            ServiceDomain::Friend => &self.friend,
            ServiceDomain::Profile => &self.profile,
            ServiceDomain::Sticker => &self.sticker,
            ServiceDomain::File => &self.file,
            ServiceDomain::UpFile => Self::non_empty_or(&self.up_file, &self.file),
            ServiceDomain::ZCloudUpFile => Self::non_empty_or(&self.zcloud_up_file, &self.file),
            ServiceDomain::MediaStore => &self.media_store,
            ServiceDomain::VoiceCall => &self.voice_call,
            ServiceDomain::Conversation => &self.conversation,
            ServiceDomain::GroupBoard => &self.group_board,
            ServiceDomain::Board => &self.board,
            ServiceDomain::FriendBoard => Self::non_empty_or(&self.friend_board, &self.board),
            ServiceDomain::Label => &self.label,
            ServiceDomain::Alias => &self.alias,
            ServiceDomain::LanFriend => &self.lan_friend,
            ServiceDomain::Cloud => &self.cloud,
            ServiceDomain::ZCloud => Self::non_empty_or(&self.zcloud, &self.cloud),
            ServiceDomain::ZFamily => Self::non_empty_or(&self.zfamily, &self.cloud),
            ServiceDomain::Reaction => &self.reaction,
            ServiceDomain::AiFeatures => Self::non_empty_or(&self.ai_features, &self.chat),
            ServiceDomain::QuickMessage => Self::non_empty_or(&self.quick_message, &self.chat),
            ServiceDomain::AutoReply => Self::non_empty_or(&self.auto_reply, &self.chat),
            ServiceDomain::RecentSearch => Self::non_empty_or(&self.recent_search, &self.chat),
            ServiceDomain::Catalog => Self::non_empty_or(&self.catalog, &self.chat),
            ServiceDomain::SyncAction => Self::non_empty_or(&self.sync_action, &self.chat),
            ServiceDomain::Banner => Self::non_empty_or(&self.banner, &self.chat),
            ServiceDomain::Aext => Self::non_empty_or(&self.aext, &self.auth),
            ServiceDomain::SendToMeMediaStore => &self.send_to_me_media,
        }
    }

    pub fn url_for(&self, domain: ServiceDomain, path: &str) -> String {
        format!("{}{}", self.base_for(domain), path)
    }

    fn override_keys_for(domain: ServiceDomain) -> &'static [&'static str] {
        match domain {
            ServiceDomain::Auth => &["auth"],
            ServiceDomain::Chat => &["chat"],
            ServiceDomain::ChatE2ee => &["chat_e2e"],
            ServiceDomain::Group => &["group"],
            ServiceDomain::GroupE2ee => &["group_e2e"],
            ServiceDomain::GroupPoll => &["group_poll"],
            ServiceDomain::Friend => &["friend"],
            ServiceDomain::Profile => &["profile"],
            ServiceDomain::Sticker => &["sticker"],
            ServiceDomain::File => &["file"],
            ServiceDomain::UpFile => &["up_file"],
            ServiceDomain::ZCloudUpFile => &["zcloud_up_file"],
            ServiceDomain::MediaStore => &["media_store"],
            ServiceDomain::VoiceCall => &["voice_call", "voicecall"],
            ServiceDomain::Conversation => &["conversation"],
            ServiceDomain::GroupBoard => &["group_board"],
            ServiceDomain::Board => &["boards", "board"],
            ServiceDomain::FriendBoard => &["friend_board"],
            ServiceDomain::Label => &["label"],
            ServiceDomain::Alias => &["alias"],
            ServiceDomain::LanFriend => &["friendLan"],
            ServiceDomain::Cloud => &["group_cloud_message"],
            ServiceDomain::ZCloud => &["zcloud"],
            ServiceDomain::ZFamily => &["zfamily"],
            ServiceDomain::Reaction => &["reaction"],
            ServiceDomain::AiFeatures => &["ai_features"],
            ServiceDomain::QuickMessage => &["quick_message"],
            ServiceDomain::AutoReply => &["auto_reply"],
            ServiceDomain::RecentSearch => &["recent_search"],
            ServiceDomain::Catalog => &["catalog"],
            ServiceDomain::SyncAction => &["sync_action"],
            ServiceDomain::Banner => &["banner"],
            ServiceDomain::Aext => &["aext"],
            ServiceDomain::SendToMeMediaStore => &["media_store_send2me"],
        }
    }

    pub fn override_urls_for(&self, domain: ServiceDomain) -> Vec<String> {
        let mut out = Vec::new();
        for key in Self::override_keys_for(domain) {
            if let Some(list) = self.overrides.get(*key) {
                for raw in list {
                    let clean = raw.trim().trim_end_matches('/');
                    if !clean.is_empty() && !out.iter().any(|u| u == clean) {
                        out.push(clean.to_string());
                    }
                }
            }
        }
        out
    }

    pub fn hosts_for(&self, domain: ServiceDomain) -> Vec<String> {
        let mut out = Vec::new();
        let primary = self.base_for(domain).trim().trim_end_matches('/');
        if !primary.is_empty() {
            out.push(primary.to_string());
        }
        for base in self.override_urls_for(domain) {
            if !out.iter().any(|u| u == &base) {
                out.push(base);
            }
        }
        out
    }

    pub fn candidate_urls_for(&self, domain: ServiceDomain, path: &str) -> Vec<String> {
        self.hosts_for(domain)
            .into_iter()
            .map(|base| format!("{base}{path}"))
            .collect()
    }
}

pub const ALL_ENDPOINTS: &[EndpointSpec] = &[
    EndpointSpec { path: "/api/aifeatures/translate/v1/auto", domain: ServiceDomain::AiFeatures, qos_cmd: 0 },
    EndpointSpec { path: "/api/aifeatures/translate/v1/manual", domain: ServiceDomain::AiFeatures, qos_cmd: 0 },
    EndpointSpec { path: "/api/aifeatures/translate/v1/setting", domain: ServiceDomain::AiFeatures, qos_cmd: 0 },
    EndpointSpec { path: "/api/aifeatures/translate/v1/suggest", domain: ServiceDomain::AiFeatures, qos_cmd: 0 },
    EndpointSpec { path: "/api/aifeatures/voice2text", domain: ServiceDomain::AiFeatures, qos_cmd: 0 },
    EndpointSpec { path: "/api/alias/list", domain: ServiceDomain::Alias, qos_cmd: 12200 },
    EndpointSpec { path: "/api/alias/list/v2", domain: ServiceDomain::Alias, qos_cmd: 12205 },
    EndpointSpec { path: "/api/alias/remove", domain: ServiceDomain::Alias, qos_cmd: 12202 },
    EndpointSpec { path: "/api/alias/update", domain: ServiceDomain::Alias, qos_cmd: 12201 },
    EndpointSpec { path: "/api/archivedchat/list", domain: ServiceDomain::Label, qos_cmd: 12076 },
    EndpointSpec { path: "/api/archivedchat/update", domain: ServiceDomain::Label, qos_cmd: 12077 },
    EndpointSpec { path: "/api/autoreply/create", domain: ServiceDomain::AutoReply, qos_cmd: 12049 },
    EndpointSpec { path: "/api/autoreply/delete", domain: ServiceDomain::AutoReply, qos_cmd: 12051 },
    EndpointSpec { path: "/api/autoreply/list", domain: ServiceDomain::AutoReply, qos_cmd: 12048 },
    EndpointSpec { path: "/api/autoreply/update", domain: ServiceDomain::AutoReply, qos_cmd: 12050 },
    EndpointSpec { path: "/api/backuppc2mb/upload", domain: ServiceDomain::File, qos_cmd: 13538 },
    EndpointSpec { path: "/api/banner/v1/info", domain: ServiceDomain::Banner, qos_cmd: 0 },
    EndpointSpec { path: "/api/board/list", domain: ServiceDomain::GroupBoard, qos_cmd: 12140 },
    EndpointSpec { path: "/api/board/listReminder", domain: ServiceDomain::GroupBoard, qos_cmd: 12425 },
    EndpointSpec { path: "/api/board/multi_unpin", domain: ServiceDomain::GroupBoard, qos_cmd: 12010 },
    EndpointSpec { path: "/api/board/oneone/create", domain: ServiceDomain::GroupBoard, qos_cmd: 12429 },
    EndpointSpec { path: "/api/board/oneone/list", domain: ServiceDomain::GroupBoard, qos_cmd: 12432 },
    EndpointSpec { path: "/api/board/oneone/remove", domain: ServiceDomain::GroupBoard, qos_cmd: 12431 },
    EndpointSpec { path: "/api/board/oneone/update", domain: ServiceDomain::GroupBoard, qos_cmd: 12430 },
    EndpointSpec { path: "/api/board/personal/delete", domain: ServiceDomain::Board, qos_cmd: 12415 },
    EndpointSpec { path: "/api/board/personal/get", domain: ServiceDomain::Board, qos_cmd: 12417 },
    EndpointSpec { path: "/api/board/personal/list", domain: ServiceDomain::Board, qos_cmd: 12416 },
    EndpointSpec { path: "/api/board/personal/todo/create", domain: ServiceDomain::Board, qos_cmd: 12413 },
    EndpointSpec { path: "/api/board/personal/todo/ding", domain: ServiceDomain::Board, qos_cmd: 12426 },
    EndpointSpec { path: "/api/board/personal/todo/dingack", domain: ServiceDomain::Board, qos_cmd: 12427 },
    EndpointSpec { path: "/api/board/personal/todo/status", domain: ServiceDomain::Board, qos_cmd: 12418 },
    EndpointSpec { path: "/api/board/personal/todo/update", domain: ServiceDomain::Board, qos_cmd: 12414 },
    EndpointSpec { path: "/api/board/personal/todo/verify", domain: ServiceDomain::Board, qos_cmd: 12603 },
    EndpointSpec { path: "/api/board/pin", domain: ServiceDomain::GroupBoard, qos_cmd: 12144 },
    EndpointSpec { path: "/api/board/pin/list", domain: ServiceDomain::GroupBoard, qos_cmd: 12001 },
    EndpointSpec { path: "/api/board/pin/update", domain: ServiceDomain::GroupBoard, qos_cmd: 12002 },
    EndpointSpec { path: "/api/board/pinv2", domain: ServiceDomain::GroupBoard, qos_cmd: 12004 },
    EndpointSpec { path: "/api/board/topic/create", domain: ServiceDomain::GroupBoard, qos_cmd: 12141 },
    EndpointSpec { path: "/api/board/topic/createv2", domain: ServiceDomain::GroupBoard, qos_cmd: 12007 },
    EndpointSpec { path: "/api/board/topic/getReminder", domain: ServiceDomain::GroupBoard, qos_cmd: 12088 },
    EndpointSpec { path: "/api/board/topic/listResponseEvent", domain: ServiceDomain::GroupBoard, qos_cmd: 12086 },
    EndpointSpec { path: "/api/board/topic/remove", domain: ServiceDomain::GroupBoard, qos_cmd: 12143 },
    EndpointSpec { path: "/api/board/topic/update", domain: ServiceDomain::GroupBoard, qos_cmd: 12142 },
    EndpointSpec { path: "/api/board/topic/updateEventResponse", domain: ServiceDomain::GroupBoard, qos_cmd: 12087 },
    EndpointSpec { path: "/api/board/topic/updatev2", domain: ServiceDomain::GroupBoard, qos_cmd: 12008 },
    EndpointSpec { path: "/api/board/unpin", domain: ServiceDomain::GroupBoard, qos_cmd: 12145 },
    EndpointSpec { path: "/api/board/unpinv2", domain: ServiceDomain::GroupBoard, qos_cmd: 12005 },
    EndpointSpec { path: "/api/chk", domain: ServiceDomain::Chat, qos_cmd: 0 },
    EndpointSpec { path: "/api/cm/getoldv2", domain: ServiceDomain::Cloud, qos_cmd: 12507 },
    EndpointSpec { path: "/api/cm/getpath", domain: ServiceDomain::Cloud, qos_cmd: 12504 },
    EndpointSpec { path: "/api/cm/getrecentv2", domain: ServiceDomain::Cloud, qos_cmd: 12506 },
    EndpointSpec { path: "/api/cm/mget", domain: ServiceDomain::Cloud, qos_cmd: 12503 },
    EndpointSpec { path: "/api/cm/pc/dl", domain: ServiceDomain::Cloud, qos_cmd: 12509 },
    EndpointSpec { path: "/api/cm/rgetv2", domain: ServiceDomain::Cloud, qos_cmd: 12508 },
    EndpointSpec { path: "/api/conv/addUnreadMark", domain: ServiceDomain::Conversation, qos_cmd: 12013 },
    EndpointSpec { path: "/api/conv/autodelete/getConvers", domain: ServiceDomain::Conversation, qos_cmd: 12022 },
    EndpointSpec { path: "/api/conv/autodelete/updateConvers", domain: ServiceDomain::Conversation, qos_cmd: 12023 },
    EndpointSpec { path: "/api/conv/blocksharing/getConvers", domain: ServiceDomain::Conversation, qos_cmd: 0 },
    EndpointSpec { path: "/api/conv/blocksharing/updateConvers", domain: ServiceDomain::Conversation, qos_cmd: 0 },
    EndpointSpec { path: "/api/conv/cm/grOfl", domain: ServiceDomain::Conversation, qos_cmd: 12300 },
    EndpointSpec { path: "/api/conv/getUnreadMark", domain: ServiceDomain::Conversation, qos_cmd: 12011 },
    EndpointSpec { path: "/api/conv/removeUnreadMark", domain: ServiceDomain::Conversation, qos_cmd: 12014 },
    EndpointSpec { path: "/api/convlabel/get", domain: ServiceDomain::Label, qos_cmd: 12161 },
    EndpointSpec { path: "/api/convlabel/manage/add", domain: ServiceDomain::Label, qos_cmd: 0 },
    EndpointSpec { path: "/api/convlabel/manage/delete", domain: ServiceDomain::Label, qos_cmd: 0 },
    EndpointSpec { path: "/api/convlabel/manage/reorder", domain: ServiceDomain::Label, qos_cmd: 0 },
    EndpointSpec { path: "/api/convlabel/manage/update", domain: ServiceDomain::Label, qos_cmd: 0 },
    EndpointSpec { path: "/api/convlabel/update", domain: ServiceDomain::Label, qos_cmd: 12160 },
    EndpointSpec { path: "/api/e2ee/pc/group/contact", domain: ServiceDomain::GroupE2ee, qos_cmd: 16106 },
    EndpointSpec { path: "/api/e2ee/pc/group/deleteConv", domain: ServiceDomain::GroupE2ee, qos_cmd: 16110 },
    EndpointSpec { path: "/api/e2ee/pc/group/deleteMsg", domain: ServiceDomain::GroupE2ee, qos_cmd: 16109 },
    EndpointSpec { path: "/api/e2ee/pc/group/file", domain: ServiceDomain::GroupE2ee, qos_cmd: 16105 },
    EndpointSpec { path: "/api/e2ee/pc/group/forward", domain: ServiceDomain::GroupE2ee, qos_cmd: 16112 },
    EndpointSpec { path: "/api/e2ee/pc/group/gif", domain: ServiceDomain::GroupE2ee, qos_cmd: 16113 },
    EndpointSpec { path: "/api/e2ee/pc/group/link", domain: ServiceDomain::GroupE2ee, qos_cmd: 16102 },
    EndpointSpec { path: "/api/e2ee/pc/group/mention", domain: ServiceDomain::GroupE2ee, qos_cmd: 16111 },
    EndpointSpec { path: "/api/e2ee/pc/group/multiUndoMsg", domain: ServiceDomain::GroupE2ee, qos_cmd: 16108 },
    EndpointSpec { path: "/api/e2ee/pc/group/photo", domain: ServiceDomain::GroupE2ee, qos_cmd: 16104 },
    EndpointSpec { path: "/api/e2ee/pc/group/quote", domain: ServiceDomain::GroupE2ee, qos_cmd: 16103 },
    EndpointSpec { path: "/api/e2ee/pc/group/sms", domain: ServiceDomain::GroupE2ee, qos_cmd: 16100 },
    EndpointSpec { path: "/api/e2ee/pc/group/sticker", domain: ServiceDomain::GroupE2ee, qos_cmd: 16101 },
    EndpointSpec { path: "/api/e2ee/pc/group/undoMsg", domain: ServiceDomain::GroupE2ee, qos_cmd: 16107 },
    EndpointSpec { path: "/api/e2ee/pc/message/contact", domain: ServiceDomain::ChatE2ee, qos_cmd: 16006 },
    EndpointSpec { path: "/api/e2ee/pc/message/delete", domain: ServiceDomain::ChatE2ee, qos_cmd: 16009 },
    EndpointSpec { path: "/api/e2ee/pc/message/deleteconver", domain: ServiceDomain::ChatE2ee, qos_cmd: 16010 },
    EndpointSpec { path: "/api/e2ee/pc/message/file", domain: ServiceDomain::ChatE2ee, qos_cmd: 16005 },
    EndpointSpec { path: "/api/e2ee/pc/message/forward", domain: ServiceDomain::ChatE2ee, qos_cmd: 16012 },
    EndpointSpec { path: "/api/e2ee/pc/message/gif", domain: ServiceDomain::ChatE2ee, qos_cmd: 16011 },
    EndpointSpec { path: "/api/e2ee/pc/message/link", domain: ServiceDomain::ChatE2ee, qos_cmd: 16002 },
    EndpointSpec { path: "/api/e2ee/pc/message/multi_undo", domain: ServiceDomain::ChatE2ee, qos_cmd: 16008 },
    EndpointSpec { path: "/api/e2ee/pc/message/photo", domain: ServiceDomain::ChatE2ee, qos_cmd: 16004 },
    EndpointSpec { path: "/api/e2ee/pc/message/quote", domain: ServiceDomain::ChatE2ee, qos_cmd: 16003 },
    EndpointSpec { path: "/api/e2ee/pc/message/sms", domain: ServiceDomain::ChatE2ee, qos_cmd: 16000 },
    EndpointSpec { path: "/api/e2ee/pc/message/sticker", domain: ServiceDomain::ChatE2ee, qos_cmd: 16001 },
    EndpointSpec { path: "/api/e2ee/pc/message/undo", domain: ServiceDomain::ChatE2ee, qos_cmd: 16007 },
    EndpointSpec { path: "/api/e2ee/pc/t/group/delivered", domain: ServiceDomain::GroupE2ee, qos_cmd: 16203 },
    EndpointSpec { path: "/api/e2ee/pc/t/group/seen", domain: ServiceDomain::GroupE2ee, qos_cmd: 16204 },
    EndpointSpec { path: "/api/e2ee/pc/t/message/delivered", domain: ServiceDomain::ChatE2ee, qos_cmd: 16200 },
    EndpointSpec { path: "/api/e2ee/pc/t/message/seen", domain: ServiceDomain::ChatE2ee, qos_cmd: 16201 },
    EndpointSpec { path: "/api/enterprise/login/emailPassword", domain: ServiceDomain::Auth, qos_cmd: 11177 },
    EndpointSpec { path: "/api/enterprise/loginEmailPassword", domain: ServiceDomain::Auth, qos_cmd: 0 },
    EndpointSpec { path: "/api/enterprise/profiles", domain: ServiceDomain::Profile, qos_cmd: 12193 },
    EndpointSpec { path: "/api/feedback", domain: ServiceDomain::Auth, qos_cmd: 11172 },
    EndpointSpec { path: "/api/flp/sn", domain: ServiceDomain::Chat, qos_cmd: 16228 },
    EndpointSpec { path: "/api/friend/accept", domain: ServiceDomain::Friend, qos_cmd: 11427 },
    EndpointSpec { path: "/api/friend/block", domain: ServiceDomain::Friend, qos_cmd: 11422 },
    EndpointSpec { path: "/api/friend/blocklistv2", domain: ServiceDomain::Friend, qos_cmd: 11429 },
    EndpointSpec { path: "/api/friend/closefr/update", domain: ServiceDomain::Friend, qos_cmd: 11421 },
    EndpointSpec { path: "/api/friend/context/multiget", domain: ServiceDomain::Friend, qos_cmd: 11442 },
    EndpointSpec { path: "/api/friend/feed/block", domain: ServiceDomain::Friend, qos_cmd: 12204 },
    EndpointSpec { path: "/api/friend/group/related", domain: ServiceDomain::Friend, qos_cmd: 11439 },
    EndpointSpec { path: "/api/friend/last-read-contact-tab", domain: ServiceDomain::Friend, qos_cmd: 12230 },
    EndpointSpec { path: "/api/friend/mget-qr", domain: ServiceDomain::Friend, qos_cmd: 12128 },
    EndpointSpec { path: "/api/friend/profile/get", domain: ServiceDomain::Friend, qos_cmd: 11420 },
    EndpointSpec { path: "/api/friend/profile/multiget", domain: ServiceDomain::Friend, qos_cmd: 11440 },
    EndpointSpec { path: "/api/friend/read-contact-tab", domain: ServiceDomain::Friend, qos_cmd: 12231 },
    EndpointSpec { path: "/api/friend/recommends/remove", domain: ServiceDomain::Friend, qos_cmd: 11432 },
    EndpointSpec { path: "/api/friend/recommendsv2/list", domain: ServiceDomain::Friend, qos_cmd: 11437 },
    EndpointSpec { path: "/api/friend/recommendsv2/read-requests", domain: ServiceDomain::Friend, qos_cmd: 12232 },
    EndpointSpec { path: "/api/friend/recommendsv2/remove", domain: ServiceDomain::Friend, qos_cmd: 11438 },
    EndpointSpec { path: "/api/friend/reject", domain: ServiceDomain::Friend, qos_cmd: 11428 },
    EndpointSpec { path: "/api/friend/remove", domain: ServiceDomain::Friend, qos_cmd: 11423 },
    EndpointSpec { path: "/api/friend/reqstatus", domain: ServiceDomain::Friend, qos_cmd: 11430 },
    EndpointSpec { path: "/api/friend/requested/list", domain: ServiceDomain::Friend, qos_cmd: 12203 },
    EndpointSpec { path: "/api/friend/search/by-user-name", domain: ServiceDomain::Friend, qos_cmd: 10004 },
    EndpointSpec { path: "/api/friend/sendreq", domain: ServiceDomain::Friend, qos_cmd: 11424 },
    EndpointSpec { path: "/api/friend/unblock", domain: ServiceDomain::Friend, qos_cmd: 11433 },
    EndpointSpec { path: "/api/friend/undo", domain: ServiceDomain::Friend, qos_cmd: 11441 },
    EndpointSpec { path: "/api/friendboard/create", domain: ServiceDomain::FriendBoard, qos_cmd: 12067 },
    EndpointSpec { path: "/api/friendboard/list", domain: ServiceDomain::FriendBoard, qos_cmd: 12065 },
    EndpointSpec { path: "/api/friendboard/multi_unpin", domain: ServiceDomain::FriendBoard, qos_cmd: 12069 },
    EndpointSpec { path: "/api/friendboard/reorder", domain: ServiceDomain::FriendBoard, qos_cmd: 12068 },
    EndpointSpec { path: "/api/getCloudViewerKey", domain: ServiceDomain::ZCloud, qos_cmd: 0 },
    EndpointSpec { path: "/api/getFamilyViewerKey", domain: ServiceDomain::ZFamily, qos_cmd: 0 },
    EndpointSpec { path: "/api/gid/decrypt", domain: ServiceDomain::Profile, qos_cmd: 12054 },
    EndpointSpec { path: "/api/gid/encrypt", domain: ServiceDomain::Profile, qos_cmd: 12053 },
    EndpointSpec { path: "/api/group/admins/add", domain: ServiceDomain::Group, qos_cmd: 11814 },
    EndpointSpec { path: "/api/group/admins/remove", domain: ServiceDomain::Group, qos_cmd: 11815 },
    EndpointSpec { path: "/api/group/analyse", domain: ServiceDomain::Group, qos_cmd: 12407 },
    EndpointSpec { path: "/api/group/asyncfile/msg", domain: ServiceDomain::File, qos_cmd: 13001 },
    EndpointSpec { path: "/api/group/asyncfile/upload", domain: ServiceDomain::File, qos_cmd: 13000 },
    EndpointSpec { path: "/api/group/blockedmems/add", domain: ServiceDomain::Group, qos_cmd: 11812 },
    EndpointSpec { path: "/api/group/blockedmems/list", domain: ServiceDomain::Group, qos_cmd: 11811 },
    EndpointSpec { path: "/api/group/blockedmems/remove", domain: ServiceDomain::Group, qos_cmd: 11813 },
    EndpointSpec { path: "/api/group/change-owner", domain: ServiceDomain::Group, qos_cmd: 10063 },
    EndpointSpec { path: "/api/group/contact", domain: ServiceDomain::Group, qos_cmd: 11827 },
    EndpointSpec { path: "/api/group/create", domain: ServiceDomain::Group, qos_cmd: 11185 },
    EndpointSpec { path: "/api/group/create/v2", domain: ServiceDomain::Group, qos_cmd: 12443 },
    EndpointSpec { path: "/api/group/deleteconver", domain: ServiceDomain::Group, qos_cmd: 11835 },
    EndpointSpec { path: "/api/group/deletemsg", domain: ServiceDomain::Group, qos_cmd: 11834 },
    EndpointSpec { path: "/api/group/delivered", domain: ServiceDomain::Group, qos_cmd: 11166 },
    EndpointSpec { path: "/api/group/deliveredv2", domain: ServiceDomain::Group, qos_cmd: 12119 },
    EndpointSpec { path: "/api/group/disperse", domain: ServiceDomain::Group, qos_cmd: 11832 },
    EndpointSpec { path: "/api/group/forward", domain: ServiceDomain::File, qos_cmd: 11818 },
    EndpointSpec { path: "/api/group/getStatusMsg", domain: ServiceDomain::Group, qos_cmd: 12017 },
    EndpointSpec { path: "/api/group/getgi", domain: ServiceDomain::Group, qos_cmd: 0 },
    EndpointSpec { path: "/api/group/getgi/v2", domain: ServiceDomain::Group, qos_cmd: 11162 },
    EndpointSpec { path: "/api/group/getlg", domain: ServiceDomain::Group, qos_cmd: 0 },
    EndpointSpec { path: "/api/group/getlg/e2ee", domain: ServiceDomain::Group, qos_cmd: 12146 },
    EndpointSpec { path: "/api/group/getlg/v2", domain: ServiceDomain::Group, qos_cmd: 0 },
    EndpointSpec { path: "/api/group/getlg/v3", domain: ServiceDomain::Group, qos_cmd: 11161 },
    EndpointSpec { path: "/api/group/getlg/v4", domain: ServiceDomain::Group, qos_cmd: 12027 },
    EndpointSpec { path: "/api/group/getmg", domain: ServiceDomain::Group, qos_cmd: 12604 },
    EndpointSpec { path: "/api/group/getmg-v2", domain: ServiceDomain::Group, qos_cmd: 12028 },
    EndpointSpec { path: "/api/group/gif", domain: ServiceDomain::File, qos_cmd: 11194 },
    EndpointSpec { path: "/api/group/history", domain: ServiceDomain::Group, qos_cmd: 11240 },
    EndpointSpec { path: "/api/group/inv-box/inv-info", domain: ServiceDomain::Group, qos_cmd: 12173 },
    EndpointSpec { path: "/api/group/inv-box/join", domain: ServiceDomain::Group, qos_cmd: 12172 },
    EndpointSpec { path: "/api/group/inv-box/list", domain: ServiceDomain::Group, qos_cmd: 12170 },
    EndpointSpec { path: "/api/group/inv-box/mdel-inv", domain: ServiceDomain::Group, qos_cmd: 12171 },
    EndpointSpec { path: "/api/group/invite", domain: ServiceDomain::Group, qos_cmd: 11186 },
    EndpointSpec { path: "/api/group/invite/multi", domain: ServiceDomain::Group, qos_cmd: 12605 },
    EndpointSpec { path: "/api/group/invite/v2", domain: ServiceDomain::Group, qos_cmd: 12444 },
    EndpointSpec { path: "/api/group/kickout", domain: ServiceDomain::Group, qos_cmd: 11187 },
    EndpointSpec { path: "/api/group/kickout/multi", domain: ServiceDomain::Group, qos_cmd: 12606 },
    EndpointSpec { path: "/api/group/leave", domain: ServiceDomain::Group, qos_cmd: 11189 },
    EndpointSpec { path: "/api/group/link/detail", domain: ServiceDomain::Group, qos_cmd: 11821 },
    EndpointSpec { path: "/api/group/link/disable", domain: ServiceDomain::Group, qos_cmd: 11823 },
    EndpointSpec { path: "/api/group/link/ginfo", domain: ServiceDomain::Group, qos_cmd: 11824 },
    EndpointSpec { path: "/api/group/link/join", domain: ServiceDomain::Group, qos_cmd: 11825 },
    EndpointSpec { path: "/api/group/link/new", domain: ServiceDomain::Group, qos_cmd: 11822 },
    EndpointSpec { path: "/api/group/mention", domain: ServiceDomain::Group, qos_cmd: 11198 },
    EndpointSpec { path: "/api/group/mforward", domain: ServiceDomain::File, qos_cmd: 12442 },
    EndpointSpec { path: "/api/group/multi_undomsg", domain: ServiceDomain::Group, qos_cmd: 12116 },
    EndpointSpec { path: "/api/group/pending-mems/list", domain: ServiceDomain::Group, qos_cmd: 10064 },
    EndpointSpec { path: "/api/group/pending-mems/review", domain: ServiceDomain::Group, qos_cmd: 10065 },
    EndpointSpec { path: "/api/group/photo_original/send", domain: ServiceDomain::File, qos_cmd: 11826 },
    EndpointSpec { path: "/api/group/photo_original/upload", domain: ServiceDomain::File, qos_cmd: 11820 },
    EndpointSpec { path: "/api/group/photo_url", domain: ServiceDomain::File, qos_cmd: 11830 },
    EndpointSpec { path: "/api/group/quota/community", domain: ServiceDomain::Group, qos_cmd: 12181 },
    EndpointSpec { path: "/api/group/quota/members-comm", domain: ServiceDomain::Group, qos_cmd: 12182 },
    EndpointSpec { path: "/api/group/quote", domain: ServiceDomain::Group, qos_cmd: 11197 },
    EndpointSpec { path: "/api/group/react_delivered", domain: ServiceDomain::Reaction, qos_cmd: 12424 },
    EndpointSpec { path: "/api/group/react_seen", domain: ServiceDomain::Reaction, qos_cmd: 12449 },
    EndpointSpec { path: "/api/group/reaction", domain: ServiceDomain::Reaction, qos_cmd: 12411 },
    EndpointSpec { path: "/api/group/seen", domain: ServiceDomain::Group, qos_cmd: 11167 },
    EndpointSpec { path: "/api/group/seenv2", domain: ServiceDomain::Group, qos_cmd: 12124 },
    EndpointSpec { path: "/api/group/sendlink", domain: ServiceDomain::Group, qos_cmd: 11193 },
    EndpointSpec { path: "/api/group/sendmp3", domain: ServiceDomain::File, qos_cmd: 11169 },
    EndpointSpec { path: "/api/group/sendmsg", domain: ServiceDomain::Group, qos_cmd: 11163 },
    EndpointSpec { path: "/api/group/sendpt", domain: ServiceDomain::File, qos_cmd: 11164 },
    EndpointSpec { path: "/api/group/setting/update", domain: ServiceDomain::Group, qos_cmd: 11816 },
    EndpointSpec { path: "/api/group/sharefile", domain: ServiceDomain::File, qos_cmd: 11190 },
    EndpointSpec { path: "/api/group/sharefile_full", domain: ServiceDomain::File, qos_cmd: 11191 },
    EndpointSpec { path: "/api/group/sticker", domain: ServiceDomain::Group, qos_cmd: 11165 },
    EndpointSpec { path: "/api/group/topic/remove", domain: ServiceDomain::Group, qos_cmd: 11829 },
    EndpointSpec { path: "/api/group/typing", domain: ServiceDomain::Group, qos_cmd: 11196 },
    EndpointSpec { path: "/api/group/undomsg", domain: ServiceDomain::Group, qos_cmd: 11192 },
    EndpointSpec { path: "/api/group/upavatar", domain: ServiceDomain::File, qos_cmd: 11195 },
    EndpointSpec { path: "/api/group/updateinfo", domain: ServiceDomain::Group, qos_cmd: 11188 },
    EndpointSpec { path: "/api/group/upgrade/community", domain: ServiceDomain::Group, qos_cmd: 12180 },
    EndpointSpec { path: "/api/group/upload/photo", domain: ServiceDomain::UpFile, qos_cmd: 12652 },
    EndpointSpec { path: "/api/group/userctx/multiget", domain: ServiceDomain::Group, qos_cmd: 12607 },
    EndpointSpec { path: "/api/group/video/file/upload", domain: ServiceDomain::File, qos_cmd: 12061 },
    EndpointSpec { path: "/api/group/video/thumb/upload", domain: ServiceDomain::File, qos_cmd: 12062 },
    EndpointSpec { path: "/api/group/voice/upload", domain: ServiceDomain::File, qos_cmd: 12063 },
    EndpointSpec { path: "/api/group/zcloud-upload/photo", domain: ServiceDomain::ZCloudUpFile, qos_cmd: 12672 },
    EndpointSpec { path: "/api/hiddenconvers/add-remove", domain: ServiceDomain::Conversation, qos_cmd: 10049 },
    EndpointSpec { path: "/api/hiddenconvers/get-all", domain: ServiceDomain::Conversation, qos_cmd: 10048 },
    EndpointSpec { path: "/api/hiddenconvers/reset", domain: ServiceDomain::Conversation, qos_cmd: 10051 },
    EndpointSpec { path: "/api/hiddenconvers/update-pin", domain: ServiceDomain::Conversation, qos_cmd: 10050 },
    EndpointSpec { path: "/api/lan/friends", domain: ServiceDomain::LanFriend, qos_cmd: 12260 },
    EndpointSpec { path: "/api/lan/leave", domain: ServiceDomain::LanFriend, qos_cmd: 12262 },
    EndpointSpec { path: "/api/lan/samemacs", domain: ServiceDomain::LanFriend, qos_cmd: 12261 },
    EndpointSpec { path: "/api/lan/status", domain: ServiceDomain::LanFriend, qos_cmd: 12264 },
    EndpointSpec { path: "/api/lan/submit", domain: ServiceDomain::LanFriend, qos_cmd: 12263 },
    EndpointSpec { path: "/api/login/actlistv2", domain: ServiceDomain::Auth, qos_cmd: 11346 },
    EndpointSpec { path: "/api/login/chkUpdate", domain: ServiceDomain::Auth, qos_cmd: 11160 },
    EndpointSpec { path: "/api/login/completeRemoveData", domain: ServiceDomain::Auth, qos_cmd: 11179 },
    EndpointSpec { path: "/api/login/fbAuth", domain: ServiceDomain::Auth, qos_cmd: 11341 },
    EndpointSpec { path: "/api/login/fblogout", domain: ServiceDomain::Auth, qos_cmd: 11339 },
    EndpointSpec { path: "/api/login/getActiveCodeByZalo", domain: ServiceDomain::Auth, qos_cmd: 11337 },
    EndpointSpec { path: "/api/login/getCaptcha", domain: ServiceDomain::Auth, qos_cmd: 11325 },
    EndpointSpec { path: "/api/login/getFbAuthInfo", domain: ServiceDomain::Auth, qos_cmd: 11343 },
    EndpointSpec { path: "/api/login/getLoginInfo", domain: ServiceDomain::Auth, qos_cmd: 11134 },
    EndpointSpec { path: "/api/login/getServerInfo", domain: ServiceDomain::Auth, qos_cmd: 11323 },
    EndpointSpec { path: "/api/login/getSupportCountry", domain: ServiceDomain::Auth, qos_cmd: 11322 },
    EndpointSpec { path: "/api/login/hasNewMsg", domain: ServiceDomain::Auth, qos_cmd: 12382 },
    EndpointSpec { path: "/api/login/linkFacebook", domain: ServiceDomain::Auth, qos_cmd: 11338 },
    EndpointSpec { path: "/api/login/logOut", domain: ServiceDomain::Auth, qos_cmd: 11135 },
    EndpointSpec { path: "/api/login/loginByFacebook", domain: ServiceDomain::Auth, qos_cmd: 11336 },
    EndpointSpec { path: "/api/login/loginByFacebookWithSecure", domain: ServiceDomain::Auth, qos_cmd: 12601 },
    EndpointSpec { path: "/api/login/loginByPassw", domain: ServiceDomain::Auth, qos_cmd: 0 },
    EndpointSpec { path: "/api/login/loginByPasswv2", domain: ServiceDomain::Auth, qos_cmd: 11176 },
    EndpointSpec { path: "/api/login/loginByResetPwd", domain: ServiceDomain::Auth, qos_cmd: 12021 },
    EndpointSpec { path: "/api/login/migrateSS", domain: ServiceDomain::Auth, qos_cmd: 0 },
    EndpointSpec { path: "/api/login/popup", domain: ServiceDomain::Auth, qos_cmd: 11327 },
    EndpointSpec { path: "/api/login/reqqr", domain: ServiceDomain::Auth, qos_cmd: 11133 },
    EndpointSpec { path: "/api/login/setting", domain: ServiceDomain::Auth, qos_cmd: 11329 },
    EndpointSpec { path: "/api/login/ssoSyncMp3", domain: ServiceDomain::Auth, qos_cmd: 12600 },
    EndpointSpec { path: "/api/media/oneone/list", domain: ServiceDomain::SendToMeMediaStore, qos_cmd: 12220 },
    EndpointSpec { path: "/api/media/oneone/preview", domain: ServiceDomain::SendToMeMediaStore, qos_cmd: 12221 },
    EndpointSpec { path: "/api/media/oneone/remove", domain: ServiceDomain::SendToMeMediaStore, qos_cmd: 12222 },
    EndpointSpec { path: "/api/mediastore/list", domain: ServiceDomain::MediaStore, qos_cmd: 11841 },
    EndpointSpec { path: "/api/mediastore/preview", domain: ServiceDomain::MediaStore, qos_cmd: 11843 },
    EndpointSpec { path: "/api/mediastore/remove", domain: ServiceDomain::MediaStore, qos_cmd: 11842 },
    EndpointSpec { path: "/api/message/asyncfile/msg", domain: ServiceDomain::File, qos_cmd: 11777 },
    EndpointSpec { path: "/api/message/asyncfile/upload", domain: ServiceDomain::File, qos_cmd: 11776 },
    EndpointSpec { path: "/api/message/cancel_pull_mobile_msg", domain: ServiceDomain::File, qos_cmd: 12700 },
    EndpointSpec { path: "/api/message/contact", domain: ServiceDomain::Chat, qos_cmd: 11774 },
    EndpointSpec { path: "/api/message/delete", domain: ServiceDomain::Chat, qos_cmd: 11779 },
    EndpointSpec { path: "/api/message/delete_snapshot_mobile_msg", domain: ServiceDomain::File, qos_cmd: 12003 },
    EndpointSpec { path: "/api/message/deleteconver", domain: ServiceDomain::Chat, qos_cmd: 11778 },
    EndpointSpec { path: "/api/message/delivered", domain: ServiceDomain::Chat, qos_cmd: 11153 },
    EndpointSpec { path: "/api/message/deliveredv2", domain: ServiceDomain::Chat, qos_cmd: 12117 },
    EndpointSpec { path: "/api/message/effect/get", domain: ServiceDomain::Sticker, qos_cmd: 11743 },
    EndpointSpec { path: "/api/message/effects", domain: ServiceDomain::Sticker, qos_cmd: 11742 },
    EndpointSpec { path: "/api/message/fetchImportant", domain: ServiceDomain::Chat, qos_cmd: 12114 },
    EndpointSpec { path: "/api/message/forward", domain: ServiceDomain::File, qos_cmd: 11199 },
    EndpointSpec { path: "/api/message/getStatusMsg", domain: ServiceDomain::Chat, qos_cmd: 12016 },
    EndpointSpec { path: "/api/message/get_backupmsginfo", domain: ServiceDomain::File, qos_cmd: 12096 },
    EndpointSpec { path: "/api/message/get_crossdb", domain: ServiceDomain::File, qos_cmd: 12412 },
    EndpointSpec { path: "/api/message/gif", domain: ServiceDomain::File, qos_cmd: 11292 },
    EndpointSpec { path: "/api/message/giphy/cates", domain: ServiceDomain::Sticker, qos_cmd: 11294 },
    EndpointSpec { path: "/api/message/giphy/dicts", domain: ServiceDomain::Sticker, qos_cmd: 11298 },
    EndpointSpec { path: "/api/message/giphy/gifs", domain: ServiceDomain::Sticker, qos_cmd: 11295 },
    EndpointSpec { path: "/api/message/giphy/gifsbydict", domain: ServiceDomain::Sticker, qos_cmd: 11299 },
    EndpointSpec { path: "/api/message/giphy/search", domain: ServiceDomain::Sticker, qos_cmd: 11297 },
    EndpointSpec { path: "/api/message/giphy/trending", domain: ServiceDomain::Sticker, qos_cmd: 11296 },
    EndpointSpec { path: "/api/message/guggy/default", domain: ServiceDomain::Sticker, qos_cmd: 11749 },
    EndpointSpec { path: "/api/message/guggy/search", domain: ServiceDomain::Sticker, qos_cmd: 11750 },
    EndpointSpec { path: "/api/message/link", domain: ServiceDomain::Chat, qos_cmd: 11286 },
    EndpointSpec { path: "/api/message/mforward", domain: ServiceDomain::File, qos_cmd: 12440 },
    EndpointSpec { path: "/api/message/multi_undo", domain: ServiceDomain::Chat, qos_cmd: 12115 },
    EndpointSpec { path: "/api/message/parselink", domain: ServiceDomain::File, qos_cmd: 11285 },
    EndpointSpec { path: "/api/message/photo", domain: ServiceDomain::File, qos_cmd: 11152 },
    EndpointSpec { path: "/api/message/photo_original/send", domain: ServiceDomain::File, qos_cmd: 11773 },
    EndpointSpec { path: "/api/message/photo_original/upload", domain: ServiceDomain::File, qos_cmd: 11772 },
    EndpointSpec { path: "/api/message/photo_url", domain: ServiceDomain::File, qos_cmd: 11775 },
    EndpointSpec { path: "/api/message/pull_mobile_msg", domain: ServiceDomain::File, qos_cmd: 0 },
    EndpointSpec { path: "/api/message/quote", domain: ServiceDomain::Chat, qos_cmd: 11771 },
    EndpointSpec { path: "/api/message/react_delivered", domain: ServiceDomain::Reaction, qos_cmd: 12423 },
    EndpointSpec { path: "/api/message/react_seen", domain: ServiceDomain::Reaction, qos_cmd: 12448 },
    EndpointSpec { path: "/api/message/reaction", domain: ServiceDomain::Reaction, qos_cmd: 12410 },
    EndpointSpec { path: "/api/message/renewlink", domain: ServiceDomain::File, qos_cmd: 12094 },
    EndpointSpec { path: "/api/message/scanurl", domain: ServiceDomain::File, qos_cmd: 12400 },
    EndpointSpec { path: "/api/message/seen", domain: ServiceDomain::Chat, qos_cmd: 11150 },
    EndpointSpec { path: "/api/message/seenv2", domain: ServiceDomain::Chat, qos_cmd: 12118 },
    EndpointSpec { path: "/api/message/sharefile", domain: ServiceDomain::File, qos_cmd: 11145 },
    EndpointSpec { path: "/api/message/sharefile_full", domain: ServiceDomain::File, qos_cmd: 11146 },
    EndpointSpec { path: "/api/message/sms", domain: ServiceDomain::Chat, qos_cmd: 11151 },
    EndpointSpec { path: "/api/message/sticker", domain: ServiceDomain::Chat, qos_cmd: 11154 },
    EndpointSpec { path: "/api/message/sticker/ai/list", domain: ServiceDomain::Sticker, qos_cmd: 12190 },
    EndpointSpec { path: "/api/message/sticker/category/detail", domain: ServiceDomain::Sticker, qos_cmd: 11156 },
    EndpointSpec { path: "/api/message/sticker/category/list", domain: ServiceDomain::Sticker, qos_cmd: 11155 },
    EndpointSpec { path: "/api/message/sticker/category/list/v2", domain: ServiceDomain::Sticker, qos_cmd: 12020 },
    EndpointSpec { path: "/api/message/sticker/category/sticker_detail", domain: ServiceDomain::Sticker, qos_cmd: 11284 },
    EndpointSpec { path: "/api/message/sticker/personalized/list", domain: ServiceDomain::Sticker, qos_cmd: 11745 },
    EndpointSpec { path: "/api/message/sticker/personalized/update", domain: ServiceDomain::Sticker, qos_cmd: 11746 },
    EndpointSpec { path: "/api/message/sticker/recommended", domain: ServiceDomain::Sticker, qos_cmd: 11748 },
    EndpointSpec { path: "/api/message/sticker/search", domain: ServiceDomain::Sticker, qos_cmd: 11747 },
    EndpointSpec { path: "/api/message/sticker/sticker_detail", domain: ServiceDomain::Sticker, qos_cmd: 11279 },
    EndpointSpec { path: "/api/message/sticker/suggest/keywords", domain: ServiceDomain::Sticker, qos_cmd: 11740 },
    EndpointSpec { path: "/api/message/sticker/suggest/stickers", domain: ServiceDomain::Sticker, qos_cmd: 11741 },
    EndpointSpec { path: "/api/message/sticker/suggestion", domain: ServiceDomain::Sticker, qos_cmd: 11751 },
    EndpointSpec { path: "/api/message/sticker/tenor/mapping", domain: ServiceDomain::Sticker, qos_cmd: 12015 },
    EndpointSpec { path: "/api/message/typing", domain: ServiceDomain::Chat, qos_cmd: 11144 },
    EndpointSpec { path: "/api/message/undo", domain: ServiceDomain::Chat, qos_cmd: 11281 },
    EndpointSpec { path: "/api/message/upload/photo", domain: ServiceDomain::UpFile, qos_cmd: 12651 },
    EndpointSpec { path: "/api/message/upthumb", domain: ServiceDomain::File, qos_cmd: 11293 },
    EndpointSpec { path: "/api/message/video/file/upload", domain: ServiceDomain::File, qos_cmd: 12058 },
    EndpointSpec { path: "/api/message/video/thumb/upload", domain: ServiceDomain::File, qos_cmd: 12059 },
    EndpointSpec { path: "/api/message/voice/upload", domain: ServiceDomain::File, qos_cmd: 12060 },
    EndpointSpec { path: "/api/message/voicemp3", domain: ServiceDomain::File, qos_cmd: 11148 },
    EndpointSpec { path: "/api/message/zcloud-upload/photo", domain: ServiceDomain::ZCloudUpFile, qos_cmd: 12671 },
    EndpointSpec { path: "/api/pinconvers/list", domain: ServiceDomain::Conversation, qos_cmd: 12120 },
    EndpointSpec { path: "/api/pinconvers/update", domain: ServiceDomain::Conversation, qos_cmd: 12121 },
    EndpointSpec { path: "/api/pinconvers/updatev2", domain: ServiceDomain::Conversation, qos_cmd: 12122 },
    EndpointSpec { path: "/api/poll/create", domain: ServiceDomain::GroupPoll, qos_cmd: 12080 },
    EndpointSpec { path: "/api/poll/detail", domain: ServiceDomain::GroupPoll, qos_cmd: 12081 },
    EndpointSpec { path: "/api/poll/end", domain: ServiceDomain::GroupPoll, qos_cmd: 12089 },
    EndpointSpec { path: "/api/poll/option/add", domain: ServiceDomain::GroupPoll, qos_cmd: 12083 },
    EndpointSpec { path: "/api/poll/share", domain: ServiceDomain::GroupPoll, qos_cmd: 12085 },
    EndpointSpec { path: "/api/poll/vote", domain: ServiceDomain::GroupPoll, qos_cmd: 12084 },
    EndpointSpec { path: "/api/preloadconvers/get-last-msgs", domain: ServiceDomain::Conversation, qos_cmd: 10053 },
    EndpointSpec { path: "/api/preloadconvers/get-last-seen", domain: ServiceDomain::Chat, qos_cmd: 12009 },
    EndpointSpec { path: "/api/prodcatalog/catalog/create", domain: ServiceDomain::Catalog, qos_cmd: 12073 },
    EndpointSpec { path: "/api/prodcatalog/catalog/delete", domain: ServiceDomain::Catalog, qos_cmd: 12079 },
    EndpointSpec { path: "/api/prodcatalog/catalog/list", domain: ServiceDomain::Catalog, qos_cmd: 12038 },
    EndpointSpec { path: "/api/prodcatalog/catalog/register", domain: ServiceDomain::Catalog, qos_cmd: 12031 },
    EndpointSpec { path: "/api/prodcatalog/catalog/update", domain: ServiceDomain::Catalog, qos_cmd: 12078 },
    EndpointSpec { path: "/api/prodcatalog/product/create", domain: ServiceDomain::Catalog, qos_cmd: 12040 },
    EndpointSpec { path: "/api/prodcatalog/product/delete", domain: ServiceDomain::Catalog, qos_cmd: 12042 },
    EndpointSpec { path: "/api/prodcatalog/product/list", domain: ServiceDomain::Catalog, qos_cmd: 12039 },
    EndpointSpec { path: "/api/prodcatalog/product/mdelete", domain: ServiceDomain::Catalog, qos_cmd: 12127 },
    EndpointSpec { path: "/api/prodcatalog/product/update", domain: ServiceDomain::Catalog, qos_cmd: 12041 },
    EndpointSpec { path: "/api/prodcatalog/product/view", domain: ServiceDomain::Catalog, qos_cmd: 12057 },
    EndpointSpec { path: "/api/product/upload/photo", domain: ServiceDomain::File, qos_cmd: 12036 },
    EndpointSpec { path: "/api/profile/upavatar", domain: ServiceDomain::File, qos_cmd: 11819 },
    EndpointSpec { path: "/api/quickmessage/create", domain: ServiceDomain::QuickMessage, qos_cmd: 12029 },
    EndpointSpec { path: "/api/quickmessage/delete", domain: ServiceDomain::QuickMessage, qos_cmd: 12032 },
    EndpointSpec { path: "/api/quickmessage/list", domain: ServiceDomain::QuickMessage, qos_cmd: 12025 },
    EndpointSpec { path: "/api/quickmessage/update", domain: ServiceDomain::QuickMessage, qos_cmd: 12026 },
    EndpointSpec { path: "/api/react/gLastSn", domain: ServiceDomain::Reaction, qos_cmd: 12450 },
    EndpointSpec { path: "/api/recentsearch/list", domain: ServiceDomain::RecentSearch, qos_cmd: 12125 },
    EndpointSpec { path: "/api/recentsearch/update", domain: ServiceDomain::RecentSearch, qos_cmd: 12126 },
    EndpointSpec { path: "/api/register/", domain: ServiceDomain::Auth, qos_cmd: 0 },
    EndpointSpec { path: "/api/register/getActiveCodeBySms", domain: ServiceDomain::Auth, qos_cmd: 11331 },
    EndpointSpec { path: "/api/register/getActiveCodeByVoice", domain: ServiceDomain::Auth, qos_cmd: 11332 },
    EndpointSpec { path: "/api/register/signUpWithPwd", domain: ServiceDomain::Auth, qos_cmd: 12018 },
    EndpointSpec { path: "/api/register/validateActiveCode", domain: ServiceDomain::Auth, qos_cmd: 11333 },
    EndpointSpec { path: "/api/register/verifyExt", domain: ServiceDomain::Auth, qos_cmd: 11347 },
    EndpointSpec { path: "/api/register/verifyPhone", domain: ServiceDomain::Auth, qos_cmd: 11330 },
    EndpointSpec { path: "/api/report/abuse-v2", domain: ServiceDomain::Profile, qos_cmd: 15295 },
    EndpointSpec { path: "/api/setting/me", domain: ServiceDomain::Auth, qos_cmd: 12113 },
    EndpointSpec { path: "/api/setting/rating", domain: ServiceDomain::Auth, qos_cmd: 12110 },
    EndpointSpec { path: "/api/setting/update", domain: ServiceDomain::Auth, qos_cmd: 12033 },
    EndpointSpec { path: "/api/social/avatar-list", domain: ServiceDomain::Profile, qos_cmd: 12451 },
    EndpointSpec { path: "/api/social/del-avatars", domain: ServiceDomain::Profile, qos_cmd: 12452 },
    EndpointSpec { path: "/api/social/ekyc/push-oa", domain: ServiceDomain::Profile, qos_cmd: 12151 },
    EndpointSpec { path: "/api/social/friend/active-pcweb", domain: ServiceDomain::Profile, qos_cmd: 12072 },
    EndpointSpec { path: "/api/social/friend/get-bizacc", domain: ServiceDomain::Profile, qos_cmd: 12074 },
    EndpointSpec { path: "/api/social/friend/getclosedfriends", domain: ServiceDomain::Profile, qos_cmd: 11141 },
    EndpointSpec { path: "/api/social/friend/getfriends", domain: ServiceDomain::Profile, qos_cmd: 11137 },
    EndpointSpec { path: "/api/social/friend/getminiprofiles", domain: ServiceDomain::Profile, qos_cmd: 12134 },
    EndpointSpec { path: "/api/social/friend/getprofiles", domain: ServiceDomain::Profile, qos_cmd: 0 },
    EndpointSpec { path: "/api/social/friend/getprofiles/v2", domain: ServiceDomain::Profile, qos_cmd: 11140 },
    EndpointSpec { path: "/api/social/friend/onlines", domain: ServiceDomain::Profile, qos_cmd: 11290 },
    EndpointSpec { path: "/api/social/friend/phonebook", domain: ServiceDomain::Profile, qos_cmd: 11862 },
    EndpointSpec { path: "/api/social/friend/phonebook/v2", domain: ServiceDomain::Profile, qos_cmd: 12428 },
    EndpointSpec { path: "/api/social/friend/verify", domain: ServiceDomain::Profile, qos_cmd: 11138 },
    EndpointSpec { path: "/api/social/group/members", domain: ServiceDomain::Profile, qos_cmd: 12030 },
    EndpointSpec { path: "/api/social/oa/block", domain: ServiceDomain::Profile, qos_cmd: 12681 },
    EndpointSpec { path: "/api/social/oa/convertid", domain: ServiceDomain::Profile, qos_cmd: 11863 },
    EndpointSpec { path: "/api/social/oa/unblock", domain: ServiceDomain::Profile, qos_cmd: 12682 },
    EndpointSpec { path: "/api/social/profile/avatar", domain: ServiceDomain::Profile, qos_cmd: 11860 },
    EndpointSpec { path: "/api/social/profile/avatar-url", domain: ServiceDomain::Profile, qos_cmd: 12153 },
    EndpointSpec { path: "/api/social/profile/biz-off-remind", domain: ServiceDomain::Profile, qos_cmd: 12131 },
    EndpointSpec { path: "/api/social/profile/biz-register-trial", domain: ServiceDomain::Profile, qos_cmd: 12130 },
    EndpointSpec { path: "/api/social/profile/biz-register-trial-v2", domain: ServiceDomain::Profile, qos_cmd: 12152 },
    EndpointSpec { path: "/api/social/profile/changefgtobg", domain: ServiceDomain::Profile, qos_cmd: 12135 },
    EndpointSpec { path: "/api/social/profile/deactive", domain: ServiceDomain::Profile, qos_cmd: 11143 },
    EndpointSpec { path: "/api/social/profile/extra", domain: ServiceDomain::Profile, qos_cmd: 11864 },
    EndpointSpec { path: "/api/social/profile/getmute", domain: ServiceDomain::Profile, qos_cmd: 11280 },
    EndpointSpec { path: "/api/social/profile/getrank", domain: ServiceDomain::Profile, qos_cmd: 12012 },
    EndpointSpec { path: "/api/social/profile/lastOnline", domain: ServiceDomain::Profile, qos_cmd: 12090 },
    EndpointSpec { path: "/api/social/profile/me", domain: ServiceDomain::Profile, qos_cmd: 0 },
    EndpointSpec { path: "/api/social/profile/me-v2", domain: ServiceDomain::Profile, qos_cmd: 11139 },
    EndpointSpec { path: "/api/social/profile/mode", domain: ServiceDomain::Profile, qos_cmd: 11865 },
    EndpointSpec { path: "/api/social/profile/ping", domain: ServiceDomain::Profile, qos_cmd: 11142 },
    EndpointSpec { path: "/api/social/profile/reportabuse", domain: ServiceDomain::Profile, qos_cmd: 31582 },
    EndpointSpec { path: "/api/social/profile/setmute", domain: ServiceDomain::Profile, qos_cmd: 11288 },
    EndpointSpec { path: "/api/social/profile/status", domain: ServiceDomain::Profile, qos_cmd: 11291 },
    EndpointSpec { path: "/api/social/profile/update", domain: ServiceDomain::Profile, qos_cmd: 12075 },
    EndpointSpec { path: "/api/social/profile/updatelang", domain: ServiceDomain::Profile, qos_cmd: 11289 },
    EndpointSpec { path: "/api/social/profile/verification/status", domain: ServiceDomain::Profile, qos_cmd: 12150 },
    EndpointSpec { path: "/api/social/reuse-avatar", domain: ServiceDomain::Profile, qos_cmd: 12453 },
    EndpointSpec { path: "/api/subtab/seen", domain: ServiceDomain::Chat, qos_cmd: 0 },
    EndpointSpec { path: "/api/suggestconvers/list", domain: ServiceDomain::Conversation, qos_cmd: 11233 },
    EndpointSpec { path: "/api/sync_action/media", domain: ServiceDomain::SyncAction, qos_cmd: 16213 },
    EndpointSpec { path: "/api/syncmsg/confirm", domain: ServiceDomain::Auth, qos_cmd: 12111 },
    EndpointSpec { path: "/api/transfer-sync-v2/request-sync", domain: ServiceDomain::File, qos_cmd: 12888 },
    EndpointSpec { path: "/api/transfer/card", domain: ServiceDomain::Chat, qos_cmd: 15220 },
    EndpointSpec { path: "/api/transfer/conf", domain: ServiceDomain::Chat, qos_cmd: 15309 },
    EndpointSpec { path: "/api/transfer/create", domain: ServiceDomain::Chat, qos_cmd: 15306 },
    EndpointSpec { path: "/api/transfer/delete", domain: ServiceDomain::Chat, qos_cmd: 15308 },
    EndpointSpec { path: "/api/transfer/list", domain: ServiceDomain::Chat, qos_cmd: 15298 },
    EndpointSpec { path: "/api/transfer/update", domain: ServiceDomain::Chat, qos_cmd: 15307 },
    EndpointSpec { path: "/api/update/checkHasPassword", domain: ServiceDomain::Auth, qos_cmd: 12019 },
    EndpointSpec { path: "/api/update/password", domain: ServiceDomain::Auth, qos_cmd: 11335 },
    EndpointSpec { path: "/api/update/profile", domain: ServiceDomain::Auth, qos_cmd: 11334 },
    EndpointSpec { path: "/api/update/setting/2FA", domain: ServiceDomain::Auth, qos_cmd: 12066 },
    EndpointSpec { path: "/api/v1/emoji-status/friends", domain: ServiceDomain::Chat, qos_cmd: 0 },
    EndpointSpec { path: "/api/v1/emoji-status/resource-config", domain: ServiceDomain::Chat, qos_cmd: 0 },
    EndpointSpec { path: "/api/voicecall/answer", domain: ServiceDomain::VoiceCall, qos_cmd: 11303 },
    EndpointSpec { path: "/api/voicecall/answerack", domain: ServiceDomain::VoiceCall, qos_cmd: 11304 },
    EndpointSpec { path: "/api/voicecall/cancel", domain: ServiceDomain::VoiceCall, qos_cmd: 11305 },
    EndpointSpec { path: "/api/voicecall/conf", domain: ServiceDomain::VoiceCall, qos_cmd: 12006 },
    EndpointSpec { path: "/api/voicecall/endcall", domain: ServiceDomain::VoiceCall, qos_cmd: 11306 },
    EndpointSpec { path: "/api/voicecall/group/adduser", domain: ServiceDomain::VoiceCall, qos_cmd: 12435 },
    EndpointSpec { path: "/api/voicecall/group/answer", domain: ServiceDomain::VoiceCall, qos_cmd: 12436 },
    EndpointSpec { path: "/api/voicecall/group/broadcast", domain: ServiceDomain::VoiceCall, qos_cmd: 12098 },
    EndpointSpec { path: "/api/voicecall/group/cancel", domain: ServiceDomain::VoiceCall, qos_cmd: 12437 },
    EndpointSpec { path: "/api/voicecall/group/endcall", domain: ServiceDomain::VoiceCall, qos_cmd: 12438 },
    EndpointSpec { path: "/api/voicecall/group/finish", domain: ServiceDomain::VoiceCall, qos_cmd: 12446 },
    EndpointSpec { path: "/api/voicecall/group/join", domain: ServiceDomain::VoiceCall, qos_cmd: 12043 },
    EndpointSpec { path: "/api/voicecall/group/notify", domain: ServiceDomain::VoiceCall, qos_cmd: 12447 },
    EndpointSpec { path: "/api/voicecall/group/ping", domain: ServiceDomain::VoiceCall, qos_cmd: 12097 },
    EndpointSpec { path: "/api/voicecall/group/request", domain: ServiceDomain::VoiceCall, qos_cmd: 12434 },
    EndpointSpec { path: "/api/voicecall/group/requestcall", domain: ServiceDomain::VoiceCall, qos_cmd: 12433 },
    EndpointSpec { path: "/api/voicecall/group/ringring", domain: ServiceDomain::VoiceCall, qos_cmd: 12439 },
    EndpointSpec { path: "/api/voicecall/group/sharescreen", domain: ServiceDomain::VoiceCall, qos_cmd: 12044 },
    EndpointSpec { path: "/api/voicecall/group/state", domain: ServiceDomain::VoiceCall, qos_cmd: 12445 },
    EndpointSpec { path: "/api/voicecall/holdreq", domain: ServiceDomain::VoiceCall, qos_cmd: 11307 },
    EndpointSpec { path: "/api/voicecall/holdresp", domain: ServiceDomain::VoiceCall, qos_cmd: 11308 },
    EndpointSpec { path: "/api/voicecall/logendcall", domain: ServiceDomain::VoiceCall, qos_cmd: 11311 },
    EndpointSpec { path: "/api/voicecall/request", domain: ServiceDomain::VoiceCall, qos_cmd: 11301 },
    EndpointSpec { path: "/api/voicecall/requestaudio2video", domain: ServiceDomain::VoiceCall, qos_cmd: 12056 },
    EndpointSpec { path: "/api/voicecall/requestcall", domain: ServiceDomain::VoiceCall, qos_cmd: 11300 },
    EndpointSpec { path: "/api/voicecall/requestsharescreen", domain: ServiceDomain::VoiceCall, qos_cmd: 12064 },
    EndpointSpec { path: "/api/voicecall/ringring", domain: ServiceDomain::VoiceCall, qos_cmd: 11302 },
    EndpointSpec { path: "/api/voicecall/unholdreq", domain: ServiceDomain::VoiceCall, qos_cmd: 11309 },
    EndpointSpec { path: "/api/voicecall/unholdresp", domain: ServiceDomain::VoiceCall, qos_cmd: 11310 },
    EndpointSpec { path: "/api/znoise", domain: ServiceDomain::Profile, qos_cmd: 12390 },
];

pub fn lookup_endpoint(path: &str) -> Option<&'static EndpointSpec> {
    ALL_ENDPOINTS.iter().find(|e| e.path == path)
}

pub fn endpoint_count() -> usize {
    ALL_ENDPOINTS.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apply_server_map_all_v3_keys_and_endpoint_domains() {
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        let v3 = serde_json::json!({
            "chat": ["https://s-chat.zalo.me/"],
            "chat_e2e": ["https://s-e2e.zalo.me"],
            "group_e2e": ["https://s-ge2e.zalo.me"],
            "voice_call": ["https://s-vc.zalo.me"],
            "boards": ["https://s-boards.zalo.me"],
            "friendLan": ["https://s-flan.zalo.me"],
            "media_store_send2me": ["https://s-s2m.zalo.me"],
            "up_file": ["https://s-up.zalo.me"],
            "zcloud_up_file": ["https://s-zup.zalo.me"],
            "friend_board": ["https://s-fb.zalo.me"],
            "auto_reply": ["https://s-ar.zalo.me"],
            "quick_message": ["https://s-qm.zalo.me"],
            "recent_search": ["https://s-rs.zalo.me"],
            "catalog": ["https://s-cat.zalo.me"],
            "ai_features": ["https://s-ai.zalo.me"],
            "zcloud": ["https://s-zcld.zalo.me"],
            "zfamily": ["https://s-zfml.zalo.me"],
            "sync_action": ["https://s-sync.zalo.me"],
            "banner": ["https://s-ban.zalo.me"],
            "aext": ["https://s-aext.zalo.me"],
            "group_cloud_message": ["https://s-gcm.zalo.me"]
        });
        ep.apply_server_map(&v3, Some(&["wss://ws1.zalo.me".into()]));

        assert_eq!(ep.base_for(ServiceDomain::Chat), "https://s-chat.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::ChatE2ee), "https://s-e2e.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::GroupE2ee), "https://s-ge2e.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::VoiceCall), "https://s-vc.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::Board), "https://s-boards.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::LanFriend), "https://s-flan.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::SendToMeMediaStore), "https://s-s2m.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::UpFile), "https://s-up.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::ZCloudUpFile), "https://s-zup.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::FriendBoard), "https://s-fb.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::AutoReply), "https://s-ar.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::QuickMessage), "https://s-qm.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::RecentSearch), "https://s-rs.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::Catalog), "https://s-cat.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::AiFeatures), "https://s-ai.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::ZCloud), "https://s-zcld.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::ZFamily), "https://s-zfml.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::SyncAction), "https://s-sync.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::Banner), "https://s-ban.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::Aext), "https://s-aext.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::Cloud), "https://s-gcm.zalo.me");

        let e2ee_sms = lookup_endpoint("/api/e2ee/pc/message/sms").unwrap();
        assert_eq!(e2ee_sms.domain, ServiceDomain::ChatE2ee);
        assert_eq!(e2ee_sms.qos_cmd, 16000);
        assert_eq!(
            lookup_endpoint("/api/e2ee/pc/group/sms").unwrap().domain,
            ServiceDomain::GroupE2ee
        );
        assert_eq!(
            lookup_endpoint("/api/message/sticker").unwrap().domain,
            ServiceDomain::Chat
        );
        assert_eq!(
            lookup_endpoint("/api/preloadconvers/get-last-seen").unwrap().domain,
            ServiceDomain::Chat
        );
    }

    #[test]
    fn test_old_service_endpoints_json_deserializes_with_defaults() {
        let old_json = serde_json::json!({
            "base_domain": "zalo.me",
            "auth": "https://wpa.zalo.me",
            "chat": "https://chat-wpa.zalo.me",
            "group": "https://group-wpa.zalo.me",
            "group_poll": "https://group-wpa.zalo.me",
            "friend": "https://friend-wpa.zalo.me",
            "profile": "https://profile-wpa.zalo.me",
            "sticker": "https://sticker-wpa.zalo.me",
            "file": "https://files-wpa.zalo.me",
            "media_store": "https://media-wpa.zalo.me",
            "voice_call": "https://voicecall-wpa.zalo.me",
            "conversation": "https://convers-wpa.api.zalo.me",
            "group_board": "https://groupboard-wpa.api.zalo.me",
            "board": "https://board-wpa.api.zalo.me",
            "label": "https://label-wpa.api.zalo.me",
            "alias": "https://alias-wpa.api.zalo.me",
            "lan_friend": "https://friendlan-wpa.api.zalo.me",
            "cloud": "https://group-cm.api.zalo.me",
            "reaction": "https://chat-wpa.zalo.me",
            "send_to_me_media": "https://mediasend2me-wpa.api.zalo.me",
            "uin": "https://chat.zalo.me",
            "static_domain": "https://stc-chat.zdn.vn",
            "ws_urls": [],
            "overrides": {}
        });
        let ep: ServiceEndpoints = serde_json::from_value(old_json).unwrap();
        assert_eq!(ep.base_for(ServiceDomain::ChatE2ee), "https://chat-wpa.zalo.me");
        assert_eq!(ep.base_for(ServiceDomain::GroupE2ee), "https://group-wpa.zalo.me");
    }

    #[test]
    fn test_repro_sync_and_group_member_endpoint_domains() {
        assert_eq!(
            lookup_endpoint("/api/message/cancel_pull_mobile_msg").unwrap().domain,
            ServiceDomain::File
        );
        assert_eq!(
            lookup_endpoint("/api/message/get_crossdb").unwrap().domain,
            ServiceDomain::File
        );
        assert_eq!(
            lookup_endpoint("/api/message/pull_mobile_msg").unwrap().domain,
            ServiceDomain::File
        );
        assert_eq!(
            lookup_endpoint("/api/transfer-sync-v2/request-sync").unwrap().domain,
            ServiceDomain::File
        );
        assert_eq!(
            lookup_endpoint("/api/syncmsg/confirm").unwrap().domain,
            ServiceDomain::Auth
        );
        assert_eq!(
            lookup_endpoint("/api/social/group/members").unwrap().domain,
            ServiceDomain::Profile
        );
    }

    #[test]
    fn test_override_urls_and_candidate_urls_for_failover() {
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.apply_server_map(
            &serde_json::json!({
                "chat": [
                    "https://tt-chat1.zalo.me/",
                    "https://tt-chat2.zalo.me",
                    "https://tt-chat1.zalo.me",
                    "https://tt-chat3.zalo.me/"
                ],
                "group": [
                    "https://tt-group1.zalo.me",
                    "https://tt-group2.zalo.me"
                ]
            }),
            None,
        );
        assert_eq!(
            ep.override_urls_for(ServiceDomain::Chat),
            vec![
                "https://tt-chat1.zalo.me",
                "https://tt-chat2.zalo.me",
                "https://tt-chat3.zalo.me",
            ]
        );
        assert_eq!(
            ep.hosts_for(ServiceDomain::Chat),
            vec![
                "https://tt-chat1.zalo.me",
                "https://tt-chat2.zalo.me",
                "https://tt-chat3.zalo.me",
            ]
        );
        assert_eq!(
            ep.candidate_urls_for(ServiceDomain::Chat, "/api/message/sms"),
            vec![
                "https://tt-chat1.zalo.me/api/message/sms",
                "https://tt-chat2.zalo.me/api/message/sms",
                "https://tt-chat3.zalo.me/api/message/sms",
            ]
        );
        assert_eq!(
            ep.candidate_urls_for(ServiceDomain::Group, "/api/group/sendmsg"),
            vec![
                "https://tt-group1.zalo.me/api/group/sendmsg",
                "https://tt-group2.zalo.me/api/group/sendmsg",
            ]
        );
    }

    #[test]
    fn test_repro_unit2_endpoint_registry_domain_parity() {
        for path in [
            "/api/message/forward",
            "/api/group/forward",
            "/api/message/mforward",
            "/api/group/mforward",
            "/api/message/parselink",
            "/api/message/asyncfile/msg",
            "/api/message/asyncfile/upload",
            "/api/group/asyncfile/msg",
            "/api/group/asyncfile/upload",
            "/api/message/photo",
            "/api/message/photo_original/send",
            "/api/message/photo_original/upload",
            "/api/message/photo_url",
            "/api/group/sendpt",
            "/api/group/photo_original/send",
            "/api/group/photo_original/upload",
            "/api/group/photo_url",
            "/api/group/sharefile",
            "/api/group/sharefile_full",
            "/api/message/gif",
            "/api/group/gif",
            "/api/group/sendmp3",
            "/api/profile/upavatar",
            "/api/group/upavatar",
            "/api/message/renewlink",
            "/api/message/scanurl",
            "/api/message/delete_snapshot_mobile_msg",
            "/api/message/get_backupmsginfo",
        ] {
            assert_eq!(
                lookup_endpoint(path).unwrap_or_else(|| panic!("missing {path}")).domain,
                ServiceDomain::File,
                "{path} must route to ServiceDomain::File"
            );
        }

        for path in [
            "/api/message/giphy/cates",
            "/api/message/giphy/dicts",
            "/api/message/giphy/gifs",
            "/api/message/giphy/gifsbydict",
            "/api/message/giphy/search",
            "/api/message/giphy/trending",
            "/api/message/guggy/default",
            "/api/message/guggy/search",
        ] {
            assert_eq!(
                lookup_endpoint(path).unwrap_or_else(|| panic!("missing {path}")).domain,
                ServiceDomain::Sticker,
                "{path} must route to ServiceDomain::Sticker"
            );
        }

        for path in [
            "/api/group/reaction",
            "/api/group/react_delivered",
            "/api/group/react_seen",
            "/api/message/reaction",
            "/api/message/react_delivered",
            "/api/message/react_seen",
        ] {
            assert_eq!(
                lookup_endpoint(path).unwrap_or_else(|| panic!("missing {path}")).domain,
                ServiceDomain::Reaction,
                "{path} must route to ServiceDomain::Reaction"
            );
        }

        for path in [
            "/api/social/profile/lastOnline",
            "/api/gid/decrypt",
            "/api/gid/encrypt",
            "/api/enterprise/profiles",
            "/api/report/abuse-v2",
            "/api/social/ekyc/push-oa",
            "/api/social/oa/block",
            "/api/social/oa/convertid",
            "/api/social/oa/unblock",
            "/api/znoise",
        ] {
            assert_eq!(
                lookup_endpoint(path).unwrap_or_else(|| panic!("missing {path}")).domain,
                ServiceDomain::Profile,
                "{path} must route to ServiceDomain::Profile"
            );
        }
    }
}
