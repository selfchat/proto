//! Talking to a community server over iroh.
//!
//! A community server is reached by its iroh id under [`ALPN`], like a
//! mailbox server, so it needs no domain or open port. Its owner link
//! ([`OwnerLink`]) and invite links ([`InviteLink`]) carry that id.
//!
//! **Framing** is the same as [`crate::dm`]: length-prefixed JSON. Each
//! request is one QUIC bi-stream carrying one [`CommunityRequest`],
//! answered by one [`CommunityResponse`], except
//! [`CommunityRequest::Subscribe`], whose stream stays open and carries
//! [`LiveEvent`]s until either side closes it.
//!
//! **Signing in.** iroh authenticates the device that connects. The app's
//! first request on a connection is [`CommunityRequest::Hello`] with its
//! [`DeviceCert`]; the server checks the certificate names that device and
//! is signed by its identity, and from then on the connection is that
//! person. Every device of theirs is the same member. There are no
//! accounts or passwords. Only [`CommunityRequest::Info`] and
//! [`CommunityRequest::PreviewInvite`] work before signing in.
//!
//! **Catching up.** Everything that changes a community is an event with a
//! number, counting up across the server. Subscribing with `after` set to
//! the last number the app saw sends what it missed first (for the
//! communities it's in, and only channels it may see), then live events.
//! Typing and presence aren't kept: they're live only, numbered 0.
//!
//! **Voice channels.** [`CommunityRequest::JoinVoice`] puts this connection
//! in a voice channel (and out of any other: one voice channel per person).
//! Audio then travels as QUIC datagrams on the same connection. The app
//! sends its voice as [`VoiceSend`]s, which say how loud each packet is
//! (or as [`crate::call::AudioPacket`]s, from older apps); the server
//! sends it on to everyone else in the channel as a [`VoiceAudio`], which
//! says whose voice it is by their [`VoiceMember::id`]. A voice channel
//! takes any number of people unless it sets a [`Channel::voice_limit`]:
//! the server only passes on the [`limits::VOICES_AT_ONCE`] loudest people
//! talking, so a big channel costs each listener no more than a small one.
//! Nobody with their sound off is sent anything. People who may
//! [`crate::community_roles::Permission::MuteOthers`] can turn someone's
//! microphone off ([`CommunityRequest::MuteInVoice`]), and people who may
//! [`crate::community_roles::Permission::MoveOthers`] can move them to
//! another voice channel or take them out of voice
//! ([`CommunityRequest::MoveInVoice`], [`CommunityRequest::DisconnectFromVoice`]). Who's in each voice channel
//! is part of [`CommunityState::voice`], and changes arrive as live events
//! ([`EventKind::VoiceJoined`], [`EventKind::VoiceUpdated`],
//! [`EventKind::VoiceLeft`]). Who's talking arrives the same way
//! ([`EventKind::VoiceTalking`]), for everyone who can see the channel, in
//! it or not. Closing the connection leaves the channel. Like
//! the channels, voice isn't end-to-end encrypted: the server passes it on.
//!
//! **Files.** A picture or file goes up before the message that carries
//! it: [`CommunityRequest::Upload`] says its name, type and size, and the
//! file's bytes follow that frame on the same stream, raw. The answer is a
//! [`CommunityFile`], whose id [`CommunityRequest::Send`] then lists. A
//! file that isn't in a message within a day is thrown away.
//! [`CommunityRequest::Download`] is answered with a
//! [`CommunityResponse::File`] frame, then the file's bytes, raw, on the
//! same stream. Only members of the file's community can fetch it.
//!
//! **Search.** [`CommunityRequest::Search`] looks through the messages
//! of the channels you can see (or one of them) with the same filters a
//! chat's search has, a page at a time, newest first.
//!
//! **Emoji.** A community can have emoji of its own: a small picture and a
//! short name, written `:name:` in messages and reactions. They're part of
//! [`CommunityState::emoji`]; [`CommunityRequest::AddEmoji`] uploads one
//! like a file, and [`EventKind::EmojiChanged`] says the list changed.
//! Their pictures come with [`CommunityRequest::Download`], for any member.
//!
//! **Picture and banner.** [`CommunityRequest::SetCommunityPicture`] uploads
//! one like a file. [`CommunitySummary::picture`] and
//! [`CommunitySummary::banner`] are file ids for
//! [`CommunityRequest::Download`], for any member.
//!
//! **Bans and the moderator log.** [`CommunityRequest::Bans`] lists who's
//! banned, by whom and when. [`CommunityRequest::ModeratorLog`] lists what
//! moderators did ([`ModeratorAction`]), newest first. It never holds the
//! text of a deleted message.
//!
//! **Games.** An app can say which game its person is playing with
//! [`CommunityRequest::SetGame`], whether or not they're in a voice
//! channel. Everyone playing something is in [`CommunityState::playing`],
//! and [`EventKind::Playing`] says when that changes. The server never
//! stores it, and forgets it when the connection that said it closes.
//!
//! **Older and newer apps.** Unknown requests are answered with
//! [`CommunityErrorCode::Unsupported`]; unknown events and fields are
//! ignored ([`EventKind::Unknown`]). [`ServerInfo::features`] says what a
//! server can do.
//!
//! Channel messages aren't end-to-end encrypted: the server stores and
//! reads them, which is how it offers history to new members, search and
//! moderation. Direct chats and groups never come here.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde::{Deserialize, Serialize};

use crate::community_screen::GameActivity;
use crate::device_removal::DeviceRemoval;
use crate::dm::{Embed, ShownStatus};

use crate::identity::{DeviceCert, IdentityId};

pub use crate::community_roles::{
    permissions, rank, role_color, valid_role_color, CommunityRole, OverrideTarget, Permission, PermissionOverride, Place, Report, Who, EVERYONE, ROLE_COLORS,
};

/// ALPN for apps talking to a community server, version 1.
pub const ALPN: &[u8] = b"selfchat/community/1";

/// Limits every community server keeps to; servers may set lower ones.
pub mod limits {
    /// Characters in a community, channel or category name.
    pub const NAME: usize = 100;
    /// Characters in a community's description or a channel's topic.
    pub const TOPIC: usize = 1024;
    /// Characters in one message.
    pub const MESSAGE: usize = 4000;
    /// Messages in one page of history.
    pub const PAGE: u32 = 100;
    /// Bytes of messages, as JSON, in one [`super::CommunityResponse::Messages`],
    /// so it always fits a frame ([`crate::dm::MAX_FRAME`]) whatever link
    /// previews hold. History and search pages end early with `more` set;
    /// pins, which have no pages, leave out the pictures of the previews
    /// that don't fit.
    pub const PAGE_BYTES: usize = 768 * 1024;
    /// Characters in a reaction: one emoji (possibly several code points),
    /// or a community's own emoji written `:name:`, whose name can be 32.
    pub const REACTION: usize = 34;
    /// The highest [`super::Channel::voice_limit`]. Without a limit, a voice
    /// channel takes any number of people.
    pub const VOICE_LIMIT: u32 = 99;
    /// How many people's voices the server passes on at once: the loudest
    /// of those talking.
    pub const VOICES_AT_ONCE: usize = 4;
    /// How often, in milliseconds, a server repeats who's talking in a voice
    /// channel ([`super::EventKind::VoiceTalking`]) while someone is.
    pub const TALKING_REPEAT_MS: u64 = 3000;
    /// Bytes in one file.
    pub const FILE: u64 = 100 * 1024 * 1024;
    /// Files in one message.
    pub const FILES: usize = 10;
    /// Characters in a file's name.
    pub const FILE_NAME: usize = 255;
    /// People mentioned in one message.
    pub const MENTIONS: usize = 50;
    /// Characters in a member's name.
    pub const MEMBER_NAME: usize = 64;
    /// Characters in a search's words.
    pub const SEARCH: usize = 200;
    /// A community's own emoji.
    pub const EMOJI: usize = 100;
    /// Bytes in an emoji's picture.
    pub const EMOJI_FILE: u64 = 256 * 1024;
    /// Characters in an emoji's name (see [`super::valid_emoji_name`]).
    pub const EMOJI_NAME: std::ops::RangeInclusive<usize> = 2..=32;
    /// Roles in one community, besides everyone.
    pub const ROLES: usize = 100;
    /// Bytes in a community's picture.
    pub const PICTURE_FILE: u64 = 1024 * 1024;
    /// Bytes in a community's banner.
    pub const BANNER_FILE: u64 = 4 * 1024 * 1024;
}

// Links ----------------------------------------------------------------------

/// The link `selfchat-community owner-link` shows: whoever opens it first
/// creates a community on that server and becomes its owner.
/// `selfchat://community-owner/<base64url JSON>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct OwnerLink {
    pub v: u8,
    /// The community server's iroh id, base64url.
    pub server: String,
    /// A relay where the server was reachable. Hint only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// The one-time owner token, base64url.
    pub token: String,
}

impl OwnerLink {
    pub const PREFIX: &'static str = "selfchat://community-owner/";

    pub fn encode(&self) -> String {
        encode_link(Self::PREFIX, self)
    }

    pub fn decode(input: &str) -> Option<Self> {
        let link: Self = decode_link(Self::PREFIX, input)?;
        (link.v == 1 && !link.token.is_empty() && IdentityId::decode(&link.server).is_some()).then_some(link)
    }
}

/// A link that lets someone join a community.
/// `selfchat://community/<base64url JSON>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct InviteLink {
    pub v: u8,
    /// The community server's iroh id, base64url.
    pub server: String,
    /// A relay where the server was reachable. Hint only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// The invite's code, as the server made it.
    pub code: String,
}

impl InviteLink {
    pub const PREFIX: &'static str = "selfchat://community/";

    pub fn encode(&self) -> String {
        encode_link(Self::PREFIX, self)
    }

    pub fn decode(input: &str) -> Option<Self> {
        let link: Self = decode_link(Self::PREFIX, input)?;
        (link.v == 1 && !link.code.is_empty() && IdentityId::decode(&link.server).is_some()).then_some(link)
    }
}

fn encode_link<T: Serialize>(prefix: &str, value: &T) -> String {
    format!("{prefix}{}", B64.encode(serde_json::to_vec(value).expect("serializes")))
}

fn decode_link<T: for<'de> Deserialize<'de>>(prefix: &str, input: &str) -> Option<T> {
    let payload = input.trim().strip_prefix(prefix)?;
    serde_json::from_slice(&B64.decode(payload).ok()?).ok()
}

// Requests -------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum CommunityRequest {
    /// What this server is. Works before signing in, without its version:
    /// see [`ServerInfo::version`]. Ask again after your roles change.
    Info,
    /// Sign in: the device certificate of the device that connected.
    /// Answered with [`CommunityResponse::Welcome`].
    Hello {
        cert: DeviceCert,
        /// From 0.46: this device's status, so someone Invisible isn't
        /// shown as online while they sign in. See [`Self::SetStatus`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<ShownStatus>,
    },
    /// From 0.46: your status on this device, for every community on this
    /// server: Offline when you're Invisible. It lasts until this
    /// connection closes, and a newer one replaces it. The server puts your
    /// devices together with [`ShownStatus::of`]; ones that never say count
    /// as online, and only when no other device says. Answered with
    /// [`CommunityResponse::Ok`]; members see [`EventKind::Presence`].
    /// Servers without the `"statuses"` feature answer
    /// [`CommunityErrorCode::Unsupported`].
    SetStatus { status: ShownStatus },
    /// The name and name colour you show with in every community on this
    /// server: the same ones friends see. Your signed-in connection is what
    /// proves it's you, so nobody can set someone else's. Apps send it
    /// after [`Self::Hello`] and whenever it changes; a name that hasn't
    /// changed changes nothing. Answered with [`CommunityResponse::Ok`];
    /// members see [`EventKind::MemberUpdated`]. Servers without the
    /// `"profiles"` feature answer [`CommunityErrorCode::Unsupported`].
    #[serde(rename_all = "camelCase")]
    SetProfile {
        /// At most [`limits::MEMBER_NAME`] characters, trimmed; `""` for none.
        name: String,
        /// `#rrggbb` or a gradient (see [`crate::dm::name_color`]); left out
        /// or `""` for the usual text colour.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name_color: Option<String>,
    },
    /// What an invite leads to, before joining: the community's name,
    /// picture and member count. Works before signing in.
    PreviewInvite { code: String },

    /// Create a community with a token from an owner link, and become its
    /// owner. `key` is the community's own public key (base64url, 32 bytes),
    /// made by the app: a community is its key, not its server.
    CreateCommunity { token: String, key: String, name: String },
    /// Join with an invite's code. Answered with [`CommunityResponse::Community`].
    Join { code: String },
    /// Leave a community. The owner can't leave.
    Leave { community: String },
    /// The communities on this server you're in.
    MyCommunities,
    /// Everything about one community you're in: its channels, categories,
    /// members and the latest event number.
    Community { community: String },
    /// Change a community's name or description. Needs
    /// [`Permission::ManageCommunity`].
    UpdateCommunity {
        community: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },

    /// Add a channel or voice channel, at the end of `category` (or above
    /// every category when `None`).
    CreateChannel {
        community: String,
        name: String,
        kind: ChannelKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        category: Option<String>,
    },
    /// Create a channel with its own view rules in the same transaction.
    /// Deny ViewChannel to everyone and allow only the listed role ids.
    /// A distinct request prevents older servers creating a public channel.
    CreatePrivateChannel {
        community: String,
        name: String,
        kind: ChannelKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        category: Option<String>,
        roles: Vec<String>,
    },
    /// Minimum time between messages by the same member. Zero turns it off.
    SetSlowMode { channel: String, seconds: u32 },
    /// Voice bitrate in kbps, or zero for automatic quality.
    SetVoiceQuality { channel: String, kbps: u32 },
    /// Rename a channel or change its topic.
    UpdateChannel {
        channel: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// `Some("")` clears the topic.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        topic: Option<String>,
        /// A voice channel's most people at once, up to
        /// [`limits::VOICE_LIMIT`]; `Some(0)` removes the limit.
        #[serde(default, skip_serializing_if = "Option::is_none", rename = "voiceLimit")]
        voice_limit: Option<u32>,
    },
    /// Delete a channel and its messages.
    DeleteChannel { channel: String },
    /// Add a category, after the others.
    CreateCategory { community: String, name: String },
    /// Rename a category.
    UpdateCategory { category: String, name: String },
    /// Delete a category. Its channels move above every category.
    DeleteCategory { category: String },
    /// Delete a category and all its channels and messages together. Reject
    /// if the caller cannot delete any channel or the channel list changed.
    DeleteCategoryWithChannels { category: String, channels: Vec<String> },
    /// Put the community's channels and categories in this order, in one
    /// step. `layout` must list every category and channel exactly once,
    /// so a move can never leave a gap or a duplicate.
    SetLayout { community: String, layout: Layout },

    /// A page of a channel's messages, newest first, older than `before`
    /// (a message id) when given.
    Messages {
        channel: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before: Option<String>,
        limit: u32,
    },
    /// Send a message. `nonce` is the app's own id for it, so sending again
    /// after a lost answer doesn't post it twice.
    /// `text` may be empty when `files` isn't. `files` are ids from
    /// [`CommunityRequest::Upload`] to the same community; `mentions` are
    /// the identities of members the text mentions.
    #[serde(rename_all = "camelCase")]
    Send {
        channel: String,
        text: String,
        nonce: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        files: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        mentions: Vec<String>,
    },
    /// Change your own message.
    Edit { message: String, text: String },
    /// Delete your own message, or anyone's as owner or moderator.
    Delete { message: String },
    /// Add (`on`) or take back a reaction.
    React { message: String, emoji: String, on: bool },
    /// "I'm typing in this channel." Live only; send again every few seconds.
    Typing { channel: String },
    /// Pin (`on`) or unpin a message. Owners and moderators only.
    Pin { message: String, on: bool },
    /// A channel's pinned messages, newest pin first. Answered with
    /// [`CommunityResponse::Messages`].
    Pins { channel: String },
    /// Upload a file for a message in `channel`: its `size` bytes follow
    /// this frame on the stream. Answered with [`CommunityResponse::Uploaded`].
    Upload {
        channel: String,
        name: String,
        mime: String,
        size: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        width: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        height: Option<u32>,
    },
    /// Fetch a file. Answered with [`CommunityResponse::File`], then its
    /// bytes on the stream.
    Download { file: String },

    /// Make an invite. `max_uses` and `expires_at` (seconds since the
    /// epoch) limit it when given.
    #[serde(rename_all = "camelCase")]
    CreateInvite {
        community: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_uses: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<i64>,
    },
    /// The community's invites that still work.
    Invites { community: String },
    /// Stop an invite working.
    RevokeInvite { community: String, code: String },
    /// Remove someone; they can join again with a new invite.
    Remove { community: String, identity: String },
    /// Remove someone and stop their identity joining again.
    Ban { community: String, identity: String },
    /// Let a banned identity join again.
    Unban { community: String, identity: String },

    /// Join a voice channel with this connection, leaving any other voice
    /// channel you're in (on any of your devices). Answered with
    /// [`CommunityResponse::Voice`]; audio may start then.
    #[serde(rename_all = "camelCase")]
    JoinVoice {
        channel: String,
        #[serde(default)]
        muted: bool,
        #[serde(default)]
        sound_off: bool,
    },
    /// Leave the voice channel this connection is in.
    LeaveVoice,
    /// Your microphone or sound changed while in a voice channel, so
    /// everyone can see it.
    #[serde(rename_all = "camelCase")]
    VoiceState { muted: bool, sound_off: bool },
    /// Turn someone's microphone off in voice channels, or let them turn it
    /// on again. Needs [`crate::community_roles::Permission::MuteOthers`] in
    /// their voice channel. It stays off if they leave and join again, until
    /// a moderator turns it on (or the server restarts).
    MuteInVoice { community: String, identity: String, muted: bool },
    /// Move someone to another voice channel. Needs
    /// [`crate::community_roles::Permission::MoveOthers`] in both channels;
    /// a full channel takes them anyway.
    MoveInVoice { community: String, identity: String, channel: String },
    /// Take someone out of their voice channel. Needs
    /// [`crate::community_roles::Permission::MoveOthers`] there.
    DisconnectFromVoice { community: String, identity: String },

    /// Live events, after event number `after` (0 for none missed). The
    /// stream stays open; the server sends [`CommunityResponse::Subscribed`]
    /// first, then [`LiveEvent`] frames.
    Subscribe { after: u64 },

    /// Make a role, just above [`EVERYONE`] (needs
    /// [`Permission::ManageRoles`]). Answered with [`CommunityResponse::Role`].
    #[serde(rename_all = "camelCase")]
    CreateRole {
        community: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        color: Option<String>,
        #[serde(default)]
        permissions: Vec<Permission>,
    },
    /// Change a role below your own; left-out fields stay. `color: ""`
    /// takes the colour away. Answered with [`CommunityResponse::Role`].
    #[serde(rename_all = "camelCase")]
    UpdateRole {
        community: String,
        role: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        color: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        listed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        permissions: Option<Vec<Permission>>,
    },
    /// Delete a role below your own; members lose it.
    DeleteRole { community: String, role: String },
    /// Put the roles in this order, highest first, without [`EVERYONE`]
    /// (always last). Roles at or above your own must keep their places.
    SetRoleOrder { community: String, roles: Vec<String> },
    /// Give someone exactly these roles (besides [`EVERYONE`]). Only roles
    /// below your own can be given or taken.
    SetMemberRoles { community: String, identity: String, roles: Vec<String> },
    /// Set what a role or member may do differently in a channel or
    /// category (`place` is its id). Empty `allow` and `deny` remove the
    /// override. Needs [`Permission::ManageChannels`] there. A channel
    /// given an override stops following its category.
    SetOverride {
        place: String,
        who: OverrideTarget,
        #[serde(default)]
        allow: Vec<Permission>,
        #[serde(default)]
        deny: Vec<Permission>,
    },
    /// Make a channel follow its category's overrides again (dropping its
    /// own), or keep its own.
    #[serde(rename_all = "camelCase")]
    FollowCategory { channel: String, on: bool },

    /// Report a message (`message`) or a person (`identity`) to the
    /// community's moderators.
    Report {
        community: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<String>,
        #[serde(default)]
        reason: String,
    },
    /// Open reports, newest first, for people who may
    /// [`Permission::ManageMessages`]. Answered with
    /// [`CommunityResponse::Reports`].
    Reports { community: String },
    /// Mark a report dealt with.
    CloseReport { report: String },

    /// Search the messages of `community`'s channels you can see, newest
    /// first. Answered with [`CommunityResponse::Messages`], whose `more`
    /// says an older page has matches. Servers without the `"search"`
    /// feature answer [`CommunityErrorCode::Unsupported`].
    Search { community: String, query: SearchQuery },

    /// Add an emoji of the community's own: the picture's `size` bytes
    /// (PNG, GIF or WebP, at most [`limits::EMOJI_FILE`]) follow this
    /// frame, as with [`Self::Upload`]. `name` must pass
    /// [`valid_emoji_name`] and not be taken. Needs
    /// [`Permission::ManageEmoji`]. Answered with
    /// [`CommunityResponse::Emoji`]; members see [`EventKind::EmojiChanged`].
    /// Servers without the `"emoji"` feature answer
    /// [`CommunityErrorCode::Unsupported`].
    AddEmoji { community: String, name: String, mime: String, size: u64 },
    /// Give one of the community's emoji another name. Answered with
    /// [`CommunityResponse::Emoji`].
    RenameEmoji { emoji: String, name: String },
    /// Remove one of the community's emoji. Messages keep its `:name:` as text.
    RemoveEmoji { emoji: String },

    /// Give the community a picture or banner, in place of the one it has:
    /// the picture's `size` bytes (PNG, JPEG or WebP, at most
    /// [`limits::PICTURE_FILE`] or [`limits::BANNER_FILE`]) follow this
    /// frame, as with [`Self::Upload`]. Needs
    /// [`Permission::ManageCommunity`]. Answered with
    /// [`CommunityResponse::Ok`]; members see
    /// [`EventKind::CommunityUpdated`]. Servers without the `"pictures"`
    /// feature answer [`CommunityErrorCode::Unsupported`].
    SetCommunityPicture { community: String, kind: PictureKind, mime: String, size: u64 },
    /// Take the community's picture or banner away.
    RemoveCommunityPicture { community: String, kind: PictureKind },

    /// Everyone banned from the community, newest first. Needs
    /// [`Permission::BanMembers`]. Answered with [`CommunityResponse::Bans`].
    /// Servers without the `"bans"` feature answer
    /// [`CommunityErrorCode::Unsupported`].
    Bans { community: String },
    /// What moderators did, newest first, for people who may
    /// [`Permission::ManageMessages`]: a page of at most `limit`
    /// ([`limits::PAGE`]), older than the entry `before` when given.
    /// Answered with [`CommunityResponse::ModeratorLog`]. Servers without
    /// the `"moderatorLog"` feature answer
    /// [`CommunityErrorCode::Unsupported`].
    ModeratorLog {
        community: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before: Option<u64>,
        limit: u32,
    },

    /// Delete the community and everything in it, for good. Owner only.
    /// Answered with [`CommunityResponse::Ok`]; every member connected sees
    /// [`EventKind::CommunityDeleted`], then [`EventKind::MemberLeft`] for
    /// themselves, which apps before 0.42 understand. Servers without the
    /// `"deleteCommunity"` feature answer
    /// [`CommunityErrorCode::Unsupported`].
    DeleteCommunity { community: String },

    /// The game you're playing on this device, for everyone in `community`;
    /// left out, you stopped. It lasts until this connection closes, and a
    /// newer one replaces it. Refused if it isn't [`GameActivity::valid`].
    /// Answered with [`CommunityResponse::Ok`]; members see
    /// [`EventKind::Playing`]. Servers without the `"games"` feature answer
    /// [`CommunityErrorCode::Unsupported`].
    SetGame {
        community: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        game: Option<GameActivity>,
    },
    /// From 0.44: a preview of the first link in one of your own messages,
    /// made by your device so readers don't contact the site. Sent just
    /// after the message; a later one replaces it. The server refuses one
    /// that isn't [`Embed::valid`], one for someone else's message, and one
    /// that [`Embed::shows_media`] from someone without
    /// [`Permission::AttachFiles`] in that channel. Answered with
    /// [`CommunityResponse::Ok`]; people who can see the channel get
    /// [`EventKind::MessagePreview`]. Servers without the `"linkPreviews"`
    /// feature answer [`CommunityErrorCode::Unsupported`].
    SetEmbed { message: String, embed: Embed },
    /// From 0.44: devices you removed from your account
    /// ([`crate::device_removal`]), at most
    /// [`crate::device_removal::MAX_DEVICE_REMOVALS`]. The server checks each
    /// one and that it names you, keeps them, closes those devices'
    /// connections and refuses their older certificates in
    /// [`Self::Hello`] with [`CommunityErrorCode::BadCert`]. Sending the same
    /// ones again changes nothing. Answered with [`CommunityResponse::Ok`].
    /// Servers without the `"deviceRemovals"` feature answer
    /// [`CommunityErrorCode::Unsupported`].
    RemoveDevices { removals: Vec<DeviceRemoval> },
}

/// What [`CommunityRequest::Search`] looks for: words, filters, or both.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct SearchQuery {
    /// Words every result has, in any order, ignoring case. May be empty
    /// when a filter is given. At most [`limits::SEARCH`] characters.
    #[serde(default)]
    pub words: String,
    /// Only in this channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Only sent by this identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Only messages that mention this identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mentions: Option<String>,
    /// Only messages with this kind of content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has: Option<SearchHas>,
    /// Only sent before this time (milliseconds since the epoch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<i64>,
    /// Only sent at or after this time (milliseconds since the epoch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<i64>,
    /// The next page: results older than this message (the last of the
    /// page before).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub older_than: Option<String>,
    /// Results in one page, at most [`limits::PAGE`].
    pub limit: u32,
}

/// A kind of content a search can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum SearchHas {
    /// Any file.
    File,
    /// A picture.
    Image,
    Video,
    /// A web link in its text.
    Link,
}

/// One of a community's own emoji.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CommunityEmoji {
    pub id: String,
    /// Written `:name:` in messages and reactions.
    pub name: String,
    /// Its picture: a file id for [`CommunityRequest::Download`].
    pub file: String,
    pub mime: String,
}

/// Which of a community's two pictures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum PictureKind {
    /// The square one, beside its name.
    Picture,
    /// The wide one, above its channels.
    Banner,
}

/// Someone banned from a community.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Ban {
    pub identity: String,
    /// The name they show with on this server; empty if they never set one.
    #[serde(default)]
    pub name: String,
    /// Who banned them; left out for a ban from before servers kept it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// The name `by` shows with; empty if it isn't known.
    #[serde(default)]
    pub by_name: String,
    /// Seconds since the epoch.
    pub at: i64,
}

/// One thing a moderator did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    /// Counts up: newer entries have higher numbers.
    pub id: u64,
    /// Who did it, by identity, and the name they show with.
    pub by: String,
    #[serde(default)]
    pub by_name: String,
    /// Milliseconds since the epoch.
    pub at: i64,
    pub action: ModeratorAction,
}

/// What a moderator did. `identity` is who it was done to, and `name` the
/// name they show with now (empty if they never set one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ModeratorAction {
    MemberRemoved {
        identity: String,
        #[serde(default)]
        name: String,
    },
    MemberBanned {
        identity: String,
        #[serde(default)]
        name: String,
    },
    MemberUnbanned {
        identity: String,
        #[serde(default)]
        name: String,
    },
    /// Someone else's message was deleted. `channel` is left out when it's
    /// gone or you can't see it.
    MessageDeleted {
        identity: String,
        #[serde(default)]
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
    },
    /// Someone was given or lost roles, by the roles' names then.
    RolesGiven {
        identity: String,
        #[serde(default)]
        name: String,
        #[serde(default)]
        added: Vec<String>,
        #[serde(default)]
        removed: Vec<String>,
    },
    /// `role` is the role's name, for these three.
    RoleCreated { role: String },
    RoleChanged { role: String },
    RoleDeleted { role: String },
    /// Anything a newer server writes down.
    #[serde(other)]
    Unknown,
}

/// Whether `name` can name a community's emoji: lowercase letters, digits
/// and `_`, [`limits::EMOJI_NAME`] characters long.
pub fn valid_emoji_name(name: &str) -> bool {
    limits::EMOJI_NAME.contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum CommunityResponse {
    Info { server: ServerInfo },
    /// Signed in as `identity`.
    Welcome { identity: String, server: ServerInfo },
    Invite { preview: InvitePreview },
    Communities { communities: Vec<CommunitySummary> },
    Community { community: CommunityState },
    Channel { channel: Channel },
    Category { category: Category },
    Messages { messages: Vec<Message>, more: bool },
    Message { message: Message },
    /// A file is uploaded: put its id in a message.
    Uploaded { file: CommunityFile },
    /// A file's bytes follow on the stream.
    File { file: CommunityFile },
    Invites { invites: Vec<Invite> },
    CreatedInvite { invite: Invite },
    /// Live events follow on this stream. `latest` is the server's newest
    /// event number.
    Subscribed { latest: u64 },
    Role { role: CommunityRole },
    Reports { reports: Vec<Report> },
    Emoji { emoji: CommunityEmoji },
    Bans { bans: Vec<Ban> },
    /// `more` says there are older entries.
    ModeratorLog { entries: Vec<LogEntry>, more: bool },
    /// You're in a voice channel: `you` is your own entry, `members` everyone
    /// in it (you included).
    Voice { channel: String, you: VoiceMember, members: Vec<VoiceMember> },
    Ok,
    Error {
        message: String,
        code: CommunityErrorCode,
    },
}

/// Why a request failed, for apps to act on. The message is plain words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum CommunityErrorCode {
    /// Send [`CommunityRequest::Hello`] first.
    SignInFirst,
    /// The certificate isn't valid for the device that connected.
    BadCert,
    /// Not allowed: not a member, or not the owner or a moderator.
    NotAllowed,
    /// Banned from this community.
    Banned,
    /// No such community, channel, message or invite (or not one you may see).
    NotFound,
    /// The owner link or invite was used up, expired or revoked.
    Expired,
    /// Something in the request is too long, empty or doesn't fit.
    Invalid,
    /// Too many requests; try again in a little while.
    TooMany,
    /// This server doesn't know this request.
    Unsupported,
    /// The voice channel already has as many people as it allows.
    Full,
    /// Something went wrong on the server; trying again may work.
    Server,
    /// Any code a newer server sends.
    #[serde(other)]
    Other,
}

// What a community holds -----------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ServerInfo {
    pub protocol: u32,
    /// The server program's version. From 0.42 only for people who may
    /// [`Permission::SeeServerVersion`] in a community on this server;
    /// empty for everyone else, and before signing in.
    #[serde(default)]
    pub version: String,
    /// What it can do: `"communities"`, `"invites"`, `"live"`, `"voice"`,
    /// `"files"`, `"pins"`, `"mentions"`, `"profiles"`, `"roles"`,
    /// `"reports"`, `"search"`, `"emoji"`, `"games"`, `"roleColors"`,
    /// `"serverVersion"` (the permission), `"pictures"`, `"bans"`,
    /// `"moderatorLog"`, `"deleteCommunity"`, `"linkPreviews"`,
    /// `"deviceRemovals"` and `"statuses"` so far.
    #[serde(default)]
    pub features: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CommunitySummary {
    /// The community's key, base64url.
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub members: u32,
    /// Its picture and banner, as file ids for
    /// [`CommunityRequest::Download`], if it has them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InvitePreview {
    pub community: CommunitySummary,
    /// Whether you're already in it (only known after signing in).
    #[serde(default)]
    pub joined: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CommunityState {
    pub summary: CommunitySummary,
    pub channels: Vec<Channel>,
    pub categories: Vec<Category>,
    pub layout: Layout,
    pub members: Vec<Member>,
    /// Your own role here, in the old three tiers (see [`Role`]).
    pub role: Role,
    /// The community's roles, highest first, ending with [`EVERYONE`].
    /// Empty from servers without the `"roles"` feature.
    #[serde(default)]
    pub roles: Vec<CommunityRole>,
    /// The owner's identity.
    #[serde(default)]
    pub owner: String,
    /// The newest event number when this was read: subscribe after it.
    pub latest: u64,
    /// Who's in the community's voice channels right now.
    #[serde(default)]
    pub voice: Vec<VoiceMember>,
    /// The community's own emoji, by name. Empty from servers without the
    /// `"emoji"` feature.
    #[serde(default)]
    pub emoji: Vec<CommunityEmoji>,
    /// Who's playing a game right now, in a voice channel or not. Empty
    /// from servers without the `"games"` feature.
    #[serde(default)]
    pub playing: Vec<Playing>,
}

/// A member and the game they're playing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Playing {
    /// Their selfchat identity, base64url.
    pub identity: String,
    pub game: GameActivity,
}

/// Someone in a voice channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct VoiceMember {
    pub channel: String,
    /// Their selfchat identity, base64url.
    pub identity: String,
    /// Their number in this voice channel while they're in it, which
    /// [`VoiceAudio::from`] uses instead of their whole identity.
    pub id: u32,
    /// Their microphone is off.
    #[serde(default)]
    pub muted: bool,
    /// Their sound is off: they hear nobody.
    #[serde(default)]
    pub sound_off: bool,
    /// A moderator turned their microphone off
    /// ([`CommunityRequest::MuteInVoice`]): nothing they say is passed on,
    /// and only a moderator can turn it on again.
    #[serde(default)]
    pub muted_by_moderator: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum ChannelKind {
    /// A channel: text.
    Text,
    /// A voice channel.
    Voice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Channel {
    pub id: String,
    pub community: String,
    pub name: String,
    pub kind: ChannelKind,
    #[serde(default)]
    pub topic: String,
    /// Its category's id, if it's in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Follows its category's overrides instead of its own.
    #[serde(default = "yes")]
    pub follows_category: bool,
    #[serde(default)]
    pub overrides: Vec<PermissionOverride>,
    /// A voice channel's most people at once; none means any number.
    /// People who may move others can join it when it's full.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_limit: Option<u32>,
    /// Minimum time between messages from one person in a text channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow_mode_seconds: Option<u32>,
    /// Chosen bitrate in kbps for a voice channel. None means automatic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_kbps: Option<u32>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Category {
    pub id: String,
    pub community: String,
    pub name: String,
    #[serde(default)]
    pub overrides: Vec<PermissionOverride>,
}

/// The order of a community's channel list: channels above every
/// category, then each category with its channels.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Layout {
    pub loose: Vec<String>,
    pub categories: Vec<LayoutCategory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct LayoutCategory {
    pub id: String,
    pub channels: Vec<String>,
}

impl Layout {
    /// Every id once, the channels and categories it holds, and nothing
    /// else: the check [`CommunityRequest::SetLayout`] needs.
    pub fn is_arrangement_of(&self, channels: &[&str], categories: &[&str]) -> bool {
        let mut seen_channels: Vec<&str> = self.loose.iter().map(String::as_str).collect();
        seen_channels.extend(self.categories.iter().flat_map(|c| c.channels.iter().map(String::as_str)));
        let mut seen_categories: Vec<&str> = self.categories.iter().map(|c| c.id.as_str()).collect();
        let same = |seen: &mut Vec<&str>, want: &[&str]| {
            let mut want = want.to_vec();
            seen.sort_unstable();
            want.sort_unstable();
            *seen == want
        };
        same(&mut seen_channels, channels) && same(&mut seen_categories, categories)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum Role {
    Owner,
    Moderator,
    Member,
    /// Any role a newer server sends.
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Member {
    /// Their selfchat identity, base64url.
    pub identity: String,
    pub role: Role,
    /// Seconds since the epoch.
    pub joined_at: i64,
    /// Connected to the server right now, and not Invisible.
    #[serde(default)]
    pub online: bool,
    /// From 0.46: how they show. Left out by servers without the
    /// `"statuses"` feature: go by `online`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ShownStatus>,
    /// The name they set with [`CommunityRequest::SetProfile`]; empty until
    /// they do (an older app, or one that hasn't connected since).
    #[serde(default)]
    pub name: String,
    /// The colour of their name, if they chose one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_color: Option<String>,
    /// Their roles' ids, besides [`EVERYONE`].
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub id: String,
    pub channel: String,
    /// The author's identity, base64url.
    pub author: String,
    pub text: String,
    /// The app's id for it, from [`CommunityRequest::Send`].
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// Milliseconds since the epoch.
    pub sent_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_at: Option<i64>,
    #[serde(default)]
    pub reactions: Vec<Reaction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<CommunityFile>,
    /// Identities of the members it mentions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<String>,
    /// Pinned, by whom and when (milliseconds since the epoch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned: Option<Pinned>,
    /// From 0.44: a preview of its first link ([`CommunityRequest::SetEmbed`]).
    /// Check [`Embed::valid`] before showing it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embed: Option<Embed>,
}

/// Who pinned a message, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Pinned {
    pub by: String,
    pub at: i64,
}

/// A file in a message, kept by the community server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CommunityFile {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// A picture's or video's size, when the sender knew it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Reaction {
    pub emoji: String,
    /// Who reacted, by identity.
    pub by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Invite {
    pub code: String,
    pub community: String,
    /// Who made it.
    pub by: String,
    pub uses: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// The invite link to share.
    pub link: String,
}

// Live events ----------------------------------------------------------------

/// One change, sent on a [`CommunityRequest::Subscribe`] stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct LiveEvent {
    /// The event's number, counting up across the server; 0 for live-only
    /// events (typing, presence), which aren't kept.
    pub id: u64,
    pub community: String,
    /// Milliseconds since the epoch.
    pub at: i64,
    pub event: EventKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum EventKind {
    MessageNew { message: Message },
    MessageEdited { message: Message },
    MessageDeleted { channel: String, message: String },
    /// A message was pinned or unpinned: `message` as it is now.
    MessagePinned { message: Message },
    /// From 0.44: a message got its link preview.
    MessagePreview { channel: String, message: String, embed: Embed },
    Reaction { channel: String, message: String, emoji: String, by: String, on: bool },
    Typing { channel: String, by: String },
    /// Someone's status changed. `status` is from 0.46, left out as in
    /// [`Member::status`].
    Presence {
        identity: String,
        online: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<ShownStatus>,
    },
    /// A member started or changed game, or stopped playing (`game` left
    /// out). Live only.
    Playing {
        identity: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        game: Option<GameActivity>,
    },
    /// Its name, description, picture or banner changed.
    CommunityUpdated { summary: CommunitySummary },
    /// The owner deleted the community: nothing of it is left. Live only;
    /// an app that was away finds it gone from
    /// [`CommunityRequest::MyCommunities`].
    CommunityDeleted,
    ChannelCreated { channel: Channel },
    ChannelUpdated { channel: Channel },
    ChannelDeleted { channel: String },
    CategoryCreated { category: Category },
    CategoryUpdated { category: Category },
    CategoryDeleted { category: String },
    LayoutChanged { layout: Layout },
    MemberJoined { member: Member },
    /// Left, or was removed or banned.
    MemberLeft { identity: String },
    /// A member changed their name or name colour: `member` as it is now.
    MemberUpdated { member: Member },
    /// The roles changed (made, changed, deleted or reordered): all of
    /// them as they are now, highest first.
    RolesChanged { roles: Vec<CommunityRole> },
    /// Someone reported something. Sent only to people who may see
    /// reports.
    ReportFiled { report: Report },
    /// A report was marked dealt with. Sent only to people who may see
    /// reports.
    ReportClosed { report: String },
    /// Someone joined a voice channel. Live only.
    /// `by` is the moderator who moved them here, if one did. A move keeps
    /// their [`VoiceMember::id`], so their app knows it's still their seat.
    VoiceJoined {
        member: VoiceMember,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<String>,
    },
    /// Someone in a voice channel turned their microphone or sound off or on,
    /// or `by` a moderator turned their microphone off or on. Live only.
    VoiceUpdated {
        member: VoiceMember,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<String>,
    },
    /// Someone left a voice channel, or `by` a moderator took them out (or
    /// moved them, followed by [`EventKind::VoiceJoined`]). Live only.
    VoiceLeft {
        channel: String,
        identity: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<String>,
    },
    /// Who's talking in a voice channel now: everyone, by identity, at most
    /// [`limits::VOICES_AT_ONCE`]; empty once nobody is. Sent when that
    /// changes, and again every [`limits::TALKING_REPEAT_MS`] while someone
    /// talks, so an app that just connected knows, and one that missed the
    /// end can let it run out. Live only.
    VoiceTalking { channel: String, talking: Vec<String> },
    /// The community's own emoji changed: here's the whole list.
    EmojiChanged { emoji: Vec<CommunityEmoji> },
    /// Any event a newer server sends: ignore it.
    #[serde(other)]
    Unknown,
}

// Voice ----------------------------------------------------------------------

/// The kind byte that starts a [`VoiceAudio`]. Different from the call
/// datagrams' kinds, so the two are never mistaken for each other.
const VOICE_AUDIO: u8 = 16;

/// One datagram of someone's voice, sent on by the community server: a kind
/// byte (16), the speaker's 4-byte big-endian [`VoiceMember::id`], then
/// their [`crate::call::AudioPacket`] as they sent it, without its kind
/// byte (a 4-byte sequence number and the Opus payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceAudio<'a> {
    pub from: u32,
    pub seq: u32,
    pub opus: &'a [u8],
}

impl<'a> VoiceAudio<'a> {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.opus.len());
        out.push(VOICE_AUDIO);
        out.extend_from_slice(&self.from.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(self.opus);
        out
    }

    /// `None` for a datagram of another kind, or one that's too short or
    /// too long.
    pub fn decode(datagram: &'a [u8]) -> Option<Self> {
        let (&kind, rest) = datagram.split_first()?;
        if kind != VOICE_AUDIO || rest.len() < 8 || rest.len() - 8 > crate::call::MAX_PAYLOAD {
            return None;
        }
        Some(Self {
            from: u32::from_be_bytes(rest[..4].try_into().ok()?),
            seq: u32::from_be_bytes(rest[4..8].try_into().ok()?),
            opus: &rest[8..],
        })
    }

    /// Someone's [`crate::call::AudioPacket`], to send on as theirs.
    pub fn forward(from: u32, packet: &crate::call::AudioPacket<'_>) -> Vec<u8> {
        VoiceAudio { from, seq: packet.seq, opus: packet.opus }.encode()
    }
}

/// The kind byte that starts a [`VoiceSend`].
const VOICE_SEND: u8 = 17;

/// Silence, as a [`VoiceSend::level`].
pub const SILENT: u8 = 127;

/// One datagram of your voice, sent to the community server: a kind byte
/// (17), a 4-byte big-endian sequence number, how loud it is (one byte),
/// then the Opus payload. The server uses the loudness to choose whose
/// voices to pass on, without decoding them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceSend<'a> {
    pub seq: u32,
    /// How loud this packet is, in decibels below full scale: 0 is the
    /// loudest, [`SILENT`] (127) silence.
    pub level: u8,
    pub opus: &'a [u8],
}

impl<'a> VoiceSend<'a> {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + self.opus.len());
        out.push(VOICE_SEND);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.push(self.level.min(SILENT));
        out.extend_from_slice(self.opus);
        out
    }

    /// `None` for a datagram of another kind, or one that's too short or
    /// too long.
    pub fn decode(datagram: &'a [u8]) -> Option<Self> {
        let (&kind, rest) = datagram.split_first()?;
        if kind != VOICE_SEND || rest.len() < 5 || rest.len() - 5 > crate::call::MAX_PAYLOAD {
            return None;
        }
        Some(Self {
            seq: u32::from_be_bytes(rest[..4].try_into().ok()?),
            level: rest[4].min(SILENT),
            opus: &rest[5..],
        })
    }

    /// A level from a loudness in decibels below full scale (0 or less).
    pub fn level_of(db: f32) -> u8 {
        if db.is_nan() {
            return SILENT;
        }
        (-db).round().clamp(0.0, SILENT as f32) as u8
    }

    /// The datagram to send on to listeners, as the speaker numbered `from`.
    pub fn forward(&self, from: u32) -> Vec<u8> {
        VoiceAudio { from, seq: self.seq, opus: self.opus }.encode()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dm::{decode_frame_body, encode_frame};

    fn server() -> String {
        IdentityId([7; 32]).encode()
    }

    #[test]
    fn a_status_is_left_out_by_older_versions() {
        let joined: Member = serde_json::from_str(r#"{"identity":"a","role":"member","joinedAt":1,"online":true}"#).unwrap();
        assert_eq!((joined.online, joined.status), (true, None));
        let old: EventKind = serde_json::from_str(r#"{"type":"presence","identity":"a","online":false}"#).unwrap();
        assert_eq!(old, EventKind::Presence { identity: "a".into(), online: false, status: None });
        let set: CommunityRequest = serde_json::from_str(r#"{"type":"setStatus","status":{"state":"away","phone":true}}"#).unwrap();
        let away = ShownStatus { state: crate::dm::PresenceState::Away, phone: true };
        assert_eq!(set, CommunityRequest::SetStatus { status: away });
    }

    #[test]
    fn owner_links_round_trip() {
        let link = OwnerLink { v: 1, server: server(), relay: Some("https://relay.example.org./".into()), token: "abc".into() };
        let text = link.encode();
        assert!(text.starts_with("selfchat://community-owner/"));
        assert_eq!(OwnerLink::decode(&format!(" {text}\n")), Some(link));
        assert_eq!(OwnerLink::decode(&OwnerLink { v: 2, server: server(), relay: None, token: "a".into() }.encode()), None);
        assert_eq!(OwnerLink::decode(&OwnerLink { v: 1, server: "x".into(), relay: None, token: "a".into() }.encode()), None);
        assert_eq!(OwnerLink::decode(&OwnerLink { v: 1, server: server(), relay: None, token: String::new() }.encode()), None);
    }

    #[test]
    fn invite_links_round_trip_and_differ_from_owner_links() {
        let link = InviteLink { v: 1, server: server(), relay: None, code: "k3x9".into() };
        let text = link.encode();
        assert!(text.starts_with("selfchat://community/"));
        assert_eq!(InviteLink::decode(&text), Some(link));
        let owner = OwnerLink { v: 1, server: server(), relay: None, token: "a".into() }.encode();
        assert_eq!(InviteLink::decode(&owner), None);
        assert_eq!(OwnerLink::decode(&text), None);
        assert_eq!(InviteLink::decode("selfchat://community/not base64"), None);
    }

    #[test]
    fn requests_and_responses_frame() {
        let req = CommunityRequest::Send { channel: "c1".into(), text: "Hi Bob".into(), nonce: "n1".into(), reply_to: None, files: vec![], mentions: vec![] };
        let frame = encode_frame(&req).unwrap();
        assert_eq!(decode_frame_body::<CommunityRequest>(&frame[4..]).unwrap(), req);
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["type"], "send");
        assert!(json.get("replyTo").is_none());
        let with_reply = CommunityRequest::Send { channel: "c1".into(), text: "Yes".into(), nonce: "n2".into(), reply_to: Some("m1".into()), files: vec![], mentions: vec![] };
        assert_eq!(serde_json::to_value(&with_reply).unwrap()["replyTo"], "m1");
        let invite = CommunityRequest::CreateInvite { community: "c".into(), max_uses: Some(5), expires_at: Some(9) };
        let json = serde_json::to_value(&invite).unwrap();
        assert_eq!((json["maxUses"].as_u64(), json["expiresAt"].as_i64()), (Some(5), Some(9)));
        let res = CommunityResponse::Error { message: "No.".into(), code: CommunityErrorCode::NotAllowed };
        assert_eq!(serde_json::to_value(&res).unwrap()["code"], "notAllowed");
    }

    #[test]
    fn files_pins_and_mentions() {
        // A send from an older app has no files or mentions.
        let old: CommunityRequest = serde_json::from_str(r#"{"type":"send","channel":"c","text":"Hi","nonce":"n"}"#).unwrap();
        assert!(matches!(old, CommunityRequest::Send { ref files, ref mentions, .. } if files.is_empty() && mentions.is_empty()));
        let send = CommunityRequest::Send { channel: "c".into(), text: String::new(), nonce: "n".into(), reply_to: None, files: vec!["f1".into()], mentions: vec!["bob".into()] };
        let json = serde_json::to_value(&send).unwrap();
        assert_eq!((json["files"][0].as_str(), json["mentions"][0].as_str()), (Some("f1"), Some("bob")));
        let upload = CommunityRequest::Upload { channel: "c".into(), name: "a.png".into(), mime: "image/png".into(), size: 3, width: Some(2), height: None };
        let json = serde_json::to_value(&upload).unwrap();
        assert_eq!((json["type"].as_str(), json.get("height")), (Some("upload"), None));
        // A message from an older server has no files, mentions or pin.
        let old = r#"{"id":"m","channel":"c","author":"a","text":"Hi","nonce":"n","sentAt":1}"#;
        let message: Message = serde_json::from_str(old).unwrap();
        assert!(message.files.is_empty() && message.mentions.is_empty() && message.pinned.is_none());
        let pinned = Message { pinned: Some(Pinned { by: "a".into(), at: 5 }), ..message };
        let event = EventKind::MessagePinned { message: pinned };
        assert_eq!(serde_json::to_value(&event).unwrap()["message"]["pinned"]["at"], 5);
    }

    #[test]
    fn link_previews_and_device_removals() {
        use crate::identity::{DeviceKey, RecoveryWords};
        let embed = Embed { url: "https://example.com".into(), title: Some("A page".into()), description: None, site: None, image: None, is_image: false, video: None };
        let set = CommunityRequest::SetEmbed { message: "m".into(), embed: embed.clone() };
        let json = serde_json::to_value(&set).unwrap();
        assert_eq!((json["type"].as_str(), json["embed"]["title"].as_str()), (Some("setEmbed"), Some("A page")));
        assert_eq!(serde_json::from_value::<CommunityRequest>(json).unwrap(), set);
        // A message without one reads and writes as it did before.
        let old = r#"{"id":"m","channel":"c","author":"a","text":"Hi","nonce":"n","sentAt":1}"#;
        let message: Message = serde_json::from_str(old).unwrap();
        assert!(message.embed.is_none() && !serde_json::to_string(&message).unwrap().contains("embed"));
        let with = Message { embed: Some(embed), ..message };
        assert_eq!(serde_json::from_str::<Message>(&serde_json::to_string(&with).unwrap()).unwrap(), with);

        let removal = DeviceRemoval::sign(&RecoveryWords::generate().identity(), &DeviceKey::generate().public().encode(), 5);
        let req = CommunityRequest::RemoveDevices { removals: vec![removal] };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["type"], "removeDevices");
        assert_eq!(serde_json::from_value::<CommunityRequest>(json).unwrap(), req);
    }

    /// The fullest message there can be still fits a page.
    #[test]
    fn one_message_always_fits_a_page() {
        let embed = Embed {
            url: format!("https://{}", "a".repeat(2000)),
            title: Some("€".repeat(Embed::MAX_TITLE_CHARS)),
            description: Some("€".repeat(Embed::MAX_DESCRIPTION_CHARS)),
            site: Some("€".repeat(Embed::MAX_SITE_CHARS)),
            image: Some("a".repeat(crate::dm::MAX_EMBED_IMAGE_BYTES)),
            is_image: true,
            video: None,
        };
        // Control characters take the most room in JSON: six bytes each.
        let body = "\u{1}".repeat(limits::MESSAGE);
        let old = r#"{"id":"m","channel":"c","author":"a","text":"","nonce":"n","sentAt":1}"#;
        let message = Message { text: body, embed: Some(embed), ..serde_json::from_str(old).unwrap() };
        assert!(serde_json::to_vec(&message).unwrap().len() < limits::PAGE_BYTES / 2);
        const { assert!(limits::PAGE_BYTES < crate::dm::MAX_FRAME) };
    }

    #[test]
    fn members_from_older_servers_have_no_name() {
        let old = r#"{"identity":"abc","role":"member","joinedAt":1}"#;
        let member: Member = serde_json::from_str(old).unwrap();
        assert_eq!(member.name, "");
        assert_eq!(member.name_color, None);
    }

    #[test]
    fn a_profile_says_name_and_colour() {
        let req = CommunityRequest::SetProfile { name: "Alice".into(), name_color: Some("#c8f542".into()) };
        let json = serde_json::to_string(&req).unwrap();
        assert_eq!(json, r##"{"type":"setProfile","name":"Alice","nameColor":"#c8f542"}"##);
        assert_eq!(serde_json::from_str::<CommunityRequest>(&json).unwrap(), req);
    }

    #[test]
    fn unknown_events_and_codes_are_ignored() {
        let event: LiveEvent = serde_json::from_str(r#"{"id":9,"community":"c","at":1,"event":{"type":"somethingNew","x":1}}"#).unwrap();
        assert_eq!(event.event, EventKind::Unknown);
        let code: CommunityErrorCode = serde_json::from_str(r#""somethingNew""#).unwrap();
        assert_eq!(code, CommunityErrorCode::Other);
        let role: Role = serde_json::from_str(r#""admin""#).unwrap();
        assert_eq!(role, Role::Other);
    }

    #[test]
    fn voice_audio_round_trips_and_differs_from_call_audio() {
        use crate::call::AudioPacket;
        let opus = [9u8; 60];
        let theirs = AudioPacket { seq: 7, opus: &opus }.encode();
        let packet = AudioPacket::decode(&theirs).unwrap();
        let forwarded = VoiceAudio::forward(3, &packet);
        assert_eq!(VoiceAudio::decode(&forwarded), Some(VoiceAudio { from: 3, seq: 7, opus: &opus }));
        assert_eq!(AudioPacket::decode(&forwarded), None, "a call never takes it for its own");
        assert_eq!(VoiceAudio::decode(&theirs), None);
        assert_eq!(VoiceAudio::decode(&[16, 0, 0, 0, 1]), None, "too short");
        let too_long = VoiceAudio { from: 1, seq: 1, opus: &[0; crate::call::MAX_PAYLOAD + 1] }.encode();
        assert_eq!(VoiceAudio::decode(&too_long), None);
    }

    #[test]
    fn voice_send_carries_its_loudness() {
        let opus = [5u8; 40];
        let sent = VoiceSend { seq: 9, level: 30, opus: &opus }.encode();
        let back = VoiceSend::decode(&sent).unwrap();
        assert_eq!(back, VoiceSend { seq: 9, level: 30, opus: &opus });
        assert_eq!(VoiceAudio::decode(&back.forward(4)), Some(VoiceAudio { from: 4, seq: 9, opus: &opus }));
        assert_eq!(crate::call::AudioPacket::decode(&sent), None, "never taken for a call's audio");
        assert_eq!(VoiceAudio::decode(&sent), None);
        assert_eq!(VoiceSend::decode(&[17, 0, 0, 0, 1]), None, "too short");
        assert_eq!(VoiceSend::level_of(-12.4), 12);
        assert_eq!(VoiceSend::level_of(3.0), 0);
        assert_eq!(VoiceSend::level_of(-400.0), SILENT);
        assert_eq!(VoiceSend::level_of(f32::NAN), SILENT);
    }

    #[test]
    fn voice_moderation_reads_from_older_shapes() {
        let left: EventKind = serde_json::from_str(r#"{"type":"voiceLeft","channel":"v","identity":"a"}"#).unwrap();
        assert_eq!(left, EventKind::VoiceLeft { channel: "v".into(), identity: "a".into(), by: None });
        let member: VoiceMember = serde_json::from_str(r#"{"channel":"v","identity":"a","id":1}"#).unwrap();
        assert!(!member.muted_by_moderator);
        let channel: Channel = serde_json::from_str(r#"{"id":"c","community":"x","name":"Hangout","kind":"voice"}"#).unwrap();
        assert_eq!(channel.voice_limit, None);
        assert_eq!((channel.slow_mode_seconds, channel.voice_kbps), (None, None));
        let update: CommunityRequest = serde_json::from_str(r#"{"type":"updateChannel","channel":"c","voiceLimit":0}"#).unwrap();
        assert_eq!(update, CommunityRequest::UpdateChannel { channel: "c".into(), name: None, topic: None, voice_limit: Some(0) });
    }

    #[test]
    fn channel_controls_have_distinct_requests() {
        for wire in [
            r#"{"type":"createPrivateChannel","community":"c","name":"reading","kind":"text","roles":["readers"]}"#,
            r#"{"type":"deleteCategoryWithChannels","category":"k","channels":["a","b"]}"#,
            r#"{"type":"setSlowMode","channel":"c","seconds":30}"#,
            r#"{"type":"setVoiceQuality","channel":"v","kbps":128}"#,
        ] {
            let request: CommunityRequest = serde_json::from_str(wire).unwrap();
            assert_eq!(serde_json::to_value(request).unwrap(), serde_json::from_str::<serde_json::Value>(wire).unwrap());
        }
    }

    #[test]
    fn voice_requests_and_state() {
        let join: CommunityRequest = serde_json::from_str(r#"{"type":"joinVoice","channel":"v1"}"#).unwrap();
        assert_eq!(join, CommunityRequest::JoinVoice { channel: "v1".into(), muted: false, sound_off: false });
        let state = CommunityRequest::VoiceState { muted: true, sound_off: false };
        assert_eq!(serde_json::to_value(&state).unwrap()["soundOff"], false);
        // A state from a server without voice still reads.
        let old = r#"{"summary":{"id":"c","name":"Book club","members":1},"channels":[],"categories":[],"layout":{"loose":[],"categories":[]},"members":[],"role":"owner","latest":0}"#;
        assert!(serde_json::from_str::<CommunityState>(old).unwrap().voice.is_empty());
        let code: CommunityErrorCode = serde_json::from_str(r#""full""#).unwrap();
        assert_eq!(code, CommunityErrorCode::Full);
    }

    #[test]
    fn who_is_talking_reads_back() {
        let json = r#"{"type":"voiceTalking","channel":"v","talking":["a","b"]}"#;
        let event: EventKind = serde_json::from_str(json).unwrap();
        assert_eq!(event, EventKind::VoiceTalking { channel: "v".into(), talking: vec!["a".into(), "b".into()] });
        assert_eq!(serde_json::to_string(&event).unwrap(), json);
    }

    #[test]
    fn layouts_must_hold_everything_once() {
        let layout = Layout {
            loose: vec!["a".into()],
            categories: vec![LayoutCategory { id: "k".into(), channels: vec!["b".into(), "c".into()] }],
        };
        assert!(layout.is_arrangement_of(&["c", "a", "b"], &["k"]));
        assert!(!layout.is_arrangement_of(&["a", "b"], &["k"]), "an extra channel");
        assert!(!layout.is_arrangement_of(&["a", "b", "c", "d"], &["k"]), "a missing channel");
        assert!(!layout.is_arrangement_of(&["a", "b", "c"], &[]), "an extra category");
        let twice = Layout { loose: vec!["a".into(), "a".into()], categories: vec![] };
        assert!(!twice.is_arrangement_of(&["a"], &[]), "a duplicate");
    }
    #[test]
    fn emoji_names() {
        assert!(valid_emoji_name("party_parrot"));
        assert!(valid_emoji_name("a1"));
        assert!(!valid_emoji_name("a"), "too short");
        assert!(!valid_emoji_name("Party"), "capitals");
        assert!(!valid_emoji_name("two words"));
        assert!(!valid_emoji_name(":fire:"));
        assert!(!valid_emoji_name(&"a".repeat(33)), "too long");
    }

    #[test]
    fn a_search_reads_back_and_leaves_out_what_it_doesnt_use() {
        let req = CommunityRequest::Search {
            community: "c".into(),
            query: SearchQuery { words: "trip".into(), has: Some(SearchHas::Image), limit: 50, ..Default::default() },
        };
        let json = serde_json::to_string(&req).unwrap();
        assert_eq!(json, r#"{"type":"search","community":"c","query":{"words":"trip","has":"image","limit":50}}"#);
        assert_eq!(serde_json::from_str::<CommunityRequest>(&json).unwrap(), req);
    }

    #[test]
    fn a_community_from_an_older_server_has_no_emoji() {
        let state = serde_json::json!({
            "summary": { "id": "c", "name": "Book club", "members": 1 },
            "channels": [], "categories": [], "layout": { "loose": [], "categories": [] },
            "members": [], "role": "member", "latest": 0
        });
        let state: CommunityState = serde_json::from_value(state).unwrap();
        assert!(state.emoji.is_empty());
        assert!(state.playing.is_empty());
    }

    #[test]
    fn a_game_for_a_community_reads_back() {
        let game = GameActivity { title: "Chess".into(), details: String::new(), join: String::new(), started: 1_700_000_000 };
        let req = CommunityRequest::SetGame { community: "c".into(), game: Some(game.clone()) };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.starts_with(r#"{"type":"setGame","community":"c","game":{"title":"Chess""#));
        assert_eq!(serde_json::from_str::<CommunityRequest>(&json).unwrap(), req);
        let stop: CommunityRequest = serde_json::from_str(r#"{"type":"setGame","community":"c"}"#).unwrap();
        assert_eq!(stop, CommunityRequest::SetGame { community: "c".into(), game: None });
        let event = EventKind::Playing { identity: "a".into(), game: Some(game) };
        let json = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<EventKind>(&json).unwrap(), event);
    }

    #[test]
    fn pictures_bans_and_the_moderator_log() {
        // From an older server: no picture or banner.
        let old: CommunitySummary = serde_json::from_str(r#"{"id":"c","name":"Book club","members":3}"#).unwrap();
        assert_eq!((old.picture, old.banner), (None, None));
        let set = CommunityRequest::SetCommunityPicture { community: "c".into(), kind: PictureKind::Banner, mime: "image/png".into(), size: 9 };
        let json = serde_json::to_value(&set).unwrap();
        assert_eq!((json["type"].as_str(), json["kind"].as_str()), (Some("setCommunityPicture"), Some("banner")));
        let log = CommunityRequest::ModeratorLog { community: "c".into(), before: None, limit: 50 };
        assert!(serde_json::to_value(&log).unwrap().get("before").is_none());

        // A ban from before servers kept who did it.
        let ban: Ban = serde_json::from_str(r#"{"identity":"bob","at":5}"#).unwrap();
        assert_eq!((ban.by, ban.name.as_str()), (None, ""));
        let entry = LogEntry {
            id: 4,
            by: "alice".into(),
            by_name: "Alice".into(),
            at: 9,
            action: ModeratorAction::RolesGiven { identity: "bob".into(), name: "Bob".into(), added: vec!["Moderators".into()], removed: vec![] },
        };
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!((json["byName"].as_str(), json["action"]["type"].as_str()), (Some("Alice"), Some("rolesGiven")));
        assert_eq!(serde_json::from_value::<LogEntry>(json).unwrap(), entry);
        // One a newer server writes down still reads.
        let newer: LogEntry = serde_json::from_str(r#"{"id":1,"by":"a","at":1,"action":{"type":"somethingNew","x":1}}"#).unwrap();
        assert_eq!(newer.action, ModeratorAction::Unknown);
    }

    #[test]
    fn a_deleted_community_is_an_event_of_its_own() {
        let json = serde_json::to_value(EventKind::CommunityDeleted).unwrap();
        assert_eq!(json, serde_json::json!({ "type": "communityDeleted" }));
        assert_eq!(serde_json::from_value::<EventKind>(json).unwrap(), EventKind::CommunityDeleted);
    }
}
