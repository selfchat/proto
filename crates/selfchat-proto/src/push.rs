//! Waking a phone when mail arrives for it.
//!
//! A phone's app isn't running most of the time, so it can't be reached
//! directly. Each of your phones tells your mailbox servers where to wake it
//! ([`WakeTarget`], with [`crate::mailbox::OwnerCommand::SetWake`]). When mail
//! for one of your devices arrives at a mailbox server, the server wakes that
//! device; the woken app connects and collects its mail as usual, and shows
//! the notifications itself.
//!
//! Apple and Google deliver pushes only when they're sent with the app
//! publisher's keys, so mailbox servers send those through selfchat's push
//! relay ([`WakeRequest`] to `POST {relay}/v1/wake`). A wake-up carries no
//! message, sender or chat: only the device's push token and what kind of
//! wake-up it is. The relay never learns who is writing to whom.

use serde::{Deserialize, Serialize};

/// The path a mailbox server posts a [`WakeRequest`] to, on the relay.
pub const WAKE_PATH: &str = "/v1/wake";

/// selfchat's push relay.
pub const DEFAULT_RELAY: &str = "https://push.selfchat.app";

/// Longest push token or endpoint accepted, in bytes.
pub const MAX_TOKEN_LEN: usize = 4096;

/// A mailbox server wakes the same device at most this often for mail
/// (later mail is collected on the same wake-up). Calls always wake.
pub const MIN_WAKE_GAP_MS: i64 = 15_000;

/// Which push service a device token belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum PushPlatform {
    /// Firebase Cloud Messaging: Android.
    Fcm,
    /// Apple Push Notification service: iPhone and iPad.
    Apns,
    /// Apple's sandbox, for development builds.
    ApnsSandbox,
}

/// Where to wake one of your devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum WakeTarget {
    /// Through the push relay at `relay` (an https URL), with the device's
    /// token from Apple or Google.
    #[serde(rename_all = "camelCase")]
    Relay { relay: String, platform: PushPlatform, token: String },
    /// A UnifiedPush endpoint (an https URL) the phone's distributor gave
    /// it: the mailbox server posts to it directly, with no relay.
    #[serde(rename_all = "camelCase")]
    UnifiedPush { endpoint: String },
}

impl WakeTarget {
    /// Whether it's well formed: https URLs, a token of a sane size.
    pub fn is_valid(&self) -> bool {
        let https = |u: &str| u.starts_with("https://") && u.len() <= MAX_TOKEN_LEN && !u.contains(char::is_whitespace);
        match self {
            WakeTarget::Relay { relay, token, .. } => {
                https(relay) && !token.is_empty() && token.len() <= MAX_TOKEN_LEN && token.chars().all(|c| c.is_ascii_graphic())
            }
            WakeTarget::UnifiedPush { endpoint } => https(endpoint),
        }
    }
}

/// Why a device is being woken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum WakeKind {
    /// Mail is waiting: collect it and show what's new.
    Mail,
    /// Someone is calling: ring now (on an iPhone, through CallKit).
    Call,
    /// From a newer mailbox server.
    #[serde(other)]
    Unknown,
}

/// What a mailbox server posts to the relay to wake a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct WakeRequest {
    pub platform: PushPlatform,
    pub token: String,
    pub kind: WakeKind,
}

/// The relay's answer when Apple or Google says the token is no longer
/// valid (the app was removed, or the token changed): the mailbox server
/// forgets that wake target. HTTP 410 with this body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct TokenGone {
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wake_targets_round_trip_and_validate() {
        let relay = WakeTarget::Relay { relay: DEFAULT_RELAY.into(), platform: PushPlatform::Fcm, token: "abc:DEF-123".into() };
        let json = serde_json::to_string(&relay).unwrap();
        assert_eq!(json, r#"{"type":"relay","relay":"https://push.selfchat.app","platform":"fcm","token":"abc:DEF-123"}"#);
        assert_eq!(serde_json::from_str::<WakeTarget>(&json).unwrap(), relay);
        assert!(relay.is_valid());
        let up = WakeTarget::UnifiedPush { endpoint: "https://ntfy.example.com/upAbc?up=1".into() };
        assert!(up.is_valid());
        assert!(!WakeTarget::UnifiedPush { endpoint: "http://ntfy.example.com/x".into() }.is_valid());
        assert!(!WakeTarget::Relay { relay: DEFAULT_RELAY.into(), platform: PushPlatform::Apns, token: "".into() }.is_valid());
        assert!(!WakeTarget::Relay { relay: DEFAULT_RELAY.into(), platform: PushPlatform::Apns, token: "a b".into() }.is_valid());
    }

    #[test]
    fn unknown_wake_kinds_are_read() {
        assert_eq!(serde_json::from_str::<WakeKind>(r#""video""#).unwrap(), WakeKind::Unknown);
        let r: WakeRequest = serde_json::from_str(r#"{"platform":"apnsSandbox","token":"t","kind":"call"}"#).unwrap();
        assert_eq!(r.platform, PushPlatform::ApnsSandbox);
        assert_eq!(r.kind, WakeKind::Call);
    }
}
