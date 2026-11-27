//! Adding a friend with a friend code instead of a friend link.
//!
//! You ask for a friend code (8 characters, like `7KQ2-M9XD`, the same
//! kind as a device code). Your device publishes your friend link and your
//! name to the Mainline DHT under a key derived from the code, signed by
//! your identity key. Your friend types the code, finds the record, sees
//! your name, and adds you with the link inside. A code works for
//! [`CODE_SECS`], and once:
//!
//! - **Signed:** a record counts only if it's signed by the identity in its
//!   own link, for this code. Someone who guesses a live code can't swap in
//!   their own link under your name, or replay your record under another
//!   code.
//! - **Single use:** whoever adds you with the code overwrites the record
//!   with [`used_record_by`] (knowing the code, they can publish under its
//!   key with a later sequence number). Your device checks for that before
//!   each republish and stops.
//! - **Who used it:** the used marker is signed by the identity that used
//!   the code, for this code ([`used_by`]). Anyone who sees a code can still
//!   write under its key, but your device only believes a marker from
//!   someone who then really asked to be your friend, and otherwise puts
//!   the code back. Markers from apps before 0.27 ([`used_record`]) carry no
//!   signature: they still read as used, and [`used_by`] says `None`.
//! - **Version 2:** codes were 6 digits before 0.15, under a different DHT
//!   key, so old and new codes never meet. [`is_old_code`] spots an old one
//!   so the app can say to update selfchat.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, SigningKey, Verifier};

use crate::friend_link;
use crate::identity::Identity;

pub use crate::code::{new_code, normalize};

/// Name of the DHT record holding the link.
pub const RECORD_NAME: &str = "_selfchat_friend";
/// How long a friend code works.
pub const CODE_SECS: u32 = 10 * 60;
/// Each TXT string holds at most this much of the link (`l0=`, `l1=`, …).
pub const LINK_PART: usize = 200;
/// Longest name in a record, in characters (and at most 200 bytes).
const MAX_NAME_CHARS: usize = 64;
const USED: &str = "u=1";
/// Domain of a used marker's signature.
const USED_DOMAIN: &str = "selfchat/friend-code-used/v1";

/// Whether `input` is a 6-digit friend code from before 0.15, which this
/// version can't look up.
pub fn is_old_code(input: &str) -> bool {
    let digits: String = input.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    digits.len() == 6 && digits.chars().all(|c| c.is_ascii_digit())
}

/// The secret key the record is published under. Pass the normalized code.
pub fn rendezvous_secret(code: &str) -> [u8; 32] {
    blake3::derive_key("selfchat/friend-code/v2", code.as_bytes())
}

/// The public key the record is published under, base64url.
fn code_public(code: &str) -> String {
    B64.encode(SigningKey::from_bytes(&rendezvous_secret(code)).verifying_key().to_bytes())
}

fn short_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().take(MAX_NAME_CHARS) {
        if out.len() + c.len_utf8() > 200 {
            break;
        }
        out.push(c);
    }
    out
}

/// What the identity signs. The name goes last: nothing before it holds a
/// newline, so the fields can't be shifted.
fn signed_bytes(code: &str, expires_at: i64, link: &str, name: &str) -> Vec<u8> {
    format!("selfchat/friend-code-record/v2\n{}\n{expires_at}\n{link}\n{name}", code_public(code)).into_bytes()
}

/// The record's TXT strings: name, expiry (ms since the epoch), the link
/// in parts, and the identity's signature. `link` must be `identity`'s own
/// friend link, and `code` the normalized code.
pub fn record(link: &str, name: &str, expires_at: i64, identity: &Identity, code: &str) -> Vec<String> {
    let name = short_name(name);
    let sig = identity.sign(&signed_bytes(code, expires_at, link, &name));
    let mut txt = vec![format!("n={name}"), format!("x={expires_at}")];
    let chars: Vec<char> = link.chars().collect();
    for (i, part) in chars.chunks(LINK_PART).enumerate() {
        txt.push(format!("l{i}={}", part.iter().collect::<String>()));
    }
    txt.push(format!("s={}", B64.encode(sig.to_bytes())));
    txt
}

/// The record that replaced a friend code's once someone had added its
/// owner with it, before markers were signed. Apps before 0.27 write it;
/// use [`used_record_by`].
pub fn used_record() -> Vec<String> {
    vec![USED.into()]
}

/// What the identity that used a code signs: the code's key, when, and who.
fn used_bytes(code: &str, at: i64, by: &str) -> Vec<u8> {
    format!("{USED_DOMAIN}\n{}\n{at}\n{by}", code_public(code)).into_bytes()
}

/// The record that replaces a friend code's once `identity` has added its
/// owner with it, at `at` (ms since the epoch), signed by `identity` for
/// this code (normalized). It still starts with the plain marker, so older
/// apps read it as used.
pub fn used_record_by(identity: &Identity, code: &str, at: i64) -> Vec<String> {
    let by = identity.id().encode();
    let sig = identity.sign(&used_bytes(code, at, &by));
    vec![USED.into(), format!("b={by}"), format!("t={at}"), format!("s={}", B64.encode(sig.to_bytes()))]
}

/// Who marked a code used, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsedBy {
    /// Their identity id.
    pub identity: String,
    /// When they used it, in ms since the epoch, by their clock.
    pub at: i64,
}

/// Who marked the code (normalized) used, if the record is a used marker
/// signed by them for this code. `None` for anything else: a live record,
/// an unsigned marker, or one signed for another code or by someone else.
pub fn used_by(txt: &[String], code: &str) -> Option<UsedBy> {
    if !txt.iter().any(|t| t == USED) {
        return None;
    }
    let field = |k: &str| txt.iter().find_map(|t| t.strip_prefix(&format!("{k}=")).map(str::to_owned));
    let by = field("b")?;
    let at: i64 = field("t")?.parse().ok()?;
    let sig = Signature::from_slice(&B64.decode(field("s")?).ok()?).ok()?;
    let key = crate::identity::IdentityId::decode(&by)?.verifying_key()?;
    key.verify(&used_bytes(code, at, &by), &sig).ok()?;
    Some(UsedBy { identity: by, at })
}

/// What a friend code's record says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoundRecord {
    /// The code works. Check `expires_at` against the clock.
    Live { link: String, name: String, expires_at: i64 },
    /// Someone already added its owner with it.
    Used,
}

/// Reads a record found under `code` (normalized). `None` if it isn't a
/// record, or isn't signed by the identity in its link for this code.
pub fn read_record(txt: &[String], code: &str) -> Option<FoundRecord> {
    if txt.iter().any(|t| t == USED) {
        return Some(FoundRecord::Used);
    }
    let field = |k: &str| txt.iter().find_map(|t| t.strip_prefix(&format!("{k}=")).map(str::to_owned));
    let expires_at: i64 = field("x")?.parse().ok()?;
    let mut link = String::new();
    for i in 0.. {
        match field(&format!("l{i}")) {
            Some(part) => link.push_str(&part),
            None => break,
        }
    }
    if link.is_empty() || link.contains('\n') {
        return None;
    }
    let name = field("n").unwrap_or_default();
    let sig = Signature::from_slice(&B64.decode(field("s")?).ok()?).ok()?;
    let key = friend_link::decode(&link).ok()?.identity.verifying_key()?;
    key.verify(&signed_bytes(code, expires_at, &link, &name), &sig).ok()?;
    Some(FoundRecord::Live { link, name, expires_at })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RecoveryWords;

    fn alice() -> (Identity, String) {
        let id = RecoveryWords::generate().identity();
        let link = friend_link::encode_short(&id.id());
        (id, link)
    }

    #[test]
    fn codes_are_like_device_codes() {
        let code = new_code();
        assert_eq!(code.len(), 9);
        assert_eq!(normalize(&code.to_lowercase().replace('-', " ")), Some(code));
        assert_eq!(normalize("7kq2-m9xd").as_deref(), Some("7KQ2-M9XD"));
        assert_eq!(normalize("482913"), None);
    }

    #[test]
    fn old_six_digit_codes_are_spotted() {
        assert!(is_old_code("482913"));
        assert!(is_old_code("482 913"));
        assert!(is_old_code("482-913"));
        assert!(!is_old_code("7KQ2-M9XD"));
        assert!(!is_old_code("48291"));
    }

    #[test]
    fn a_signed_record_round_trips() {
        let (id, link) = alice();
        let code = new_code();
        let txt = record(&link, "Alice", 123, &id, &code);
        assert!(txt.iter().all(|t| t.len() <= 255));
        assert_eq!(read_record(&txt, &code), Some(FoundRecord::Live { link, name: "Alice".into(), expires_at: 123 }));
        assert_eq!(read_record(&["x=1".into()], &code), None);
    }

    #[test]
    fn long_links_and_names_survive_the_record() {
        let (id, short) = alice();
        let link = format!("{short}?r=relay.example");
        let link = link + &"&z=1".repeat(100);
        let name = "é".repeat(150);
        let code = new_code();
        let txt = record(&link, &name, 5, &id, &code);
        assert!(txt.iter().all(|t| t.len() <= 255), "{txt:?}");
        let Some(FoundRecord::Live { link: got, name: got_name, .. }) = read_record(&txt, &code) else { panic!("unreadable") };
        assert_eq!(got, link);
        assert_eq!(got_name.chars().count(), 64);
    }

    #[test]
    fn a_record_signed_by_someone_else_is_ignored() {
        let (_, link) = alice();
        let (mallory, _) = alice();
        let code = new_code();
        // Mallory guessed the code and publishes Alice's link, signed by her own key.
        let txt = record(&link, "Alice", 123, &mallory, &code);
        assert_eq!(read_record(&txt, &code), None);
        // Or changes the name on Alice's record.
        let (id, link) = alice();
        let mut txt = record(&link, "Alice", 123, &id, &code);
        txt[0] = "n=Mallory".into();
        assert_eq!(read_record(&txt, &code), None);
        // Or leaves the signature out.
        txt.retain(|t| !t.starts_with("s=") && !t.starts_with("n="));
        assert_eq!(read_record(&txt, &code), None);
    }

    #[test]
    fn a_record_only_counts_under_its_own_code() {
        let (id, link) = alice();
        let (a, b) = (new_code(), new_code());
        let txt = record(&link, "Alice", 123, &id, &a);
        assert_eq!(read_record(&txt, &b), None, "replayed under another code");
    }

    #[test]
    fn a_used_code_says_so() {
        assert_eq!(read_record(&used_record(), &new_code()), Some(FoundRecord::Used));
        let (bob, _) = alice();
        let code = new_code();
        let txt = used_record_by(&bob, &code, 42);
        assert!(txt.iter().all(|t| t.len() <= 255));
        assert_eq!(read_record(&txt, &code), Some(FoundRecord::Used), "older apps read it as used too");
        assert_eq!(txt[0], USED, "the plain marker first");
    }

    #[test]
    fn a_used_marker_says_who_used_the_code() {
        let (bob, _) = alice();
        let code = new_code();
        let txt = used_record_by(&bob, &code, 42);
        assert_eq!(used_by(&txt, &code), Some(UsedBy { identity: bob.id().encode(), at: 42 }));
        // An old unsigned marker, or a live record, names nobody.
        assert_eq!(used_by(&used_record(), &code), None);
        let (alice_id, link) = alice();
        assert_eq!(used_by(&record(&link, "Alice", 1, &alice_id, &code), &code), None);
    }

    #[test]
    fn a_used_marker_cant_be_moved_or_forged() {
        let (bob, _) = alice();
        let (mallory, _) = alice();
        let (a, b) = (new_code(), new_code());
        let txt = used_record_by(&bob, &a, 42);
        assert_eq!(used_by(&txt, &b), None, "replayed under another code");
        // Mallory names Bob on a marker she signed.
        let mut forged = used_record_by(&mallory, &a, 42);
        forged[1] = format!("b={}", bob.id().encode());
        assert_eq!(used_by(&forged, &a), None);
        // Or changes when it was used.
        let mut later = txt.clone();
        later[2] = "t=43".into();
        assert_eq!(used_by(&later, &a), None);
    }

    #[test]
    fn old_and_new_codes_use_different_keys() {
        let code = "7KQ2-M9XD";
        assert_ne!(rendezvous_secret(code), blake3::derive_key("selfchat/friend-code/v1", code.as_bytes()));
        assert_ne!(rendezvous_secret(code), crate::link::rendezvous_secret(code));
    }
}
