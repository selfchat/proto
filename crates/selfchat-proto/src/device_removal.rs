//! Removing a device from an account, so it's refused everywhere.
//!
//! A device proves whose it is with a certificate signed by the identity key
//! ([`crate::identity::DeviceCert`]). Taking a lost or stolen device out of
//! every chat doesn't take that certificate back, so someone who shares no
//! chat with it would still accept it. A [`DeviceRemoval`] says "this
//! device isn't mine any more", signed by the same key: whoever keeps it
//! refuses every certificate for that device made up to then.
//!
//! How it travels:
//!
//! - to friends, as [`crate::dm::AppMessage::DeviceRemovals`], when a device
//!   is removed and with the profile in a new chat;
//! - to community servers, as
//!   [`crate::community::CommunityRequest::RemoveDevices`], after signing in.
//!
//! Adding the device again gives it a newer certificate, which counts.
//!
//! A removed device still holds the recovery words it was signed in with.
//! Someone who can read them off it can sign a new certificate, so a stolen
//! device also calls for new words ([`crate::key_change`]), and the removals
//! are signed again with the new key.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};

use crate::identity::{DeviceCert, Identity, IdentityId};

/// Most removals in one message, and most kept for one person: the newest.
pub const MAX_DEVICE_REMOVALS: usize = 100;
/// How far ahead of the reader's clock a removal may be. One from further
/// ahead would refuse certificates that haven't been made yet.
const MAX_AHEAD_MS: i64 = 5 * 60 * 1000;

/// "`device` isn't mine any more", signed by `identity`.
///
/// The signature covers, as UTF-8 lines:
///
/// ```text
/// selfchat/device-removal/v1
/// <identity, base64url>
/// <device, base64url>
/// <at: milliseconds since the epoch>
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct DeviceRemoval {
    pub identity: String,
    pub device: String,
    pub at: i64,
    /// By the identity key, base64url.
    pub signature: String,
}

impl DeviceRemoval {
    pub fn sign(identity: &Identity, device: &str, at: i64) -> Self {
        let mut removal = Self { identity: identity.id().encode(), device: device.to_owned(), at, signature: String::new() };
        removal.signature = B64.encode(identity.sign(&removal.signed_bytes()).to_bytes());
        removal
    }

    fn signed_bytes(&self) -> Vec<u8> {
        format!("selfchat/device-removal/v1\n{}\n{}\n{}", self.identity, self.device, self.at).into_bytes()
    }

    /// Signed by the identity it names, and not from the future at `now`.
    /// Check that the identity is the one that sent it, too.
    pub fn verify(&self, now: i64) -> bool {
        let Some(vk) = IdentityId::decode(&self.identity).and_then(|i| i.verifying_key()) else { return false };
        let Some(sig) = B64.decode(&self.signature).ok().and_then(|s| Signature::from_slice(&s).ok()) else { return false };
        IdentityId::decode(&self.device).is_some() && self.at <= now + MAX_AHEAD_MS && vk.verify(&self.signed_bytes(), &sig).is_ok()
    }

    /// Whether this removal refuses `cert`: the same person's certificate
    /// for the same device, made no later than the removal.
    pub fn refuses(&self, cert: &DeviceCert) -> bool {
        cert.identity == self.identity && cert.device == self.device && cert.created_at <= self.at
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{DeviceKey, RecoveryWords};

    const NOW: i64 = 1_700_000_000_000;

    #[test]
    fn refuses_older_certificates_and_takes_newer_ones() {
        let alice = RecoveryWords::generate().identity();
        let phone = DeviceKey::generate();
        let removal = DeviceRemoval::sign(&alice, &phone.public().encode(), NOW);
        assert!(removal.verify(NOW));
        assert!(removal.refuses(&alice.certify(&phone, NOW - 1)));
        assert!(removal.refuses(&alice.certify(&phone, NOW)));
        assert!(!removal.refuses(&alice.certify(&phone, NOW + 1)), "added again since");
        assert!(!removal.refuses(&alice.certify(&DeviceKey::generate(), NOW - 1)), "another device");
        let bob = RecoveryWords::generate().identity();
        assert!(!removal.refuses(&bob.certify(&phone, NOW - 1)), "only its own person's certificates");
    }

    #[test]
    fn only_the_identity_key_can_sign_one() {
        let alice = RecoveryWords::generate().identity();
        let mallory = RecoveryWords::generate().identity();
        let device = DeviceKey::generate().public().encode();
        let good = DeviceRemoval::sign(&alice, &device, NOW);

        let mut forged = DeviceRemoval::sign(&mallory, &device, NOW);
        forged.identity = alice.id().encode();
        assert!(!forged.verify(NOW));

        let mut later = good.clone();
        later.at += 1;
        assert!(!later.verify(NOW));

        let mut other = good.clone();
        other.device = DeviceKey::generate().public().encode();
        assert!(!other.verify(NOW));

        assert!(!DeviceRemoval::sign(&alice, "not a key", NOW).verify(NOW));
    }

    #[test]
    fn one_from_the_future_is_refused() {
        let alice = RecoveryWords::generate().identity();
        let device = DeviceKey::generate().public().encode();
        assert!(DeviceRemoval::sign(&alice, &device, NOW + MAX_AHEAD_MS).verify(NOW));
        assert!(!DeviceRemoval::sign(&alice, &device, NOW + MAX_AHEAD_MS + 1).verify(NOW));
    }
}
