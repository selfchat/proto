//! Getting back in with a passkey.
//!
//! A passkey can give an app a secret once its owner unlocks it (the
//! WebAuthn PRF extension, asked with [`PRF_SALT`]). That secret gives two
//! things ([`PasskeySecret`]): a key that locks the 32 bytes behind the
//! recovery words, and an id the locked copy ([`LockedWords`]) is kept
//! under. The copy goes on your mailbox servers, with
//! [`crate::mailbox::OwnerCommand::KeepLockedWords`].
//!
//! The passkey itself holds only where to look: its user handle is the iroh
//! ids of one or two of your mailbox servers ([`user_handle`]). It can't
//! hold the words, because it's written when the passkey is made and the
//! secret only exists afterwards. It doesn't name your account either.
//! Your identity record can't be used to find the servers: nobody
//! publishes it any more once your only device is lost.
//!
//! Getting back in, on a new device that has nothing yet:
//!
//! 1. The person picks the passkey and unlocks it. The app gets the user
//!    handle and the secret.
//! 2. The app asks each mailbox server in the user handle for the copy under
//!    [`PasskeySecret::id`] ([`crate::node::MailboxRequest::GetLockedWords`]).
//! 3. [`PasskeySecret::open`] opens it, and the app carries on as if the
//!    words had been typed in.
//!
//! A mailbox server can't open the copy, and only someone with the secret
//! can ask for it. The words are never removed by adding or deleting a
//! passkey. Replacing them deletes every copy, so old passkeys stop working.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::identity::{IdentityId, RecoveryWords};

/// What to give the passkey's PRF extension, as is: `prf.eval.first` in
/// WebAuthn. The platform hashes it before the passkey sees it.
pub const PRF_SALT: &[u8] = b"selfchat/passkey-recovery/v1";

const LABEL_ID: &str = "selfchat/passkey-words-id/v1";
const LABEL_KEY: &str = "selfchat/passkey-words-key/v1";

/// Most mailbox servers a passkey can point to: a user handle holds 64 bytes.
pub const MAX_MAILBOXES: usize = 2;
/// Most locked copies a mailbox server keeps for one owner.
pub const MAX_LOCKED_WORDS: usize = 10;

/// nonce (24) + the words' 32 bytes + tag (16).
const LOCKED_BYTES: usize = 24 + 32 + 16;

/// What a passkey gave after it was unlocked.
pub struct PasskeySecret {
    id: String,
    key: Zeroizing<[u8; 32]>,
}

impl PasskeySecret {
    /// From the PRF extension's result for [`PRF_SALT`].
    pub fn from_prf(output: &[u8; 32]) -> Self {
        Self {
            id: B64.encode(blake3::derive_key(LABEL_ID, output)),
            key: Zeroizing::new(blake3::derive_key(LABEL_KEY, output)),
        }
    }

    /// Where a mailbox server keeps the copy. Only the passkey's owner knows
    /// it, so asking for it proves enough.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Locks `words` for a mailbox server to keep.
    pub fn lock(&self, words: &RecoveryWords) -> LockedWords {
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let secret = words.entropy();
        let sealed = XChaCha20Poly1305::new(self.key.as_ref().into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: secret.as_ref(), aad: self.id.as_bytes() })
            .expect("encryption can't fail");
        let mut data = nonce.to_vec();
        data.extend(sealed);
        LockedWords { id: self.id.clone(), data: B64.encode(data) }
    }

    /// Opens a copy a mailbox server returned.
    pub fn open(&self, locked: &LockedWords) -> Result<RecoveryWords> {
        if !locked.valid() || locked.id != self.id {
            return Err(Error::BadEnvelope);
        }
        let data = B64.decode(&locked.data).map_err(|_| Error::BadEnvelope)?;
        let (nonce, sealed) = data.split_at(24);
        let plain = XChaCha20Poly1305::new(self.key.as_ref().into())
            .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad: self.id.as_bytes() })
            .map(Zeroizing::new)
            .map_err(|_| Error::BadEnvelope)?;
        let mut entropy = Zeroizing::new([0u8; 32]);
        if plain.len() != entropy.len() {
            return Err(Error::BadEnvelope);
        }
        entropy.copy_from_slice(&plain);
        Ok(RecoveryWords::from_entropy(&entropy))
    }
}

/// Never shows the key.
impl std::fmt::Debug for PasskeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasskeySecret(..)")
    }
}

/// The recovery words, locked with a passkey's secret, as a mailbox server
/// keeps them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct LockedWords {
    /// [`PasskeySecret::id`].
    pub id: String,
    /// Nonce and ciphertext, base64url.
    pub data: String,
}

impl LockedWords {
    /// Whether it has the shape of a locked copy, for a mailbox server that
    /// can't open it to check before keeping it.
    pub fn valid(&self) -> bool {
        valid_id(&self.id) && B64.decode(&self.data).is_ok_and(|d| d.len() == LOCKED_BYTES)
    }
}

/// The id lets anyone who has it ask for the copy, so it stays out of logs.
impl std::fmt::Debug for LockedWords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LockedWords(..)")
    }
}

/// Whether `id` could be a [`PasskeySecret::id`].
pub fn valid_id(id: &str) -> bool {
    B64.decode(id).is_ok_and(|b| b.len() == 32)
}

/// The user handle to make a passkey with: the iroh ids of the mailbox
/// servers that will keep the copy, the most dependable first. `None`
/// without one, with an id that isn't a key, or with more than
/// [`MAX_MAILBOXES`].
pub fn user_handle<S: AsRef<str>>(mailboxes: &[S]) -> Option<Vec<u8>> {
    if mailboxes.is_empty() || mailboxes.len() > MAX_MAILBOXES {
        return None;
    }
    let mut out = Vec::with_capacity(32 * mailboxes.len());
    for m in mailboxes {
        out.extend(IdentityId::decode(m.as_ref())?.0);
    }
    Some(out)
}

/// The mailbox servers a passkey's user handle names. `None` if it isn't one
/// of selfchat's, or is from a newer version of this format.
pub fn mailboxes(user_handle: &[u8]) -> Option<Vec<String>> {
    let (ids, rest) = user_handle.as_chunks::<32>();
    if ids.is_empty() || !rest.is_empty() || ids.len() > MAX_MAILBOXES {
        return None;
    }
    ids.iter()
        .map(|id| {
            let id = IdentityId(*id);
            id.verifying_key()?;
            Some(id.encode())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceKey;

    #[test]
    fn locks_and_opens() {
        let words = RecoveryWords::generate();
        let secret = PasskeySecret::from_prf(&[7; 32]);
        let locked = secret.lock(&words);
        assert!(locked.valid());
        assert_eq!(*secret.open(&locked).unwrap().phrase(), *words.phrase());
        assert_ne!(locked.data, secret.lock(&words).data, "a new nonce each time");
        // The same passkey finds the same copy on another device.
        assert_eq!(PasskeySecret::from_prf(&[7; 32]).id(), secret.id());
    }

    #[test]
    fn nothing_else_opens_it() {
        let secret = PasskeySecret::from_prf(&[7; 32]);
        let locked = secret.lock(&RecoveryWords::generate());
        let other = PasskeySecret::from_prf(&[8; 32]);
        assert_ne!(other.id(), secret.id());
        assert!(other.open(&locked).is_err());
        assert!(other.open(&LockedWords { id: other.id().into(), ..locked.clone() }).is_err(), "nor under another id");

        let mut bytes = B64.decode(&locked.data).unwrap();
        bytes[40] ^= 1;
        assert!(secret.open(&LockedWords { data: B64.encode(&bytes), ..locked.clone() }).is_err());
        bytes.pop();
        let short = LockedWords { data: B64.encode(&bytes), ..locked.clone() };
        assert!(!short.valid());
        assert!(secret.open(&short).is_err());
        assert!(!LockedWords { id: "short".into(), ..locked }.valid());
    }

    #[test]
    fn the_format_stays_the_same() {
        // Passkeys are kept for years: these must never change.
        let secret = PasskeySecret::from_prf(&[1; 32]);
        assert_eq!(secret.id(), ID_OF_ONES);
        let locked = LockedWords { id: ID_OF_ONES.into(), data: LOCKED_ZEROS.into() };
        assert_eq!(*secret.open(&locked).unwrap().entropy(), [0u8; 32]);
    }
    const ID_OF_ONES: &str = "W7xWcSSsgZsQSaH6oHlpr2shOI9AAF_DXK7BIqSfP68";
    const LOCKED_ZEROS: &str = "V4lC3ymybD4EuszbKrGKJ3rYLe-Xd5NO9oVlETYCbi3gBQDZ2j6uzqGpQ6CxgDIej9FFr575ua6OhXVKfsIrGdiHzT3DOtSu";

    #[test]
    fn user_handles_name_one_or_two_mailboxes() {
        let ids: Vec<String> = (0..3).map(|_| DeviceKey::generate().public().encode()).collect();
        for n in 1..=2 {
            let handle = user_handle(&ids[..n]).unwrap();
            assert_eq!(handle.len(), 32 * n);
            assert_eq!(mailboxes(&handle).unwrap(), ids[..n]);
        }
        assert!(user_handle(&ids).is_none());
        assert!(user_handle::<String>(&[]).is_none());
        assert!(user_handle(&["https://mailbox.example.com"]).is_none());
        assert!(mailboxes(&[]).is_none());
        assert!(mailboxes(&[1; 33]).is_none());
        assert!(mailboxes(&[1; 96]).is_none());
    }

    #[test]
    fn secrets_stay_out_of_logs() {
        let secret = PasskeySecret::from_prf(&[7; 32]);
        let locked = secret.lock(&RecoveryWords::generate());
        assert!(!format!("{secret:?} {locked:?}").contains(secret.id()));
    }
}
