//! Where a profile's Salve sign-in is kept: the one seam that knows.
//!
//! A [`Session`] is the three Cognito tokens a sign-in answered (the ID
//! token Salve's APIs take, the access token and the refresh token that
//! renews them), when the first two lapse, and what the sign-in read about
//! the patient and their clinic. The password is never kept.
//!
//! The entries are the vault's (`pk_cli_auth::vault`, cli-common DESIGN.md
//! §2.5): `<storage name>/<clinic>/<label>` ([`Key`]), each in its own
//! encrypted owner-only file under `~/.config/salve/vault/`, all under one
//! key, the keychain item `vault-key` in `piekstra.salve`. A sign-in
//! waiting on its texted code is parked in the same vault
//! ([`VaultSlot`]). A run with nothing stored reads no keychain item.
//!
//! [`KEYCHAIN_SERVICE_ENV`] names another keychain service for the key, for
//! the tests and the smoke run, and moves the vault under
//! `$XDG_CONFIG_HOME/salve/vault`, which must then be set: a test's vault
//! is never the owner's. While it is set ([`hermetic`]) nothing touches the
//! real browser profiles either.

use std::path::PathBuf;

use base64::Engine;
use pk_cli_auth::otp::{ParkedLogin, ParkingSlot};
use pk_cli_auth::profile::{remove_vault_leftover, vault_leftovers};
use pk_cli_auth::refresh_lock::RefreshLock;
use pk_cli_auth::vault::{self, Vault, KEY_UNUSABLE};
use pk_cli_config::profile::leftovers::{Leftover as LeftBehind, Leftovers, LeftoversArgs};
use pk_cli_config::profile::{ProfileName, StorageName, StoredProfile};
use pk_cli_core::{CliError, Reason};
use pk_cli_secrets::{CredentialStore, Secret};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cli::BIN;
use crate::cognito::Tokens;

/// Names the keychain service holding the vault's key instead of
/// `piekstra.salve`, and moves the vault under `$XDG_CONFIG_HOME`. For the
/// tests and the smoke run only.
pub const KEYCHAIN_SERVICE_ENV: &str = "SALVE_KEYCHAIN_SERVICE";

/// The first part of the entries that hold a sign-in waiting on its code,
/// `pending/<storage name>`: no profile's storage name.
pub const PENDING: &str = "pending";

/// Renew the tokens when they have less than this left.
pub const RENEW_BEFORE_SECS: u64 = 120;

pub struct Session {
    pub id_token: Secret,
    pub access_token: Secret,
    pub refresh_token: Secret,
    /// Unix seconds when the ID and access tokens lapse.
    pub expires_at: u64,
    /// Salve's patient id.
    pub patient_id: String,
    pub full_name: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    /// `YYYY-MM-DD`, from the ID token.
    pub birth_date: Option<String>,
    /// The clinic the account reads, as Salve names it.
    pub clinic_id: String,
    pub clinic_name: Option<String>,
    /// A stub's address, for a session made against one.
    pub stub: Option<String>,
    /// RFC 3339, UTC.
    pub signed_in_at: String,
}

impl Session {
    /// The clinic's token, from the ID token's `custom:clinictoken` claim:
    /// the patient API takes it beside the sign-in.
    pub fn clinic_token(&self) -> Option<String> {
        claims(self.id_token.expose())?["custom:clinictoken"]
            .as_str()
            .map(str::to_string)
    }

    /// The device Cognito tracks this sign-in as: the access token's
    /// `device_key` claim. Salve's pool tracks devices, and refuses a
    /// renewal that does not name the device ("Invalid Refresh Token").
    pub fn device_key(&self) -> Option<String> {
        claims(self.access_token.expose())?["device_key"]
            .as_str()
            .map(str::to_string)
    }

    /// All of this sign-in, to end at Salve.
    pub fn whole(&self) -> Leftover {
        Leftover {
            device: self.device_key(),
            refresh_token: true,
        }
    }

    /// What of this sign-in `next` does not carry on, so ending it at Salve
    /// leaves `next` working. A `--browser` sign-in from a kept browser
    /// profile can hand back the same remembered device, or the same
    /// sign-in.
    pub fn not_carried_by(&self, next: &Session) -> Leftover {
        next.not_shared_with(Some(&self.refresh_token), self.device_key().as_deref())
    }

    /// What of a sign-in holding `refresh_token` and `device` is not this
    /// one's, so ending it at Salve leaves this one working.
    pub fn not_shared_with(&self, refresh_token: Option<&Secret>, device: Option<&str>) -> Leftover {
        Leftover {
            device: device
                .filter(|d| self.device_key().as_deref() != Some(*d))
                .map(str::to_string),
            refresh_token: refresh_token.is_some_and(|r| r.expose() != self.refresh_token.expose()),
        }
    }

    /// Whether the tokens lapse within [`RENEW_BEFORE_SECS`].
    pub fn lapsing(&self, now: u64) -> bool {
        self.expires_at <= now + RENEW_BEFORE_SECS
    }

    /// The tokens a renewal answered, in place of the old ones.
    pub fn renewed(&mut self, t: Tokens, now: u64) {
        self.expires_at = expiry(&t, now);
        self.id_token = t.id_token;
        self.access_token = t.access_token;
        if let Some(r) = t.refresh_token {
            self.refresh_token = r;
        }
    }

    fn entry(&self) -> Entry {
        Entry {
            id_token: self.id_token.expose().to_string(),
            access_token: self.access_token.expose().to_string(),
            refresh_token: self.refresh_token.expose().to_string(),
            expires_at: self.expires_at,
            patient_id: self.patient_id.clone(),
            full_name: self.full_name.clone(),
            first_name: self.first_name.clone(),
            last_name: self.last_name.clone(),
            birth_date: self.birth_date.clone(),
            clinic_id: self.clinic_id.clone(),
            clinic_name: self.clinic_name.clone(),
            stub: self.stub.clone(),
            signed_in_at: self.signed_in_at.clone(),
        }
    }

    fn from_entry(e: Entry) -> Option<Session> {
        let ok = !e.id_token.is_empty() && !e.refresh_token.is_empty() && !e.patient_id.is_empty();
        ok.then(|| Session {
            id_token: Secret::new(e.id_token),
            access_token: Secret::new(e.access_token),
            refresh_token: Secret::new(e.refresh_token),
            expires_at: e.expires_at,
            patient_id: e.patient_id,
            full_name: e.full_name,
            first_name: e.first_name,
            last_name: e.last_name,
            birth_date: e.birth_date,
            clinic_id: e.clinic_id,
            clinic_name: e.clinic_name,
            stub: e.stub,
            signed_in_at: e.signed_in_at,
        })
    }
}

/// When tokens answered at `now` lapse: the ID token's own `exp`, else
/// `expires_in` from now.
pub fn expiry(t: &Tokens, now: u64) -> u64 {
    claims(t.id_token.expose())
        .and_then(|c| c["exp"].as_u64())
        .unwrap_or(now + t.expires_in)
}

/// A JSON Web Token's claims, read without checking its signature: salve
/// reads only what the token says about the patient and their clinic, and
/// Salve checks the token itself on every call.
pub fn claims(token: &str) -> Option<Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// A session's vault entry: `<storage name>/<clinic>/<label>`, the clinic
/// being Salve's id for it. The storage name stays the profile's through a
/// rename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub profile: StoredProfile,
    pub org: String,
    pub patient: String,
}

impl Key {
    /// The entry's name after the storage name.
    fn entry(&self) -> String {
        format!("{}/{}", self.org, self.patient)
    }
}

impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.profile.storage().entry(&self.entry()))
    }
}

#[derive(Serialize, Deserialize)]
struct Entry {
    id_token: String,
    access_token: String,
    refresh_token: String,
    expires_at: u64,
    patient_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    full_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    birth_date: Option<String>,
    clinic_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clinic_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stub: Option<String>,
    signed_in_at: String,
}

/// What of a sign-in to end at Salve: its device, if any, and whether its
/// refresh token.
#[derive(Debug, PartialEq, Eq)]
pub struct Leftover {
    pub device: Option<String>,
    pub refresh_token: bool,
}

/// What the vault has under a [`Key`].
pub enum Held {
    Nothing,
    Session(Box<Session>),
    /// An entry that can never be read: the vault's key is lost or no key
    /// ([`KEY_UNUSABLE`]), or the entry itself is damaged. It can only be
    /// removed.
    Lost(CliError),
}

/// The sessions, one per profile.
pub struct SessionStore {
    vault: Vault,
    /// Held around every write and removal of a session.
    pub lock: RefreshLock,
}

impl SessionStore {
    /// The store every command uses: the vault of `piekstra.salve`, or with
    /// [`KEYCHAIN_SERVICE_ENV`] a test's ([`hermetic`]).
    pub fn open() -> Result<SessionStore, CliError> {
        let vault = match service_override(service_env().as_deref()) {
            None => Vault::for_binary(BIN)?,
            Some(service) => Vault::new(CredentialStore::new(service), test_vault_dir()?),
        };
        let lock = match hermetic() {
            false => RefreshLock::for_binary(BIN)?,
            true => lock_beside(&vault),
        };
        Ok(SessionStore { vault, lock })
    }

    /// A store over `vault`: the tests' in-memory one.
    pub fn with_vault(vault: Vault) -> SessionStore {
        let lock = lock_beside(&vault);
        SessionStore { vault, lock }
    }

    /// The vault: `auth key` reads its key.
    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Read the vault's key, if the vault has any entry, whoever's: nothing can
    /// be stored without it. So a keychain that refuses or does not answer, or a
    /// lost key, stops a sign-in before it starts. With nothing stored it reads
    /// nothing.
    pub fn check_key(&self) -> Result<(), CliError> {
        self.vault.names().map(drop).map_err(lost_key)
    }

    /// What is stored under `key`. An entry that can never be read is
    /// [`Held::Lost`], which names the command that removes it and quotes
    /// nothing of it. A keychain that refused, did not answer or is out of
    /// reach is an error: the entry is fine, and the same command works later.
    pub fn held(&self, key: &Key) -> Result<Held, CliError> {
        let profile = key.profile.name();
        let raw = match self.vault.get(&key.to_string()) {
            Ok(Some(raw)) => raw,
            Ok(None) => return Ok(Held::Nothing),
            // Told apart by these two, never by `CredentialUnreadable`: a
            // dialog that nobody answered has that reason too.
            Err(e) if e.remedy() == Some(vault::REMEDY_DELETE_ENTRY) || e.reason() == Some(KEY_UNUSABLE) => {
                return Ok(Held::Lost(remedied(e, profile)))
            }
            Err(e) => return Err(e),
        };
        let read = serde_json::from_str::<Entry>(raw.expose()).ok();
        Ok(match read.and_then(Session::from_entry) {
            Some(session) => Held::Session(Box::new(session)),
            None => Held::Lost(unreadable(profile)),
        })
    }

    /// [`held`](Self::held), with a lost entry as an error.
    pub fn get(&self, key: &Key) -> Result<Option<Session>, CliError> {
        match self.held(key)? {
            Held::Nothing => Ok(None),
            Held::Session(session) => Ok(Some(*session)),
            Held::Lost(e) => Err(e),
        }
    }

    /// The session, for a command that reads Salve: none stored is exit 3,
    /// with the sign-in that stores one.
    pub fn load(&self, key: &Key) -> Result<Session, CliError> {
        self.get(key)?.ok_or_else(|| not_signed_in(key.profile.name()))
    }

    pub fn put(&self, key: &Key, session: &Session) -> Result<(), CliError> {
        self.vault
            .put_json(&key.to_string(), &session.entry())
            .map_err(|e| remedied(e, key.profile.name()))
    }

    /// Whether a session is stored under `key`. Reads no keychain item.
    pub fn contains(&self, key: &Key) -> Result<bool, CliError> {
        self.vault.contains(&key.to_string())
    }

    /// Whether there was a session to remove. By name, not by listing the
    /// vault (`Vault::remove_owned`), so it needs no key.
    pub fn delete(&self, key: &Key) -> Result<bool, CliError> {
        Ok(self.vault.remove_entries(key.profile.storage(), &[&key.entry()])? > 0)
    }

    /// Everything kept for a profile: the sign-in waiting on its code, then
    /// the session under `key`. Whether there was a session.
    pub fn forget(&self, profile: &StoredProfile, key: Option<&Key>) -> Result<bool, CliError> {
        self.slot(profile.storage()).clear()?;
        key.map_or(Ok(false), |key| self.delete(key))
    }

    /// The vault's part of `profiles leftovers`. [`PENDING`] is in the
    /// host's `reserved_names`.
    pub fn leftovers(&self, args: &LeftoversArgs, found: &mut Leftovers) -> Result<(), CliError> {
        vault_leftovers(&self.vault, args, &[], found).map_err(lost_key)
    }

    /// The sessions under a storage name that no profile has, to end at
    /// Salve; `None` for one that does not read.
    pub fn left_under(&self, storage: &StorageName) -> Result<Vec<Option<Session>>, CliError> {
        let names = self.vault.names().map_err(lost_key)?;
        let prefix = storage.entry("");
        let read = |name: &String| match self.vault.get(name) {
            Ok(raw) => Ok(raw.and_then(|raw| Session::from_entry(serde_json::from_str(raw.expose()).ok()?))),
            Err(e) if e.remedy() == Some(vault::REMEDY_DELETE_ENTRY) => Ok(None),
            Err(e) => Err(e),
        };
        names.iter().filter(|n| n.starts_with(&prefix)).map(read).collect()
    }

    /// Delete the entries counted in `left`, which no profile has, and what
    /// waits on a code under its name.
    pub fn remove_leftover(&self, left: &LeftBehind) -> Result<(), CliError> {
        self.lock.forget(|| {
            self.slot(&left.storage_name).clear()?;
            remove_vault_leftover(&self.vault, left).map(drop)
        })
    }

    /// Remove every session and the vault's key, for every `--config`
    /// (`auth reset`).
    /// How many entries were removed. Through the lock, as every removal is,
    /// so a renewal or a sign-in that is finishing cannot put its session
    /// back.
    pub fn clear(&self) -> Result<usize, CliError> {
        self.lock.forget(|| self.vault.clear())
    }

    /// Where a profile's sign-in waits for its texted code.
    pub fn slot<'a>(&'a self, storage: &StorageName) -> VaultSlot<'a> {
        VaultSlot {
            vault: &self.vault,
            name: format!("{PENDING}/{storage}"),
        }
    }
}

/// A sign-in waiting on its code, as a vault entry: no keychain item of its
/// own, so parking it asks for nothing more than the vault's key.
pub struct VaultSlot<'a> {
    vault: &'a Vault,
    name: String,
}

impl ParkingSlot for VaultSlot<'_> {
    fn load(&self) -> Result<Option<ParkedLogin>, CliError> {
        match self.vault.get(&self.name) {
            Ok(None) => Ok(None),
            Ok(Some(raw)) => Ok(serde_json::from_str(raw.expose()).ok()),
            // Only a damaged one is no sign-in waiting. A keychain that refused
            // or did not answer is an error: it waits still, and the same
            // command finishes it.
            Err(e) if e.remedy() == Some(vault::REMEDY_DELETE_ENTRY) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn save(&self, parked: &ParkedLogin) -> Result<(), CliError> {
        self.vault.put_json(&self.name, parked)
    }

    fn clear(&self) -> Result<(), CliError> {
        self.vault.delete(&self.name).map(|_| ())
    }
}

/// A profile with no session: exit 3, naming the sign-in.
pub fn not_signed_in(profile: &ProfileName) -> CliError {
    CliError::Auth(format!("no Salve sign-in is stored for profile `{profile}`"))
        .because(Reason::NoCredential)
        .with_remedy(format!(
            "{BIN} auth login --profile {profile} --op-item op://VAULT/ITEM (or --stdin, or --browser)"
        ))
}

/// The vault's errors with salve's own commands as their remedies.
fn remedied(e: CliError, profile: &ProfileName) -> CliError {
    match e.remedy() {
        Some(vault::REMEDY_DELETE_ENTRY) => e
            .with_remedy(format!("{BIN} auth logout --profile {profile}, then sign in again"))
            .because(Reason::CredentialUnreadable),
        _ => lost_key(e),
    }
}

/// The error of a lost key, naming salve's own way out.
pub fn lost_key(e: CliError) -> CliError {
    match e.remedy() {
        Some(vault::REMEDY_CLEAR) => e.with_remedy(format!(
            "{BIN} auth reset removes every sign-in and the key, for every --config; then sign in again"
        )),
        _ => e,
    }
}

fn unreadable(profile: &ProfileName) -> CliError {
    CliError::Keychain(format!(
        "the sign-in stored for profile `{profile}` is not the shape this salve writes"
    ))
    .because(Reason::CredentialUnreadable)
    .with_remedy(format!("{BIN} auth logout --profile {profile}, then sign in again"))
}

/// Whether [`KEYCHAIN_SERVICE_ENV`] points the store elsewhere: a test or
/// the smoke run, under which nothing reads or removes the owner's kept
/// browser profiles.
pub fn hermetic() -> bool {
    service_override(service_env().as_deref()).is_some()
}

/// A test's vault: under `$XDG_CONFIG_HOME/salve`, which must be set, so a
/// test never opens the owner's `~/.config/salve/vault`.
fn test_vault_dir() -> Result<PathBuf, CliError> {
    match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(base) => Ok(PathBuf::from(base).join(BIN).join("vault")),
        None => Err(CliError::Usage(format!(
            "{KEYCHAIN_SERVICE_ENV} is for tests and goes with XDG_CONFIG_HOME, so a test's vault is never the \
             owner's"
        ))),
    }
}

/// The variable's value. One that is not UTF-8 still counts as set, so it
/// never falls back to the real service.
fn service_env() -> Option<String> {
    std::env::var_os(KEYCHAIN_SERVICE_ENV).map(|v| v.to_string_lossy().into_owned())
}

/// A blank value names no service.
fn service_override(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// A test's lock, beside its vault.
fn lock_beside(vault: &Vault) -> RefreshLock {
    RefreshLock::at(vault.dir().join("../token-refresh.lock"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pk_cli_auth::otp::check_slot_contract;
    use pk_cli_auth::vault::MemoryKeys;
    use std::sync::Arc;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("salve-session-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("vault")
    }

    fn stored(profile: &str) -> StoredProfile {
        let profiles: pk_cli_config::profile::Profiles =
            serde_json::from_str(&format!(r#"{{"{profile}":{{}}}}"#)).unwrap();
        profiles.stored(&ProfileName::parse(profile).unwrap()).unwrap()
    }

    fn key(profile: &str) -> Key {
        Key {
            profile: stored(profile),
            org: "clinic-0001".into(),
            patient: profile.into(),
        }
    }

    /// A token-shaped dummy with these claims.
    fn token(claims: &Value) -> String {
        let b = |v: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
        format!(
            "{}.{}.dummy",
            b(b"{\"alg\":\"none\"}"),
            b(claims.to_string().as_bytes())
        )
    }

    fn dummy() -> Session {
        Session {
            id_token: Secret::new(token(
                &serde_json::json!({ "custom:clinictoken": "dummy-clinic-token", "exp": 2000 }),
            )),
            access_token: Secret::new("dummy-access"),
            refresh_token: Secret::new("dummy-refresh"),
            expires_at: 2000,
            patient_id: "1001".into(),
            full_name: Some("Jane Example".into()),
            first_name: Some("Jane".into()),
            last_name: Some("Example".into()),
            birth_date: Some("1990-01-02".into()),
            clinic_id: "clinic-0001".into(),
            clinic_name: Some("Example Fertility".into()),
            stub: None,
            signed_in_at: "2026-01-02T03:04:05Z".into(),
        }
    }

    #[test]
    fn the_device_is_the_access_tokens_device_key() {
        let mut s = dummy();
        assert_eq!(s.device_key(), None, "an opaque access token names none");
        s.access_token = Secret::new(token(&serde_json::json!({ "device_key": "eu-west-2_dummy-device" })));
        assert_eq!(s.device_key().as_deref(), Some("eu-west-2_dummy-device"));
        s.access_token = Secret::new(token(&serde_json::json!({ "token_use": "access" })));
        assert_eq!(s.device_key(), None);
    }

    #[test]
    fn a_replaced_sign_in_ends_only_what_the_new_one_does_not_share() {
        let with = |device: &str, refresh: &str| {
            let mut s = dummy();
            s.access_token = Secret::new(token(&serde_json::json!({ "device_key": device })));
            s.refresh_token = Secret::new(refresh);
            s
        };
        let old = with("eu-west-2_dummy-a", "dummy-refresh-1");
        assert_eq!(
            old.not_carried_by(&with("eu-west-2_dummy-b", "dummy-refresh-2")),
            Leftover {
                device: Some("eu-west-2_dummy-a".into()),
                refresh_token: true
            },
            "a new device and sign-in: all of the old one ends"
        );
        assert_eq!(
            old.not_carried_by(&with("eu-west-2_dummy-a", "dummy-refresh-2")),
            Leftover {
                device: None,
                refresh_token: true
            },
            "the same remembered device stays"
        );
        assert_eq!(
            old.not_carried_by(&with("eu-west-2_dummy-a", "dummy-refresh-1")),
            Leftover {
                device: None,
                refresh_token: false
            },
            "the same sign-in handed back: nothing ends"
        );
        assert_eq!(
            old.not_carried_by(&dummy()).device.as_deref(),
            Some("eu-west-2_dummy-a")
        );
        assert_eq!(
            old.whole(),
            Leftover {
                device: Some("eu-west-2_dummy-a".into()),
                refresh_token: true
            }
        );
    }

    #[test]
    fn a_failed_sign_in_ends_none_of_the_stored_one() {
        let mut kept = dummy();
        kept.access_token = Secret::new(token(&serde_json::json!({ "device_key": "eu-west-2_dummy-a" })));
        let same = Secret::new("dummy-refresh");
        let other = Secret::new("dummy-refresh-2");
        assert_eq!(
            kept.not_shared_with(Some(&same), None),
            Leftover {
                device: None,
                refresh_token: false
            },
            "a browser sign-in that handed back the stored tokens"
        );
        assert_eq!(
            kept.not_shared_with(Some(&other), Some("eu-west-2_dummy-a")),
            Leftover {
                device: None,
                refresh_token: true
            },
            "the stored entry's device stays"
        );
        assert_eq!(
            kept.not_shared_with(Some(&other), Some("eu-west-2_dummy-b")),
            Leftover {
                device: Some("eu-west-2_dummy-b".into()),
                refresh_token: true
            },
            "a sign-in of its own ends whole"
        );
        assert_eq!(
            kept.not_shared_with(None, None),
            Leftover {
                device: None,
                refresh_token: false
            }
        );
    }

    #[test]
    fn a_blank_service_names_none() {
        assert_eq!(service_override(None), None);
        assert_eq!(service_override(Some("  ")), None);
        assert_eq!(
            service_override(Some("piekstra.salve.hermetic-tests")),
            Some("piekstra.salve.hermetic-tests")
        );
    }

    #[test]
    fn the_clinic_token_and_expiry_come_from_the_id_token() {
        let s = dummy();
        assert_eq!(s.clinic_token().as_deref(), Some("dummy-clinic-token"));
        assert!(s.lapsing(1900));
        assert!(!s.lapsing(1000));
        let t = Tokens {
            id_token: Secret::new(token(&serde_json::json!({ "exp": 5000 }))),
            access_token: Secret::new("a"),
            refresh_token: None,
            expires_in: 3600,
            new_device: None,
        };
        assert_eq!(expiry(&t, 100), 5000);
        let opaque = Tokens {
            id_token: Secret::new("not-a-token"),
            access_token: Secret::new("a"),
            refresh_token: None,
            expires_in: 3600,
            new_device: None,
        };
        assert_eq!(expiry(&opaque, 100), 3700);
        let mut s = dummy();
        s.renewed(t, 100);
        assert_eq!(s.expires_at, 5000);
        assert_eq!(
            s.refresh_token.expose(),
            "dummy-refresh",
            "a renewal keeps the refresh token"
        );
    }

    #[test]
    fn each_profile_has_its_own_entry() {
        let dir = temp_dir("entries");
        let keys = Arc::new(MemoryKeys::new());
        let store = SessionStore::with_vault(Vault::new(keys.clone(), &dir));
        assert!(store.get(&key("adult1")).unwrap().is_none());
        assert_eq!(keys.reads(), 0, "nothing stored, nothing read");
        assert_eq!(key("adult1").to_string(), "adult1/clinic-0001/adult1");

        store.put(&key("adult1"), &dummy()).unwrap();
        let read = store.get(&key("adult1")).unwrap().unwrap();
        assert_eq!(read.refresh_token.expose(), "dummy-refresh");
        assert_eq!(read.patient_id, "1001");
        assert_eq!(read.birth_date.as_deref(), Some("1990-01-02"));
        assert!(store.get(&key("adult2")).unwrap().is_none());
        for file in std::fs::read_dir(&dir).unwrap() {
            let bytes = std::fs::read(file.unwrap().path()).unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains("dummy-refresh"));
        }
        assert!(store.delete(&key("adult1")).unwrap());
        assert!(!store.delete(&key("adult1")).unwrap());
        assert!(store.load(&key("adult1")).err().unwrap().is_auth());
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_parked_sign_in_keeps_to_its_slot() {
        let dir = temp_dir("slot");
        let store = SessionStore::with_vault(Vault::new(MemoryKeys::new(), &dir));
        let p = stored("adult1").storage().clone();
        check_slot_contract(&store.slot(&p));
        store.put(&key("adult1"), &dummy()).unwrap();
        let slot = store.slot(&p);
        slot.save(&ParkedLogin::new("dummy-parked", 1)).unwrap();
        slot.clear().unwrap();
        assert!(
            store.get(&key("adult1")).unwrap().is_some(),
            "clearing the slot spares the session"
        );
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_unreadable_entry_is_named_not_quoted() {
        let dir = temp_dir("unreadable");
        let vault = Vault::new(MemoryKeys::new(), &dir);
        vault
            .put("adult1/clinic-0001/adult1", &Secret::new(r#"{"token":"dummy_secret"}"#))
            .unwrap();
        let store = SessionStore::with_vault(vault);
        let e = store.get(&key("adult1")).err().unwrap();
        assert_eq!(e.reason(), Some(Reason::CredentialUnreadable));
        assert!(!e.to_string().contains("dummy"), "{e}");
        assert!(e.remedy().unwrap().contains("auth logout --profile adult1"), "{e}");
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    /// A renewal stores its session while `auth reset` runs: the reset waits
    /// for it and removes that one too.
    #[test]
    fn a_reset_during_a_write_back_leaves_no_session() {
        let dir = temp_dir("reset");
        let keys = Arc::new(MemoryKeys::new());
        let open = || SessionStore::with_vault(Vault::new(keys.clone(), &dir));
        let renewing = open();
        renewing.put(&key("adult1"), &dummy()).unwrap();
        std::thread::scope(|s| {
            let reset = renewing
                .lock
                .hold(|| {
                    let reset = s.spawn(|| open().clear());
                    // The reset's first removal, which does not wait.
                    let started = std::time::Instant::now();
                    while renewing.contains(&key("adult1"))? {
                        assert!(started.elapsed().as_secs() < 10, "the reset removed nothing");
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    renewing.put(&key("adult1"), &dummy())?;
                    Ok(reset)
                })
                .unwrap();
            reset.join().unwrap().unwrap();
        });
        assert!(!renewing.contains(&key("adult1")).unwrap());
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }
}
