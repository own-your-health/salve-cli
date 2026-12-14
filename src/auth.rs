//! `auth login`, `auth status`, `auth logout`, `auth reset`, and what
//! `profiles remove` removes: a Salve sign-in per profile, kept through
//! [`SessionStore`].
//!
//! The sign-in proves the password to Cognito (SRP; it is never sent),
//! then Salve texts a code. At a terminal salve asks for it; otherwise the
//! waiting sign-in is parked in the vault and `auth login --code -`, the
//! code on stdin, finishes it, within about 3 minutes. What is kept is Cognito's tokens:
//! the refresh token renews the others without a password or a code until
//! it lapses or is revoked.
//!
//! A `--browser` sign-in runs Chrome in the profile's own kept browser
//! profile, where the person signs in and types the code on Salve's own
//! page, and reads the tokens that page keeps. In a hermetic run
//! ([`Env::hermetic`]), nothing touches the real browser profiles.

use pk_cli_auth::otp::{CodeSent, OtpCode, OtpLogin, OtpTransport, ParkingSlot};
use pk_cli_auth::profile::{browser_signin, remove_with_browser, store_signin};
use pk_cli_auth::vault::KEY_UNUSABLE;
use pk_cli_auth::{AuthLogin, AuthMethod, AuthStatus};
use pk_cli_browser::{BrowserError, Capture, HostRule, Launch};
use pk_cli_config::profile::command::DropEntry;
use pk_cli_config::profile::leftovers::{Leftover as LeftBehind, Leftovers, LeftoversArgs};
use pk_cli_config::profile::{Profiles, StorageName, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::{output, CliError, Reason};
use pk_cli_secrets::{OnePassword, OpRef, Secret};
use serde_json::{json, Value};
use std::cell::{Cell, OnceCell, RefCell};

use crate::app::{configured, Config, Env};
use crate::cli::{LoginCmd, BIN};
use crate::cognito::{Cognito, Step, Tokens};
use crate::endpoints::{Endpoints, CLIENT_ID};
use crate::live::Live;
use crate::model::{self, MeOnly, PatientAndClinic};
use crate::pull::Reader;
use crate::queries;
use crate::salve::{self, Api};
use crate::session::{self, Held, Key, Leftover, Session, SessionStore, KEYCHAIN_SERVICE_ENV};

/// Cognito keeps a sign-in waiting on its code about this long.
pub const CODE_WINDOW_SECS: u64 = 180;

/// What a profile's config says about its login.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct LoginSettings {
    /// Salve's id for the clinic the account reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clinic_id: Option<String>,
    /// The clinic's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clinic: Option<String>,
    /// The household's label for the patient.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl LoginSettings {
    /// The vault entry of the profile's sign-in, once it has signed in.
    /// A sign-in saves its label; settings without one are read as an entry
    /// under the name the profile was added with, which a rename keeps.
    pub fn key(&self, profile: &StoredProfile) -> Option<Key> {
        Some(Key {
            profile: profile.clone(),
            org: org_segment(self.clinic_id.as_deref()?),
            patient: self.label.clone().unwrap_or_else(|| profile.storage().to_string()),
        })
    }
}

/// A clinic id as one segment of a vault entry's name.
fn org_segment(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// A label names a person in this household (`adult1`), never read from a
/// record: short, printable, no spaces.
pub fn check_label(label: &str) -> Result<(), CliError> {
    let ok =
        !label.is_empty() && label.len() <= 40 && label.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    if ok {
        Ok(())
    } else {
        Err(CliError::Usage(
            "a label is up to 40 letters, digits, `-`, `_` or `.` (`adult1`, `child1`)".into(),
        ))
    }
}

enum Source<'a> {
    Piped,
    OpItem(&'a str),
    Browser,
    /// `--code`: finish the parked sign-in.
    Code(OtpCode),
}

/// What Salve issued to a sign-in that is not stored yet, to end there
/// should it not be.
struct Issued {
    access: Secret,
    refresh: Option<Secret>,
    /// The device Salve confirmed.
    device: Option<String>,
}

/// What storing a sign-in did.
struct Kept {
    session: Session,
    /// The sign-in it replaced, as it was when it was replaced.
    replaced: Option<Session>,
    /// Whether the entry the profile had under another clinic went.
    old_entry: Result<(), CliError>,
}

/// The texted code's half of the sign-in, for the shared one-time-code
/// flow: the waiting sign-in is Cognito's session handle and user id.
struct SmsTransport<'a> {
    cognito: &'a Cognito,
    endpoints: &'a Endpoints,
    waiting: Option<(Secret, String, Option<String>)>,
}

impl OtpTransport for SmsTransport<'_> {
    type Session = Tokens;

    fn request_code(&self) -> Result<CodeSent, CliError> {
        let (session, user_id, sent_to) = self
            .waiting
            .as_ref()
            .ok_or_else(|| CliError::Other("no sign-in is waiting on a code".into()))?;
        let mut sent = CodeSent::new(
            json!({ "session": session.expose(), "user_id": user_id, "stub": self.endpoints.stub }).to_string(),
        );
        sent.channel = Some("sms".into());
        sent.sent_to_hint = Some(sent_to.clone().unwrap_or_else(|| "the account's phone".into()));
        Ok(sent)
    }

    fn redeem(&self, in_flight: &str, code: &OtpCode) -> Result<Tokens, CliError> {
        let v: Value = serde_json::from_str(in_flight)
            .map_err(|_| CliError::Auth("the waiting sign-in is not one this salve parked".into()))?;
        if v["stub"].as_str() != self.endpoints.stub.as_deref() {
            return Err(CliError::Usage(
                "the waiting sign-in was started against other endpoints; start it again".into(),
            ));
        }
        let session = v["session"]
            .as_str()
            .ok_or_else(|| CliError::Auth("the waiting sign-in has no session".into()))?;
        let user_id = v["user_id"].as_str().unwrap_or_default();
        self.cognito.sms_code(&Secret::new(session), user_id, code.expose())
    }
}

/// `auth login`: sign in, then store the session and the profile's settings
/// together under the refresh lock, unless the profile was removed
/// meanwhile. A sign-in that is not stored is ended at Salve.
#[allow(clippy::too_many_arguments)]
pub fn login(
    cmd: &LoginCmd,
    signed_in: &StoredProfile,
    stored: &LoginSettings,
    config: &ConfigStore,
    env: &Env,
    interactive: bool,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    let profile = signed_in.name();
    // Flags first: a refused combination reaches neither the keychain, nor
    // 1Password, nor Salve.
    let code = cmd.code.resolve()?;
    let piped = cmd.source.stdin || cmd.source.from_env.is_some();
    let source = match (code, piped, cmd.op_item.as_deref(), cmd.browser.browser) {
        (Some(code), false, None, false) => Source::Code(code),
        (Some(_), ..) => {
            return Err(CliError::Usage(
                "--code finishes a waiting sign-in on its own; it takes no other sign-in source".into(),
            ))
        }
        (None, true, None, false) => Source::Piped,
        (None, false, Some(item), false) => Source::OpItem(item),
        (None, false, None, true) => Source::Browser,
        (None, false, None, false) => {
            return Err(CliError::Usage(format!(
                "pass where the sign-in comes from: --stdin (the email, then the password, one per line), \
                 --from-env <VAR> (the same two lines), --op-item op://VAULT/ITEM (1Password), or --browser \
                 (Salve's own page); `{BIN} auth login --help`"
            )))
        }
        _ => {
            return Err(CliError::Usage(
                "pass one of --stdin, --from-env, --op-item and --browser".into(),
            ))
        }
    };
    if cmd.source.stdin && cmd.source.from_env.is_some() {
        return Err(CliError::Usage("pass one of --stdin and --from-env".into()));
    }
    let op_refs = match source {
        Source::OpItem(item) => Some(op_refs(item)?),
        _ => None,
    };
    if let Some(label) = &cmd.label {
        check_label(label)?;
    }
    let label = cmd
        .label
        .clone()
        .or_else(|| stored.label.clone())
        .unwrap_or_else(|| profile.to_string());
    check_label(&label)?;
    let endpoints = env.endpoints()?;

    let store = (env.sessions)()?;
    let kept_as = stored.key(signed_in);
    one_label(&store, stored, signed_in, &label)?;
    // Without the key nothing can be stored, for a profile that has no sign-in
    // yet either.
    store.check_key()?;
    // Before anything is read or sent, so no sign-in is spent on one that
    // would not be stored. A `--code` finishes a sign-in that already
    // passed this check.
    if !matches!(source, Source::Code(_)) {
        if let Some(key) = &kept_as {
            let previous = match store.held(key)? {
                Held::Nothing => None,
                Held::Session(session) => Some(session),
                Held::Lost(_) => None,
            };
            if previous.is_some() && !cmd.overwrite {
                return Err(CliError::Usage(format!(
                    "a Salve sign-in is already stored for profile `{profile}`; pass --overwrite to sign in again \
                     (`{BIN} auth status --check --profile {profile}` says whether Salve still takes it)"
                )));
            }
        }
    }
    // Piped lines are read and checked before anything is sent.
    let piped_pair = match source {
        Source::Piped => Some(two_lines(&cmd.source.read(None)?)?),
        _ => None,
    };
    let cognito = Cognito::new(&endpoints)?;
    let slot = store.slot(signed_in.storage());
    let finish_code = |waiting: Option<(Secret, String, Option<String>)>,
                       code: Option<&OtpCode>|
     -> Result<Tokens, CliError> {
        let transport = SmsTransport {
            cognito: &cognito,
            endpoints: &endpoints,
            waiting,
        };
        OtpLogin::new(BIN, &transport, &slot)
                .interactive(interactive)
                .quiet(quiet)
                .max_age_secs(CODE_WINDOW_SECS)
                .login(code)
                .map_err(|e| {
                    let Some(parked) = slot.load().ok().flatten().filter(|_| e.is_auth()) else {
                        return e;
                    };
                    // The shared flow's message names the command without the
                    // profile; say it once, with it.
                    let error = if e.message().starts_with("a verification code was sent") {
                        // Nothing was refused, so it carries no reason.
                        CliError::Auth(format!(
                            "Salve texted a code to {}",
                            parked.sent_to_hint.as_deref().unwrap_or("the account's phone")
                        ))
                    } else {
                        CliError::Auth(without_retry(e.message()).to_string())
                            .because(e.reason().unwrap_or(Reason::CredentialRefused))
                    };
                    error
                        .with_remedy(format!(
                            "printf '%s' <CODE> | {BIN} auth login --profile {profile} --code -, within about 3 minutes of the text"
                        ))
                })
    };
    let now = crate::live::unix_now();
    let issued: OnceCell<Issued> = OnceCell::new();
    let device_confirmed: Cell<Option<bool>> = Cell::new(None);
    // Salve issued `tokens`: confirm the sign-in's device, since Salve's pool
    // tracks devices and renews only for a confirmed one, then read the
    // account.
    let accept = |tokens: Tokens| -> Result<Session, CliError> {
        device_confirmed.set(tokens.new_device.as_ref().map(|device| {
            let done = cognito.confirm_device(&tokens.access_token, device);
            if let Err(e) = &done {
                eprintln!(
                    "warning: Salve did not confirm this sign-in's device ({}); the sign-in works for an hour, and its renewal will then be refused",
                    e.message()
                );
            }
            done.is_ok()
        }));
        let confirmed = tokens
            .new_device
            .as_ref()
            .filter(|_| device_confirmed.get() == Some(true));
        issued.get_or_init(|| Issued {
            access: Secret::new(tokens.access_token.expose()),
            refresh: tokens.refresh_token.as_ref().map(|r| Secret::new(r.expose())),
            device: confirmed.map(|d| d.key.clone()),
        });
        read_account(&endpoints, tokens, now, quiet)
    };
    let load = || configured(config);
    let keep = |session: Session| keep(session, signed_in, &label, config, &store);
    let done = match source {
        Source::Browser => browser_signin(
            &store.lock,
            load,
            signed_in,
            || {
                accept(browser_tokens(
                    signed_in,
                    &endpoints,
                    cmd.browser.fresh_profile,
                    env.hermetic,
                    quiet,
                )?)
            },
            |_, session| keep(session),
            |storage| forget_browser(env, storage),
        ),
        Source::Code(_) | Source::Piped | Source::OpItem(_) => (|| {
            // The password or the code is spent only once the lock is known
            // to work.
            store.lock.before_signin()?;
            let tokens = match source {
                Source::Code(code) => finish_code(None, Some(&code))?,
                _ => {
                    let (email, password) = match piped_pair {
                        Some(pair) => pair,
                        None => {
                            let (user_ref, password_ref) = op_refs.expect("parsed above");
                            let op = OnePassword::new();
                            (op.read(&user_ref)?, op.read(&password_ref)?)
                        }
                    };
                    match cognito.sign_in(&email, &password, now)? {
                        Step::Done(t) => t,
                        Step::SmsCode {
                            session,
                            user_id,
                            sent_to,
                        } => finish_code(Some((session, user_id, sent_to)), None)?,
                    }
                }
            };
            let session = accept(tokens)?;
            store_signin(&store.lock, load, signed_in, |_| keep(session))
        })(),
    };
    let kept = match done {
        Ok(kept) => kept,
        Err(e) => {
            if let Some(new) = issued.get() {
                match stored_now(signed_in, config, &store) {
                    Ok(kept) => end_unstored(&cognito, new, kept.as_ref()),
                    // Which of its tokens the stored sign-in shares is unknown.
                    Err(why) => eprintln!(
                        "warning: Salve may still hold this sign-in, which salve did not store: {}",
                        why.message()
                    ),
                }
            }
            return Err(e);
        }
    };
    // The sign-in this one replaces ends at Salve, its device first.
    if let Some(old) = &kept.replaced {
        end_at_salve(old, old.not_carried_by(&kept.session), "the replaced sign-in");
    }
    kept.old_entry?;
    if !quiet {
        eprintln!(
            "Salve sign-in stored for profile `{profile}` ({})",
            kept.session.clinic_name.as_deref().unwrap_or("its clinic")
        );
    }
    if json {
        output::json(&login_json(device_confirmed.get()));
    }
    Ok(())
}

/// Store a sign-in, with the refresh lock held. The settings go first: they
/// name its entry, so whatever is stored can be found and removed without the
/// vault's key. If the session then does not store, they are put back.
fn keep(
    session: Session,
    signed_in: &StoredProfile,
    label: &str,
    config: &ConfigStore,
    store: &SessionStore,
) -> Result<Kept, CliError> {
    let settings = LoginSettings {
        clinic_id: Some(session.clinic_id.clone()),
        clinic: session.clinic_name.clone(),
        label: Some(label.to_string()),
    };
    let key = settings.key(signed_in).expect("a clinic id is set");
    let set = |to: &LoginSettings| {
        config.update(|cfg: &mut Config| {
            let name = cfg.profiles.holder(signed_in)?;
            let before: LoginSettings = cfg.profiles.settings(&name)?;
            one_label(store, &before, signed_in, to.label.as_deref().unwrap_or_default())?;
            cfg.profiles.set_settings(&name, to)?;
            Ok(before)
        })
    };
    // Read first: a keychain that refuses stops here, with nothing changed.
    let held = stored_now(signed_in, config, store)?;
    let before = set(&settings)?;
    let old_key = before.key(signed_in);
    let replaced = held;
    if let Err(failed) = store.put(&key, &session) {
        return Err(match set(&before) {
            Ok(_) => failed,
            Err(e) => failed.with_note(format_args!("the profile's clinic was not put back: {}", e.message())),
        });
    }
    // The account now reads another clinic: the old entry goes.
    let old_entry = match old_key.filter(|k| *k != key) {
        Some(old) => store.delete(&old).map(drop).map_err(|e| {
            e.with_note(
                "the sign-in is stored; the one for the clinic read before is still in the vault. `profiles remove`, then `profiles leftovers --remove` of its storage name, deletes it",
            )
        }),
        None => Ok(()),
    };
    Ok(Kept {
        session,
        replaced,
        old_entry,
    })
}

/// Refuses a sign-in under `label` when `now`, the profile's settings, name
/// another label that has a sign-in stored.
fn one_label(store: &SessionStore, now: &LoginSettings, profile: &StoredProfile, label: &str) -> Result<(), CliError> {
    let name = profile.name();
    match now.key(profile).filter(|kept| kept.patient != label) {
        Some(kept) if store.contains(&kept)? => Err(CliError::Usage(format!(
            "profile `{name}` keeps its sign-in as `{}`; `{BIN} auth logout --profile {name}` first to change the \
             label",
            kept.patient
        ))),
        _ => Ok(()),
    }
}

/// The session the profile has now: `None` for one that is not there, whose
/// profile is gone, or that nothing can read again
/// ([`Held::Lost`]). A keychain that refused or did not answer
/// is an error.
fn stored_now(
    profile: &StoredProfile,
    config: &ConfigStore,
    store: &SessionStore,
) -> Result<Option<Session>, CliError> {
    let profiles = configured(config)?;
    let Ok(name) = profiles.holder(profile) else {
        return Ok(None);
    };
    let Some(key) = profiles.settings::<LoginSettings>(&name)?.key(profile) else {
        return Ok(None);
    };
    Ok(match store.held(&key)? {
        Held::Session(session) => Some(*session),
        Held::Nothing | Held::Lost(_) => None,
    })
}

/// Ends a sign-in salve did not store at Salve: the device it confirmed, then
/// the sign-in, less what `kept` shares: a `--browser` sign-in can hand back
/// the stored entry's own tokens or device. A failure is a warning.
fn end_unstored(cognito: &Cognito, new: &Issued, kept: Option<&Session>) {
    let ends = match kept {
        Some(kept) => kept.not_shared_with(new.refresh.as_ref(), new.device.as_deref()),
        None => Leftover {
            device: new.device.clone(),
            refresh_token: new.refresh.is_some(),
        },
    };
    if let Some(d) = &ends.device {
        if let Err(e) = cognito.forget_device(&new.access, d) {
            eprintln!(
                "warning: Salve still lists the device of a sign-in salve did not store: {}",
                e.message()
            );
        }
    }
    if let Some(r) = new.refresh.as_ref().filter(|_| ends.refresh_token) {
        if let Err(e) = cognito.revoke(r) {
            eprintln!(
                "warning: Salve still holds a sign-in salve did not store: {}",
                e.message()
            );
        }
    }
}

/// What ending a stored sign-in at Salve did; `None` for what was not asked.
#[derive(Default)]
struct Ended {
    device_forgotten: Option<bool>,
    revoked: Option<bool>,
}

/// Ends `ends` of a stored sign-in at Salve: its device first, since
/// forgetting it takes a live access token, which revoking ends (a lapsed
/// one is renewed for it), then the sign-in. A failure is a warning naming
/// `what`.
fn end_at_salve(s: &Session, ends: Leftover, what: &str) -> Ended {
    let mut ended = Ended::default();
    if ends.device.is_none() && !ends.refresh_token {
        return ended;
    }
    let cognito = Endpoints::of_session(s.stub.as_deref()).and_then(|ep| Cognito::new(&ep));
    if let (Ok(c), Some(device)) = (&cognito, ends.device) {
        let access = if s.lapsing(crate::live::unix_now()) {
            c.refresh(&s.refresh_token, Some(&device)).map(|t| t.access_token)
        } else {
            Ok(Secret::new(s.access_token.expose()))
        };
        let done = access.and_then(|a| c.forget_device(&a, &device));
        if let Err(e) = &done {
            eprintln!("warning: Salve still lists the device of {what}: {}", e.message());
        }
        ended.device_forgotten = Some(done.is_ok());
    }
    if ends.refresh_token {
        let done = cognito.and_then(|c| c.revoke(&s.refresh_token));
        if let Err(e) = &done {
            eprintln!("warning: Salve was not told to end {what}: {}", e.message());
        }
        ended.revoked = Some(done.is_ok());
    }
    ended
}

/// `auth-login/v1`, with whether Salve confirmed the sign-in's device when
/// it named one: `false` means the sign-in lasts until its first renewal.
fn login_json(device_confirmed: Option<bool>) -> Value {
    let mut v = AuthLogin::stored(true).to_json();
    if let Some(c) = device_confirmed {
        v["device_confirmed"] = c.into();
    }
    v
}

/// How long a sign-in waits for Salve to bring the clinic's records in,
/// and how often it reads the account meanwhile. Salve's web app shows a
/// "syncing" page that reads it every 2 seconds for as long as it is open.
fn sync_wait(endpoints: &Endpoints) -> (std::time::Duration, std::time::Duration) {
    use std::time::Duration;
    if endpoints.is_stub() {
        (Duration::from_secs(2), Duration::from_millis(20))
    } else {
        (Duration::from_secs(180), Duration::from_secs(3))
    }
}

/// The patient and clinic, read again while Salve answers that it is
/// still bringing the clinic's records in.
fn patient_and_clinic(
    api: &Api,
    endpoints: &Endpoints,
    id_token: &Secret,
    clinic_token: Option<&str>,
    quiet: bool,
) -> Result<salve::Answer, CliError> {
    let (limit, every) = sync_wait(endpoints);
    let started = std::time::Instant::now();
    let mut said = false;
    loop {
        match salve::op_query(api, &queries::PATIENT_AND_CLINIC, &json!({}), id_token, clinic_token) {
            Err(e) if salve::is_awaiting_sync(&e) && started.elapsed() < limit => {
                if !said && !quiet {
                    eprintln!(
                        "Salve is bringing the clinic's records in; waiting up to {} minutes, as its app does",
                        limit.as_secs().div_ceil(60)
                    );
                }
                said = true;
                std::thread::sleep(every);
            }
            Err(e) if salve::is_awaiting_sync(&e) => {
                return Err(CliError::Auth(format!(
                    "{} after {} minutes of waiting (Salve's app shows its \"syncing\" page)",
                    e.message(),
                    limit.as_secs().div_ceil(60)
                ))
                .because(Reason::Forbidden)
                .with_remedy(format!(
                    "the clinic links the account in Salve; sign in again later (it texts a new code): {BIN} auth login --profile <NAME> ..."
                )))
            }
            other => return other,
        }
    }
}

/// What a new sign-in reads about the account: the patient and the clinic.
fn read_account(endpoints: &Endpoints, t: Tokens, now: u64, quiet: bool) -> Result<Session, CliError> {
    let refresh = t
        .refresh_token
        .as_ref()
        .map(|r| Secret::new(r.expose()))
        .ok_or_else(|| CliError::Upstream("the sign-in answered no refresh token".into()))?;
    let api = Api::new(endpoints)?;
    let claims = session::claims(t.id_token.expose()).unwrap_or(Value::Null);
    let clinic_token = claims["custom:clinictoken"].as_str().map(str::to_string);
    let a = patient_and_clinic(&api, endpoints, &t.id_token, clinic_token.as_deref(), quiet)?;
    let pc: PatientAndClinic = model::read(a.data, "the patient and clinic")?;
    let names = salve::op_query(
        &api,
        &queries::PATIENT_ID,
        &json!({}),
        &t.id_token,
        clinic_token.as_deref(),
    )
    .ok()
    .and_then(|a| model::read::<MeOnly>(a.data, "the patient").ok())
    .and_then(|m| m.me)
    .unwrap_or_default();
    let me = pc.me.unwrap_or_default();
    let clinic = pc.clinic.unwrap_or_default();
    let patient_id = me
        .patientid
        .or(names.patientid.clone())
        .ok_or_else(|| CliError::Upstream("Salve answered no patient id for the account".into()))?;
    let clinic_id = clinic
        .id
        .ok_or_else(|| CliError::Upstream("Salve answered no clinic for the account".into()))?;
    let claim = |k: &str| {
        claims[k]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    Ok(Session {
        expires_at: session::expiry(&t, now),
        id_token: t.id_token,
        access_token: t.access_token,
        refresh_token: refresh,
        patient_id,
        full_name: me.name,
        first_name: names.firstname.or_else(|| claim("given_name")),
        last_name: names.lastname.or_else(|| claim("family_name")),
        birth_date: claim("birthdate"),
        clinic_id,
        clinic_name: clinic.name,
        stub: endpoints.stub.clone(),
        signed_in_at: crate::app::now_rfc3339(),
    })
}

/// A refused code's message from the shared login flow, without the retry
/// command it ends with: the remedy says that, with the profile.
fn without_retry(message: &str) -> &str {
    message.split_once("; retry with").map_or(message, |(said, _)| said)
}

/// The two 1Password references an item names: its `username` and
/// `password` fields. The input is not echoed in an error: it may be a
/// secret pasted where its reference belongs.
fn op_refs(item: &str) -> Result<(OpRef, OpRef), CliError> {
    let item = item.trim_end_matches('/');
    let segments = item.strip_prefix("op://").map(|r| r.split('/').count());
    let bad =
        || CliError::Usage("--op-item is a 1Password item, op://VAULT/ITEM (the value given is not shown)".into());
    if segments != Some(2) {
        return Err(bad());
    }
    let field = |name: &str| format!("{item}/{name}").parse::<OpRef>().map_err(|_| bad());
    Ok((field("username")?, field("password")?))
}

/// The email and the password, one per line. The error never quotes
/// either.
fn two_lines(raw: &Secret) -> Result<(Secret, Secret), CliError> {
    let text = raw.expose();
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let user = lines.next().unwrap_or_default().trim();
    let password = lines.next().unwrap_or_default();
    let rest_blank = lines.all(|l| l.trim().is_empty());
    if user.is_empty() || password.is_empty() || !rest_blank {
        return Err(CliError::Usage(
            "the sign-in reads two lines: the email, then the password (what was read is not shown)".into(),
        ));
    }
    Ok((Secret::new(user), Secret::new(password)))
}

/// Salve's web app keeps its Cognito tokens in local storage, as Amplify
/// does: under `CognitoIdentityServiceProvider.<client>.<user>.<token>`,
/// the user named by `...LastAuthUser`.
fn storage_expression() -> String {
    format!(
        "(() => {{ const p = 'CognitoIdentityServiceProvider.{CLIENT_ID}.'; \
         const u = localStorage.getItem(p + 'LastAuthUser'); if (!u) return null; \
         const g = (k) => localStorage.getItem(p + u + '.' + k); \
         const i = g('idToken'), a = g('accessToken'), r = g('refreshToken'); \
         if (!i || !a || !r) return null; return JSON.stringify({{ i: i, a: a, r: r }}); }})()"
    )
}

/// Tokens from a Chrome window: the person signs in on Salve's own page,
/// code included, and the capture reads the tokens once the page keeps
/// them.
fn browser_tokens(
    signed_in: &StoredProfile,
    endpoints: &Endpoints,
    fresh: bool,
    hermetic: bool,
    quiet: bool,
) -> Result<Tokens, CliError> {
    let profile = signed_in.name();
    let scratch = fresh || hermetic;
    if scratch && !fresh && !quiet {
        eprintln!(
            "{KEYCHAIN_SERVICE_ENV} is set, so this sign-in uses a fresh browser profile and leaves the kept one alone"
        );
    }
    let host = endpoints
        .portal
        .split_once("://")
        .map(|(_, h)| h.split([':', '/']).next().unwrap_or(h).to_string())
        .unwrap_or_default();
    let rule = HostRule::exact(&host).map_err(CliError::from)?;
    let capture = Capture::new("Salve sign-in", rule)
        .expression(storage_expression())
        .hint("sign in on Salve's page, code included; the window closes once Salve shows your home page");
    let launch = Launch::new(BIN)
        .url(format!("{}/login", endpoints.portal))
        .profile_name(signed_in.storage())
        .fresh_profile(scratch)
        .login_hint(format!("{BIN} auth login --browser --profile {profile}"))
        .quiet(quiet);
    let captured = pk_cli_browser::capture(launch, &capture, pk_cli_browser::DEFAULT_TIMEOUT).map_err(|e| match e {
        e @ BrowserError::ChromeNotFound(_) => CliError::from(e).with_remedy(format!(
            "without Chrome, sign in with the password: `{BIN} auth login --op-item op://VAULT/ITEM --profile {profile}`"
        )),
        e => e.into(),
    })?;
    let raw = captured
        .into_value()
        .ok_or_else(|| CliError::Other("the sign-in window handed over no sign-in".into()))?;
    let v: Value = serde_json::from_str(raw.expose())
        .map_err(|_| CliError::Upstream("Salve's page keeps its sign-in in a shape salve does not read".into()))?;
    let get = |k: &str| v[k].as_str().filter(|s| !s.is_empty()).map(Secret::new);
    match (get("i"), get("a"), get("r")) {
        (Some(i), Some(a), Some(r)) => Ok(Tokens {
            id_token: i,
            access_token: a,
            refresh_token: Some(r),
            expires_in: 3600,
            // Salve's page confirms its own device; the access token names it.
            new_device: None,
        }),
        _ => Err(CliError::Upstream(
            "Salve's page keeps its sign-in in a shape salve does not read".into(),
        )),
    }
}

// ---------------------------------------------------------------- status

/// `auth status`: local facts, and with `check` one read of Salve.
pub fn status(
    stored_profile: &StoredProfile,
    settings: &LoginSettings,
    check: bool,
    config: &ConfigStore,
    env: &Env,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    let profile = stored_profile.name();
    let store = match settings.key(stored_profile) {
        None => None,
        Some(_) => Some((env.sessions)()?),
    };
    let (stored, session) = match (settings.key(stored_profile), &store) {
        (Some(key), Some(store)) => match store.held(&key)? {
            Held::Nothing => (false, None),
            Held::Session(session) => (true, Some(*session)),
            Held::Lost(e) if e.reason() == Some(KEY_UNUSABLE) => return Err(e),
            Held::Lost(e) => {
                eprintln!("warning: {}", e.message());
                (true, None)
            }
        },
        _ => (false, None),
    };
    let signed_in_at = session.as_ref().map(|s| s.signed_in_at.clone());
    let clinic = session.as_ref().and_then(|s| s.clinic_name.clone());
    let valid = match (session, check, &store, settings.key(stored_profile)) {
        (Some(s), true, Some(store), Some(key)) => {
            let (profiles, now) = (|| configured(config), crate::live::unix_now);
            let live = Live::new(store, key, s, &profiles, &now)?;
            match live.query(&queries::PATIENT_ID, &json!({})) {
                Ok(_) => Some(true),
                // A keychain that did not give the key, or another account's
                // sign-in, says nothing of whether this one is signed in.
                Err(e) if e.is_auth() && !e.key_not_given() && e.reason() != Some(crate::live::SIGN_IN_CHANGED) => {
                    Some(false)
                }
                Err(e) => return Err(e),
            }
        }
        _ => None,
    };
    let mut status = AuthStatus::new(true, stored && valid != Some(false), AuthMethod::Password);
    status.account = Some(profile.as_str().to_string());
    status.credential_in_keychain = Some(stored);
    status.session_valid = valid;
    if env.hermetic {
        if !quiet {
            eprintln!("{KEYCHAIN_SERVICE_ENV} is set, so the kept browser profile is not reported");
        }
    } else {
        match pk_cli_browser::named_profile_exists(BIN, stored_profile.storage()) {
            Ok(kept) => status.browser_profile = Some(kept),
            Err(e) => eprintln!("warning: {e}"),
        }
    }
    if json {
        let mut v = status.to_json();
        if let Some(at) = &signed_in_at {
            v["signed_in_at"] = json!(at);
        }
        if let Some(c) = &clinic {
            v["clinic"] = json!(c);
        }
        output::json(&v);
    } else {
        status.render();
        if let Some(c) = &clinic {
            println!("Clinic:        {c}");
        }
        if let Some(at) = &signed_in_at {
            println!("Signed in:     {at}");
        }
        if valid == Some(false) && !quiet {
            eprintln!("Salve no longer takes the sign-in: `{BIN} auth login --overwrite --profile {profile} ...`");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- logout

/// What `auth logout` did (`auth-logout/v1`).
#[derive(Debug, PartialEq, Eq)]
pub struct LoggedOut {
    pub session_removed: bool,
    /// Whether Salve revoked the sign-in; `None` with none to revoke.
    pub revoked: Option<bool>,
    /// Whether Salve forgot the sign-in's device; `None` with none to forget.
    pub device_forgotten: Option<bool>,
    /// `None` when the browser profile was left alone ([`KEYCHAIN_SERVICE_ENV`]).
    pub browser_profile_removed: Option<bool>,
}

impl LoggedOut {
    pub fn to_json(&self) -> Value {
        let mut v = json!({ "schema": "auth-logout/v1", "session_removed": self.session_removed });
        if let Some(r) = self.revoked {
            v["revoked_at_salve"] = r.into();
        }
        if let Some(f) = self.device_forgotten {
            v["device_forgotten_at_salve"] = f.into();
        }
        if let Some(removed) = self.browser_profile_removed {
            v["browser_profile_removed"] = removed.into();
        }
        v
    }

    pub fn line(&self) -> String {
        let session = match (self.session_removed, self.revoked) {
            (true, Some(true)) => "revoked the sign-in at Salve and removed it from the vault",
            (true, Some(false)) => "removed the sign-in from the vault; Salve did not confirm revoking it",
            (true, None) => "removed the sign-in from the vault",
            (false, _) => "no sign-in was stored",
        };
        let profile = match self.browser_profile_removed {
            Some(true) => "the browser profile was removed".to_string(),
            Some(false) => "no browser profile was kept".to_string(),
            None => format!("{KEYCHAIN_SERVICE_ENV} is set, so the kept browser profile was left alone"),
        };
        let device = match self.device_forgotten {
            Some(true) => "; Salve forgot its device",
            Some(false) => "; Salve still lists its device",
            None => "",
        };
        format!("logged out: {session}{device}; {profile}")
    }
}

pub fn logout(
    profile: &StoredProfile,
    settings: &LoginSettings,
    config: &ConfigStore,
    env: &Env,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    let done = forget_login(profile, settings, config, env)?;
    if json {
        output::json(&done.to_json());
    } else if !quiet {
        eprintln!("{}", done.line());
    }
    Ok(())
}

/// A removal of a profile's sign-in, ended at Salve with nothing left live.
///
/// The one read first is ended while it is still stored, so a removal that is
/// interrupted can be run again ([`end_first`](Self::end_first)). What the
/// vault has once the refresh lock is held is taken
/// ([`take`](Self::take)): a renewal or another sign-in may have finished
/// since. Whatever of that was not ended yet is, once the lock is released
/// ([`end_taken`](Self::end_taken)).
#[derive(Default)]
struct Removal {
    taken: RefCell<Vec<Session>>,
    /// The refresh tokens ended. A renewal keeps the refresh token and the
    /// device, so it is the same sign-in, and ending it twice would report a
    /// failure.
    ended: RefCell<Vec<Secret>>,
    result: RefCell<Ended>,
    /// An entry went that can never be read.
    lost: Cell<bool>,
    any: Cell<bool>,
    /// A delete went through, whether or not there was anything.
    deleted: Cell<bool>,
}

impl Removal {
    fn end(&self, s: &Session) {
        let mut ended = self.ended.borrow_mut();
        if ended.iter().any(|r| r.expose() == s.refresh_token.expose()) {
            return;
        }
        ended.push(Secret::new(s.refresh_token.expose()));
        let all = |sum: Option<bool>, one: Option<bool>| match (sum, one) {
            (Some(a), Some(b)) => Some(a && b),
            (a, b) => a.or(b),
        };
        let one = end_at_salve(s, s.whole(), "this sign-in");
        let mut sum = self.result.borrow_mut();
        sum.device_forgotten = all(sum.device_forgotten, one.device_forgotten);
        sum.revoked = all(sum.revoked, one.revoked);
    }

    fn end_first(&self, held: &Held) {
        if let Held::Session(s) = held {
            self.end(s);
        }
    }

    /// Delete the profile's sign-in, with the lock held, and any waiting on
    /// its code. Runs twice when another process held the lock, and then takes
    /// what that one stored too.
    fn take(&self, store: &SessionStore, profile: &StoredProfile, config: &ConfigStore) -> Result<bool, CliError> {
        let profiles = configured(config)?;
        let settings = match profiles.holder(profile) {
            Ok(name) => profiles.settings::<LoginSettings>(&name)?,
            // Another removal took the profile, and its sign-in with it.
            Err(_) => LoginSettings::default(),
        };
        let key = settings.key(profile);
        let held = key.as_ref().map(|k| store.held(k)).transpose()?;
        let gone = store.forget(profile, key.as_ref())?;
        match held {
            None | Some(Held::Nothing) => {}
            Some(Held::Session(session)) => self.taken.borrow_mut().push(*session),
            Some(Held::Lost(e)) => {
                eprintln!("warning: Salve was not told to end this sign-in: {}", e.message());
                self.lost.set(true);
            }
        }
        self.deleted.set(true);
        self.any.set(self.any.get() || gone);
        Ok(gone)
    }

    /// The newest first: its access token is the one most likely to work.
    fn end_taken(self) -> Ended {
        for s in self.taken.take().iter().rev() {
            self.end(s);
        }
        let mut ended = self.result.take();
        if self.lost.get() {
            ended.revoked = Some(false);
        }
        ended
    }
}

/// What a login keeps, removed: the sign-in, ended at Salve (a failure to reach
/// it, or to read the sign-in, does not stop the removal), any sign-in waiting
/// on a code, then the browser profile, which a hermetic run leaves alone.
fn forget_login(
    profile: &StoredProfile,
    settings: &LoginSettings,
    config: &ConfigStore,
    env: &Env,
) -> Result<LoggedOut, CliError> {
    let store = (env.sessions)()?;
    let removal = Removal::default();
    if let Some(key) = settings.key(profile) {
        removal.end_first(&store.held(&key)?);
    }
    let gone = store.lock.forget(|| removal.take(&store, profile, config));
    let (removed, deleted) = (removal.any.get(), removal.deleted.get());
    // Whatever was taken is ended, also when the removal then failed. It can
    // have gone with only the lock not had: then the browser profile goes too,
    // before the error says what to do about a renewal in flight.
    let ended = removal.end_taken();
    if !deleted {
        gone?;
        return Err(CliError::Other("the stored sign-in was not deleted".into()));
    }
    let browser = match env.hermetic {
        true => Ok(None),
        false => forget_browser(env, profile.storage()).map(Some),
    };
    let browser = settled(gone, browser)?;
    Ok(LoggedOut {
        session_removed: removed,
        revoked: ended.revoked,
        device_forgotten: ended.device_forgotten,
        browser_profile_removed: browser,
    })
}

/// How a sign-out went whose session is deleted: the removal's error comes
/// first, since it says that the command must be run again, and the browser
/// profile's is then a warning.
fn settled<G, T>(gone: Result<G, CliError>, browser: Result<T, BrowserError>) -> Result<T, CliError> {
    if let (Err(_), Err(e)) = (&gone, &browser) {
        eprintln!("warning: {e}");
    }
    gone?;
    Ok(browser?)
}

/// The kept browser profile, which a hermetic run leaves alone.
fn forget_browser(env: &Env, storage: &StorageName) -> Result<bool, BrowserError> {
    if env.hermetic {
        return Ok(false);
    }
    pk_cli_browser::forget_named_profile(BIN, storage)
}

// -------------------------------------------------------------- profiles

/// `profiles remove`: the browser profile, the sign-in, ended at Salve as `auth
/// logout` does, and the config entry, in that order. The sign-in is read
/// before anything goes, so a keychain that refuses or does not answer leaves
/// the profile whole, and so does a Chrome open on the browser profile. With
/// the key lost the sign-in goes without Salve being told.
pub fn remove_login(
    gone: &StoredProfile,
    config: &ConfigStore,
    env: &Env,
    drop_entry: DropEntry<'_>,
) -> Result<(), CliError> {
    let store = (env.sessions)()?;
    let profiles = configured(config)?;
    let settings: LoginSettings = profiles.settings(&profiles.holder(gone)?)?;
    let held = settings.key(gone).map(|key| store.held(&key)).transpose()?;
    forget_browser(env, gone.storage())?;
    let removal = Removal::default();
    if let Some(held) = &held {
        removal.end_first(held);
    }
    let take = || removal.take(&store, gone, config);
    // The session was read above, so a keychain that refuses has stopped it there.
    let removed = remove_with_browser(
        &store.lock,
        gone,
        || Ok(()),
        |s| forget_browser(env, s),
        take,
        drop_entry,
    );
    removal.end_taken();
    removed.map(drop)
}

/// What `profiles leftovers` looks at: the vault, and the browser profiles
/// unless the run is hermetic.
pub fn leftovers(env: &Env, args: &LeftoversArgs, found: &mut Leftovers) -> Result<(), CliError> {
    (env.sessions)()?.leftovers(args, found)?;
    if !env.hermetic {
        for storage in pk_cli_browser::named_profiles(BIN)? {
            found.browser_profile(storage);
        }
    }
    Ok(())
}

/// The browser profile first: it is the step that refuses (a Chrome still
/// open on it), with the sign-in then left in place. Then the sign-in, ended
/// at Salve while its tokens are still here.
pub fn remove_leftover(env: &Env, left: &LeftBehind) -> Result<(), CliError> {
    let store = (env.sessions)()?;
    let sessions = match left.entries {
        0 => Vec::new(),
        _ => store.left_under(&left.storage_name)?,
    };
    forget_browser(env, &left.storage_name)?;
    for session in sessions {
        match session {
            Some(s) => drop(end_at_salve(&s, s.whole(), "a removed sign-in")),
            None => eprintln!(
                "warning: an entry under `{}` does not read, so Salve was not told to end it",
                left.storage_name
            ),
        }
    }
    store.remove_leftover(left)
}

// ----------------------------------------------------------------- reset

/// What `auth reset` asks. One vault serves every `--config`, so it names
/// how many sign-ins no profile of this one has, when the vault can be
/// listed without a keychain dialog; its key is often why one resets it.
fn reset_question(store: &SessionStore, load: impl FnOnce() -> Result<Profiles, CliError>) -> String {
    let quietly = LeftoversArgs {
        no_dialog: true,
        ..Default::default()
    };
    let others = load().and_then(|profiles| {
        let mut found = Leftovers::new(BIN, &profiles)?;
        found.reserve(session::PENDING);
        store.leftovers(&quietly, &mut found)?;
        Ok(found.list().leftovers.iter().map(|l| l.entries).sum::<usize>())
    });
    let others = match others {
        Ok(0) | Err(_) => String::new(),
        Ok(1) => ", 1 of them of no profile in this config".into(),
        Ok(n) => format!(", {n} of them of no profile in this config"),
    };
    format!(
        "Remove every Salve sign-in in {BIN}'s vault{others}, and the vault's key, without telling Salve? Every \
         --config shares the vault. Each profile signs in again after"
    )
}

/// `auth reset`: every sign-in in the vault and its key, whichever `--config`
/// they are of, for a key that is lost or damaged. Asks on a terminal and
/// needs `--force` otherwise (exit 6), decided before the vault is opened.
pub fn reset(
    force: bool,
    interactive: bool,
    config: &ConfigStore,
    env: &Env,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    let what = "remove every --config's Salve sign-ins and the vault's key";
    pk_cli_core::confirm::require_confirmable(force, interactive, what)?;
    let store = (env.sessions)()?;
    if !force {
        pk_cli_core::confirm::confirm(force, &reset_question(&store, || configured(config)))?;
    }
    let v = reset_done(&store)?;
    if json {
        output::json(&v);
    } else if !quiet {
        eprintln!("{}", reset_text(&v));
    }
    Ok(())
}

/// The reset itself, once asked, and its `auth-reset/v1` document: the
/// family's (cli-common DESIGN §2.5), `entries_removed` and
/// `ended_at_provider`. `sessions_removed` is v0.3's name for the count,
/// deprecated, and goes at the next minor.
pub fn reset_done(store: &SessionStore) -> Result<Value, CliError> {
    let removed = store.clear()?;
    Ok(json!({
        "schema": "auth-reset/v1",
        "entries_removed": removed,
        "sessions_removed": removed,
        "ended_at_provider": false,
        "remedy": format!(
            "sign in again: `{BIN} auth login --profile <NAME> --op-item op://VAULT/ITEM` (or `--stdin`, or `--browser`)"
        ),
    }))
}

/// What `auth reset` says on stderr without `--json`.
pub fn reset_text(v: &Value) -> String {
    format!(
        "reset: {} stored sign-in(s) and the vault's key removed; Salve was not told, so each stays \
         live there until it lapses; {}",
        v["entries_removed"],
        v["remedy"].as_str().unwrap_or_default()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sign_in_says_whether_salve_confirmed_its_device() {
        assert_eq!(login_json(Some(false))["device_confirmed"], false);
        assert_eq!(login_json(Some(true))["device_confirmed"], true);
        assert!(
            login_json(None).get("device_confirmed").is_none(),
            "a pool without devices names none"
        );
        assert_eq!(login_json(None)["schema"], "auth-login/v1");
    }

    #[test]
    fn a_refused_codes_message_drops_the_shared_flows_retry_command() {
        // The wording of pk_cli_auth::otp's refusal, which names the command
        // without the profile and with the code in argv; salve never shows
        // that part.
        let shared = "the code was refused: Invalid code received for user — 2 more attempts before the waiting login is discarded; retry with `salve auth login --code <CODE>`";
        assert_eq!(
            without_retry(shared),
            "the code was refused: Invalid code received for user — 2 more attempts before the waiting login is discarded"
        );
        assert_eq!(without_retry("Salve refused the code"), "Salve refused the code");
    }

    /// Both can fail: the refresh lock was not had in time, and a Chrome is
    /// open on the browser profile. The error is the lock's.
    #[test]
    fn a_browser_error_does_not_replace_the_removals() {
        let lock = || Err::<bool, _>(CliError::Upstream("the lock was not had".into()));
        let in_use = || Err::<bool, _>(BrowserError::ProfileInUse("a Chrome has it".into()));
        for browser in [in_use(), Ok(true)] {
            let e = settled(lock(), browser).unwrap_err();
            assert_eq!((e.exit_code(), e.message()), (5, "the lock was not had"));
        }
        let e = settled(Ok(true), in_use()).unwrap_err();
        assert!(e.message().contains("a Chrome has it"), "{e}");
        assert!(settled(Ok(false), Ok(true)).unwrap());
    }

    #[test]
    fn the_sign_in_reads_two_lines_and_never_quotes_them() {
        let (u, p) = two_lines(&Secret::new(["someone@example.com", "hunter2", ""].join("\n"))).unwrap();
        assert_eq!((u.expose(), p.expose()), ("someone@example.com", "hunter2"));
        for bad in ["", "someone", "someone\n", "\nhunter2", "a\nb\nc"] {
            let e = two_lines(&Secret::new(bad)).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{bad:?}");
            assert!(
                !e.message().contains("hunter2") && !e.message().contains("someone"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn an_op_item_names_its_two_fields() {
        let (u, p) = op_refs("op://Private/Some Login").unwrap();
        assert_eq!(u.as_str(), "op://Private/Some Login/username");
        assert_eq!(p.as_str(), "op://Private/Some Login/password");
        for bad in ["op://Private", "op://Private/Item/password", "Private/Item", "hunter2"] {
            assert!(!op_refs(bad).unwrap_err().message().contains(bad), "{bad}");
        }
    }

    #[test]
    fn the_key_needs_a_clinic() {
        let profiles: Profiles = serde_json::from_str(r#"{"adult1":{}}"#).unwrap();
        let p = profiles
            .stored(&pk_cli_config::profile::ProfileName::parse("adult1").unwrap())
            .unwrap();
        assert_eq!(LoginSettings::default().key(&p), None);
        let s = LoginSettings {
            clinic_id: Some("abc/123 x".into()),
            ..Default::default()
        };
        assert_eq!(s.key(&p).unwrap().to_string(), "adult1/abc_123_x/adult1");
    }

    #[test]
    fn the_page_tokens_are_read_by_the_web_clients_keys() {
        let e = storage_expression();
        assert!(e.contains(&format!("CognitoIdentityServiceProvider.{CLIENT_ID}.")));
        assert!(e.contains("LastAuthUser") && e.contains("refreshToken"));
    }

    /// Counting the other configs' entries asks the person nothing: with a
    /// keychain that would show a dialog, the question leaves the number out.
    #[test]
    fn a_resets_question_raises_no_keychain_dialog() {
        use pk_cli_auth::vault::{KeyStore, MemoryKeys, Vault};
        use pk_cli_secrets::QuietRead;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use std::sync::Arc;

        /// A keychain whose item opens only through a dialog, as after an
        /// upgrade: each `get` is one.
        struct Asks(MemoryKeys, AtomicUsize);
        impl KeyStore for Asks {
            fn get(&self, account: &str) -> Result<Option<Secret>, CliError> {
                self.1.fetch_add(1, SeqCst);
                self.0.get(account)
            }
            fn set(&self, account: &str, value: &Secret) -> Result<(), CliError> {
                self.0.set(account, value)
            }
            fn delete(&self, account: &str) -> Result<bool, CliError> {
                self.0.delete(account)
            }
            fn get_quiet(&self, _: &str) -> Result<QuietRead, CliError> {
                Ok(QuietRead::NeedsPerson)
            }
        }

        let dir = std::env::temp_dir().join(format!("salve-auth-quiet-{}", std::process::id()));
        let keys = Arc::new(Asks(MemoryKeys::new(), AtomicUsize::new(0)));
        let vault = || Vault::new(keys.clone(), dir.join("vault"));
        vault().put("adult9/one/adult9", &Secret::new("{}")).unwrap();
        keys.1.store(0, SeqCst);
        let asked = reset_question(&SessionStore::with_vault(vault()), || Ok(Profiles::default()));
        assert!(!asked.contains("of them"), "{asked}");
        assert_eq!(keys.1.load(SeqCst), 0, "a dialog");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
