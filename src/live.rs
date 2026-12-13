//! Salve as a stored sign-in reads it: each call with the ID token, renewed
//! from the refresh token when it is about to lapse or Salve refuses it, and
//! the renewed tokens written back to the vault, under the refresh lock.
//!
//! What is stored when a run renews can be another sign-in of the profile: one
//! for the same patient and clinic is used, and one for another ends the run,
//! whose records are the first patient's.
//!
//! A token that worked and is then refused has lapsed, so it is renewed and
//! the call sent once more. A token refused right after its renewal is not
//! renewed again: the sign-in itself is no longer taken. A run renews at
//! most [`MAX_RENEWALS`] times.

use std::cell::{Cell, RefCell};

use pk_cli_auth::profile::store_renewal;
use pk_cli_auth::refresh_lock::Renewing;
use pk_cli_config::profile::Profiles;
use pk_cli_core::{CliError, Reason};
use pk_cli_secrets::Secret;
use serde_json::Value;

use crate::cognito::Cognito;
use crate::endpoints::Endpoints;
use crate::pull::Reader;
use crate::queries::{Host, Op};
use crate::salve::{self, Answer, Api};
use crate::session::{Key, Session, SessionStore};

/// The profile was signed in to another Salve account while a command ran.
pub const SIGN_IN_CHANGED: Reason = Reason::Provider("sign_in_changed");

/// Renewals one run makes at most. An ID token lasts an hour, so a run
/// needs more than one only when it is long.
pub const MAX_RENEWALS: u32 = 5;

pub struct Live<'a> {
    api: Api,
    cognito: Cognito,
    session: RefCell<Session>,
    store: &'a SessionStore,
    key: Key,
    /// The patient and clinic the run started with.
    account: (String, String),
    profiles: &'a dyn Fn() -> Result<Profiles, CliError>,
    renewals: Cell<u32>,
    /// The token was renewed and has not yet been taken.
    fresh: Cell<bool>,
    now: &'a dyn Fn() -> u64,
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl<'a> Live<'a> {
    pub fn new(
        store: &'a SessionStore,
        key: Key,
        session: Session,
        profiles: &'a dyn Fn() -> Result<Profiles, CliError>,
        now: &'a dyn Fn() -> u64,
    ) -> Result<Live<'a>, CliError> {
        let ep = Endpoints::of_session(session.stub.as_deref())?;
        Ok(Live {
            api: Api::new(&ep)?,
            cognito: Cognito::new(&ep)?,
            account: (session.patient_id.clone(), session.clinic_id.clone()),
            session: RefCell::new(session),
            store,
            key,
            profiles,
            renewals: Cell::new(0),
            fresh: Cell::new(false),
            now,
        })
    }

    pub fn endpoints(&self) -> &Endpoints {
        self.api.endpoints()
    }

    /// How many times this run renewed the tokens.
    pub fn renewals(&self) -> u32 {
        self.renewals.get()
    }

    /// Refuses a sign-in for another patient or clinic than the run started
    /// with.
    fn same_account(&self, stored: &Session) -> Result<(), CliError> {
        if (&stored.patient_id, &stored.clinic_id) == (&self.account.0, &self.account.1) {
            return Ok(());
        }
        Err(CliError::Auth(format!(
            "profile `{}` was signed in to another Salve account while this command ran; nothing was read from it",
            self.key.profile.name()
        ))
        .because(SIGN_IN_CHANGED)
        .with_remedy("run the command again to read the account signed in now"))
    }

    /// One renewal of the stored session, unless another salve has replaced
    /// the tokens this run holds: then those are used. One whose profile or
    /// sign-in was removed meanwhile is not stored again.
    fn renew(&self) -> Result<(), CliError> {
        self.renewals.set(self.renewals.get() + 1);
        self.fresh.set(true);
        let held = Secret::new(self.session.borrow().id_token.expose());
        let same = |s: &_| self.same_account(s).map(|()| true);
        let renewed = self.store.lock.renew(
            Renewing::For(&same),
            || self.store.load(&self.key),
            |stored| stored.id_token.expose() == held.expose() || stored.lapsing((self.now)()),
            |mut s| {
                // Before its refresh token is used.
                self.same_account(&s)?;
                let t = self.cognito.refresh(&s.refresh_token, s.device_key().as_deref())?;
                s.renewed(t, (self.now)());
                store_renewal(self.profiles, &self.key.profile, |_| self.store.put(&self.key, &s))?;
                Ok(s)
            },
        )?;
        self.same_account(&renewed)?;
        *self.session.borrow_mut() = renewed;
        Ok(())
    }

    /// `call` with the current tokens: renewed first when a run starts with
    /// them lapsing within two minutes, and when Salve refuses a token that
    /// it took before.
    fn with_tokens<T>(&self, call: impl Fn(&Secret, Option<&str>) -> Result<T, CliError>) -> Result<T, CliError> {
        if self.renewals.get() == 0 && self.session.borrow().lapsing((self.now)()) {
            self.renew()?;
        }
        let attempt = || {
            let s = self.session.borrow();
            let id = Secret::new(s.id_token.expose());
            let clinic = s.clinic_token();
            drop(s);
            let result = call(&id, clinic.as_deref());
            if result.is_ok() {
                self.fresh.set(false);
            }
            result
        };
        match attempt() {
            Err(e)
                if e.reason() == Some(Reason::CredentialRefused)
                    && !self.fresh.get()
                    && self.renewals.get() < MAX_RENEWALS =>
            {
                self.renew()?;
                attempt()
            }
            other => other,
        }
    }

    /// Any query: `salve api`'s.
    pub fn raw(&self, host: Host, document: &str, variables: &Value) -> Result<Answer, CliError> {
        self.with_tokens(|id, clinic| self.api.query(host, None, document, variables, id, clinic))
    }
}

impl Reader for Live<'_> {
    fn query(&self, op: &Op, variables: &Value) -> Result<Answer, CliError> {
        self.with_tokens(|id, clinic| salve::op_query(&self.api, op, variables, id, clinic))
    }

    fn file(&self, uri: &str, conversation: Option<i64>) -> Result<Vec<u8>, CliError> {
        let link = self.with_tokens(|id, clinic| self.api.file_link(uri, conversation, id, clinic))?;
        self.api.fetch(&link)
    }
}
