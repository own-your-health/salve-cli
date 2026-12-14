//! salve end to end against a stub Salve (`common::Stub`), in process, with
//! the sign-ins in a vault whose key is held in memory
//! (`Vault::new(MemoryKeys, dir)`): no keychain item is read and no real
//! host is reached.
//!
//! The sign-in reads its two lines from an environment variable
//! (`--from-env`), set while the tests hold one lock, so they run one at a
//! time.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use clap::Parser;
use common::{Scenario, Stub, CLINIC_ID, CODE, EMAIL, PASSWORD, PATIENT_ID};
use pk_cli_auth::otp::ParkingSlot;
use pk_cli_auth::vault::{KeyStore, MemoryKeys, Refusal, Vault};
use pk_cli_config::profile::{ProfileName, Profiles, StoredProfile, NEWER_KEY};
use pk_cli_config::ConfigStore;
use pk_cli_core::{CliError, Reason};
use pk_cli_secrets::Secret;
use salve::app::{self, Config, Env};
use salve::auth::LoginSettings;
use salve::cli::Cli;
use salve::live::SIGN_IN_CHANGED;
use salve::session::{Held, Key, SessionStore};
use serde_json::Value;

const SIGN_IN_VAR: &str = "SALVE_E2E_SIGN_IN";
const WRONG_VAR: &str = "SALVE_E2E_WRONG_SIGN_IN";
const STRANGER_VAR: &str = "SALVE_E2E_STRANGER_SIGN_IN";

/// How long a command here waits for the keychain.
const KEY_WAIT: Duration = Duration::from_millis(400);
/// And for the refresh lock.
const LOCK_WAIT: Duration = Duration::from_secs(2);

static LOCK: Mutex<()> = Mutex::new(());
static N: AtomicUsize = AtomicUsize::new(0);

struct H {
    dir: PathBuf,
    keys: Arc<MemoryKeys>,
    stub: Stub,
    _lock: MutexGuard<'static, ()>,
}

impl H {
    fn new(scenario: Scenario) -> H {
        let lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: the tests in this file hold LOCK, so no other thread of
        // theirs reads the environment meanwhile.
        unsafe {
            std::env::set_var(SIGN_IN_VAR, format!("{EMAIL}\n{PASSWORD}"));
            std::env::set_var(WRONG_VAR, format!("{EMAIL}\nwrong-password"));
            std::env::set_var(STRANGER_VAR, ["someone@example.com", PASSWORD].join("\n"));
            std::env::remove_var("SALVE_PROFILE");
            std::env::remove_var(salve::endpoints::STUB_ENV);
        }
        let dir = std::env::temp_dir().join(format!(
            "salve-e2e-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        H {
            dir,
            keys: Arc::new(MemoryKeys::new()),
            stub: Stub::start(scenario),
            _lock: lock,
        }
    }

    fn config(&self) -> PathBuf {
        self.dir.join("config.json")
    }

    /// One command's exit code.
    fn run(&self, args: &[&str]) -> i32 {
        self.outcome(args).unwrap_or_else(|e| e.exit_code())
    }

    fn outcome(&self, args: &[&str]) -> Result<i32, CliError> {
        outcome_in(&self.dir, self.keys.clone(), &self.stub.origin(), args)
    }

    fn store(&self) -> SessionStore {
        SessionStore::with_vault(Vault::new(self.keys.clone(), self.dir.join("vault")))
    }

    fn key(&self, profile: &str) -> Key {
        Key {
            profile: self.stored(profile),
            org: CLINIC_ID.into(),
            patient: profile.into(),
        }
    }

    fn settings(&self, profile: &str) -> LoginSettings {
        self.profiles().settings(&name(profile)).unwrap()
    }

    fn config_store(&self) -> ConfigStore {
        let store = ConfigStore::new("salve").with_override(Some(self.config()));
        store.with_lock_dir(&self.dir)
    }

    fn profiles(&self) -> Profiles {
        self.config_store().load::<Config>().unwrap().profiles
    }

    fn stored(&self, profile: &str) -> StoredProfile {
        self.profiles().stored(&name(profile)).unwrap()
    }

    /// The vault's entry files.
    fn entries(&self) -> Vec<String> {
        let Ok(files) = std::fs::read_dir(self.dir.join("vault")) else {
            return Vec::new();
        };
        let names = files.map(|f| f.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<String> = names.filter(|f| !f.starts_with('.')).collect();
        names.sort();
        names
    }

    /// Confirmed devices, forgotten ones, and revoked sign-ins at the stub.
    fn ended(&self) -> (usize, usize, usize) {
        (self.stub.confirms(), self.stub.forgets(), self.stub.revokes())
    }

    /// Whether a sign-in is waiting on its code for the profile.
    fn waiting(&self, profile: &str) -> bool {
        let store = self.store();
        let p = self.stored(profile);
        let slot = store.slot(p.storage());
        slot.load().unwrap().is_some()
    }

    fn signed_in(&self, profile: &str) {
        assert_eq!(self.run(&["profiles", "add", profile]), 0);
        assert_eq!(
            self.run(&["auth", "login", "--profile", profile, "--from-env", SIGN_IN_VAR]),
            3,
            "the code is texted and the sign-in waits"
        );
        assert_eq!(self.run(&["auth", "login", "--profile", profile, "--code", CODE]), 0);
    }

    fn export(&self, profile: &str, name: &str, extra: &[&str]) -> (i32, PathBuf) {
        let out = self.dir.join(name);
        let out_s = out.display().to_string();
        let mut args = vec!["records", "export", "--profile", profile, "-o", &out_s];
        args.extend_from_slice(extra);
        (self.run(&args), out)
    }

    /// Run `args` as another salve while the next `entry` is being answered.
    /// Its exit code, once it ran.
    fn meanwhile(&self, entry: &str, args: &[&str]) -> mpsc::Receiver<i32> {
        let (tell, code) = mpsc::channel();
        let (dir, keys, stub) = (self.dir.clone(), self.keys.clone(), self.stub.origin());
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        self.stub.meanwhile(entry, move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let ended = outcome_in(&dir, keys, &stub, &args);
            let _ = tell.send(ended.unwrap_or_else(|e| e.exit_code()));
        });
        code
    }

    fn count(&self, entry: &str) -> usize {
        self.stub.log().iter().filter(|l| l.as_str() == entry).count()
    }
}

/// One command, with everything under `dir` and Salve at `stub`.
fn outcome_in(dir: &Path, keys: Arc<dyn KeyStore>, stub: &str, args: &[&str]) -> Result<i32, CliError> {
    let config = dir.join("config.json").display().to_string();
    let mut full = vec!["salve", "-q", "--config", &config];
    full.extend_from_slice(args);
    let cli = Cli::try_parse_from(&full).unwrap_or_else(|e| panic!("{full:?}: {e}"));
    let vault_dir = dir.join("vault");
    let open = move || Ok(open_in(&vault_dir, keys.clone()));
    let env = Env {
        sessions: &open,
        hermetic: true,
        prompts: false,
        stub: Some(stub.into()),
        lock_dir: Some(dir.to_path_buf()),
    };
    app::run(&cli, &env)
}

/// The sign-ins in `vault_dir`, with short waits.
fn open_in(vault_dir: &Path, keys: Arc<dyn KeyStore>) -> SessionStore {
    let mut store = SessionStore::with_vault(Vault::new(keys, vault_dir).bound_key_reads(KEY_WAIT));
    store.lock = store.lock.wait_at_most(LOCK_WAIT);
    store
}

fn name(profile: &str) -> ProfileName {
    ProfileName::parse(profile).unwrap()
}

impl Drop for H {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The stream's lines: header, resources, trailer.
fn lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn ids(stream: &[Value], kind: &str) -> Vec<String> {
    stream
        .iter()
        .filter(|r| r["resourceType"] == kind)
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect()
}

fn find<'a>(stream: &'a [Value], kind: &str, id: &str) -> &'a Value {
    stream
        .iter()
        .find(|r| r["resourceType"] == kind && r["id"] == id)
        .unwrap_or_else(|| panic!("no {kind}/{id}"))
}

fn skips(trailer: &Value) -> Vec<(String, String)> {
    trailer["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["code"].as_str().unwrap().to_string(),
                s["search"]
                    .as_str()
                    .or(s["id"].as_str())
                    .unwrap_or_default()
                    .to_string(),
            )
        })
        .collect()
}

fn decoded(binary: &Value) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(binary["data"].as_str().unwrap())
        .unwrap()
}

#[test]
fn sign_in_with_a_texted_code_export_documents_and_sign_out() {
    let h = H::new(Scenario::default());
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);

    // The password is proved, then Salve texts a code: without a terminal
    // the sign-in is parked and the command is exit 3.
    assert_eq!(
        h.run(&["auth", "login", "--profile", "adult1", "--from-env", SIGN_IN_VAR]),
        3
    );
    assert_eq!(h.stub.codes_sent(), 1);
    assert!(h.waiting("adult1"));
    assert_eq!(h.settings("adult1").clinic_id, None);
    // A wrong code is refused and the sign-in still waits.
    assert_eq!(h.run(&["auth", "login", "--profile", "adult1", "--code", "000000"]), 3);
    assert!(h.waiting("adult1"));
    // The right one finishes it.
    assert_eq!(h.run(&["auth", "login", "--profile", "adult1", "--code", CODE]), 0);
    assert!(!h.waiting("adult1"));
    assert_eq!(h.stub.sign_ins(), 1);
    let settings = h.settings("adult1");
    assert_eq!(settings.clinic_id.as_deref(), Some(CLINIC_ID));
    assert_eq!(settings.clinic.as_deref(), Some("Example Fertility"));
    assert_eq!(settings.label.as_deref(), Some("adult1"));
    let s = h.store().get(&h.key("adult1")).unwrap().expect("a stored sign-in");
    assert_eq!(s.patient_id, PATIENT_ID);
    assert_eq!(s.birth_date.as_deref(), Some("1990-01-01"));
    assert_eq!(s.clinic_token().as_deref(), Some(common::CLINIC_TOKEN));

    // The password never left salve: SRP proves it.
    for body in h.stub.cognito_bodies() {
        assert!(!body.contains(PASSWORD), "the password was sent: {body}");
    }
    // A second sign-in without --overwrite is refused before anything is sent.
    let before = h.stub.log().len();
    assert_eq!(
        h.run(&["auth", "login", "--profile", "adult1", "--from-env", SIGN_IN_VAR]),
        2
    );
    assert_eq!(h.stub.log().len(), before);

    let (code, out) = h.export("adult1", "export", &[]);
    assert_eq!(code, 0);
    let stream = lines(&out.join("records.ndjson"));
    let header = &stream[0];
    assert_eq!(header["schema"], "records-stream/v1");
    assert_eq!(header["method"], "portal");
    assert_eq!(header["organization"]["id"], CLINIC_ID);
    assert_eq!(header["organization"]["vendor"], "salve");
    assert_eq!(header["patient"]["id"], PATIENT_ID);
    assert_eq!(header["patient"]["label"], "adult1");
    let trailer = stream.last().unwrap();
    assert_eq!(trailer["complete"], true);
    assert_eq!(trailer["skipped"].as_array().unwrap().len(), 0, "{trailer}");
    let counts = &trailer["counts"];
    assert_eq!(counts["Patient"], 1);
    assert_eq!(counts["DocumentReference"], 7);
    assert_eq!(counts["Binary"], 7);
    assert_eq!(counts["Communication"], 3);
    assert_eq!(counts["Encounter"], 3);

    let patient = find(&stream, "Patient", PATIENT_ID);
    assert_eq!(patient["name"][0]["text"], "Jane Example");
    assert_eq!(patient["birthDate"], "1990-01-01");
    for r in &stream[1..stream.len() - 1] {
        assert_eq!(r["meta"]["source"], "salve:app", "{r}");
        assert_eq!(r["meta"]["tag"][0]["code"], "mapped-from-salve", "{r}");
    }

    // Documents and files, each with its file.
    let consent = find(&stream, "DocumentReference", "doc-2001");
    assert_eq!(consent["content"][0]["attachment"]["url"], "Binary/doc-2001");
    assert_eq!(consent["content"][0]["attachment"]["contentType"], "application/pdf");
    assert_eq!(consent["date"], "2025-02-03T15:04:05.000Z");
    assert!(decoded(find(&stream, "Binary", "doc-2001")).starts_with(b"%PDF"));
    let plan = find(&stream, "DocumentReference", "doc-2002");
    assert_eq!(plan["content"][0]["attachment"]["contentType"], "application/pdf");
    let scan = find(&stream, "Binary", "file-3002");
    assert_eq!(scan["contentType"], "image/png");

    // Forms the patient answered: the finished one final, the started one
    // preliminary, the one never opened left out.
    let done = find(&stream, "DocumentReference", "form-4107-3");
    assert_eq!(done["docStatus"], "final");
    let kept: Value = serde_json::from_slice(&decoded(find(&stream, "Binary", "form-4107-3"))).unwrap();
    assert_eq!(kept["submission"]["place"], "Example City");
    assert!(kept["definition"]["pages"].is_array());
    assert_eq!(
        find(&stream, "DocumentReference", "form-4105-4")["docStatus"],
        "preliminary"
    );
    assert!(!ids(&stream, "DocumentReference")
        .iter()
        .any(|i| i.starts_with("form-4104") || i.starts_with("form-4106")));

    // Messages from the newer messaging, both pages; deleted and system
    // messages left out.
    let comms = ids(&stream, "Communication");
    assert_eq!(comms, ["cmsg-7101", "cmsg-7102", "cmsg-7105"]);
    let asked = find(&stream, "Communication", "cmsg-7101");
    assert_eq!(asked["sender"]["reference"], format!("Patient/{PATIENT_ID}"));
    assert_eq!(asked["topic"]["text"], "Example question");
    let answered = find(&stream, "Communication", "cmsg-7102");
    assert_eq!(answered["sender"]["display"], "Nurse Example");
    assert_eq!(
        answered["payload"][1]["contentReference"]["reference"],
        "DocumentReference/att-uuid-7102a"
    );
    let att = find(&stream, "DocumentReference", "att-uuid-7102a");
    assert_eq!(att["context"]["related"][0]["reference"], "Communication/cmsg-7102");
    assert_eq!(h.count("presign attachments/7102a.pdf conversation 7001"), 1);

    // Video visits: past ones finished, the coming one planned.
    assert_eq!(find(&stream, "Encounter", "video-5001")["status"], "finished");
    let coming = find(&stream, "Encounter", "video-5003");
    assert_eq!(coming["status"], "planned");
    assert_eq!(coming["class"]["code"], "VR");

    // Nothing was written to Salve, and no credential went where it does
    // not belong.
    assert_eq!(h.stub.mutations(), 0);
    assert_eq!(h.stub.leaks(), Vec::<String>::new());

    // documents/v1.
    assert_eq!(h.run(&["documents", "list", "--profile", "adult1"]), 0);
    let one = h.dir.join("consent.pdf");
    let one_s = one.display().to_string();
    assert_eq!(
        h.run(&["documents", "download", "doc-2001", "--profile", "adult1", "-o", &one_s]),
        0
    );
    assert!(std::fs::read(&one).unwrap().starts_with(b"%PDF"));
    assert_eq!(
        h.run(&["documents", "download", "doc-2001", "--profile", "adult1", "-o", &one_s]),
        2
    );
    assert_eq!(
        h.run(&["documents", "download", "doc-9999", "--profile", "adult1", "-o", &one_s]),
        4
    );
    let all = h.dir.join("all");
    let all_s = all.display().to_string();
    assert_eq!(
        h.run(&["documents", "download", "--all", "--profile", "adult1", "-o", &all_s]),
        0
    );
    let mut saved: Vec<String> = std::fs::read_dir(&all)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    saved.sort();
    assert_eq!(
        saved,
        [
            "Consent form.pdf",
            "Instructions.pdf",
            "Lab results.pdf",
            "Treatment plan.pdf",
            "Ultrasound.png"
        ]
    );

    // The passthrough reads, and refuses a write before sending it.
    assert_eq!(h.run(&["api", "{ me { patientid } }", "--profile", "adult1"]), 0);
    let before = h.stub.log().len();
    assert_eq!(h.run(&["api", "mutation { deleteAccount }", "--profile", "adult1"]), 2);
    assert_eq!(
        h.run(&[
            "api",
            "{ me { patientid } }",
            "--variables",
            "[1]",
            "--profile",
            "adult1"
        ]),
        2
    );
    assert_eq!(h.stub.log().len(), before);
    assert_eq!(h.stub.mutations(), 0);

    assert_eq!(h.run(&["auth", "status", "--check", "--profile", "adult1"]), 0);
    assert_eq!(h.run(&["patients", "list", "--profile", "adult1"]), 0);

    // Signing out revokes the sign-in at Salve, then removes it.
    assert_eq!(h.run(&["auth", "logout", "--profile", "adult1"]), 0);
    assert_eq!(h.stub.revokes(), 1);
    assert!(!h.stub.holds_sign_in());
    assert!(h.store().get(&h.key("adult1")).unwrap().is_none());
    assert_eq!(h.run(&["records", "export", "--profile", "adult1", "--ndjson"]), 3);
}

#[test]
fn since_leaves_out_what_is_dated_before() {
    let h = H::new(Scenario::default());
    h.signed_in("adult1");
    let (code, out) = h.export("adult1", "since", &["--since", "2025-01-01"]);
    assert_eq!(code, 0);
    let stream = lines(&out.join("records.ndjson"));
    let docs = ids(&stream, "DocumentReference");
    assert!(!docs.contains(&"doc-2002".to_string()), "{docs:?}");
    assert!(docs.contains(&"doc-2001".to_string()));
    assert!(
        docs.contains(&"form-4107-3".to_string()),
        "forms carry no date and stay"
    );
    assert!(!ids(&stream, "Binary").contains(&"doc-2002".to_string()));
    let visits = ids(&stream, "Encounter");
    assert!(!visits.contains(&"video-5002".to_string()), "{visits:?}");
    assert_eq!(stream[0]["since"], "2025-01-01");
    assert_eq!(
        h.run(&[
            "records",
            "export",
            "--profile",
            "adult1",
            "--since",
            "2025-13-01",
            "--ndjson"
        ]),
        2
    );
}

#[test]
fn the_first_messaging_is_read_when_the_newer_has_none() {
    for scenario in [
        Scenario {
            v0_messaging: true,
            ..Scenario::default()
        },
        Scenario {
            patient_api_fails: true,
            ..Scenario::default()
        },
    ] {
        let h = H::new(scenario);
        h.signed_in("adult1");
        let (code, out) = h.export("adult1", "v0", &[]);
        assert_eq!(code, 0);
        let stream = lines(&out.join("records.ndjson"));
        assert_eq!(ids(&stream, "Communication"), ["msg-9001", "msg-9002"]);
        let invoice = find(&stream, "Communication", "msg-9001");
        assert_eq!(invoice["sender"]["display"], "Billing Example");
        assert_eq!(invoice["topic"]["text"], "Billing");
        assert_eq!(
            find(&stream, "Communication", "msg-9002")["sender"]["reference"],
            format!("Patient/{PATIENT_ID}")
        );
        assert!(decoded(find(&stream, "Binary", "att-uuid-9101")).starts_with(b"%PDF"));
        assert_eq!(h.count("presign attachments/9101.pdf conversation 8001"), 1);
        assert_eq!(stream.last().unwrap()["complete"], true);
    }
}

#[test]
fn what_salve_does_not_serve_is_a_skip() {
    let h = H::new(Scenario {
        files_fail: true,
        bad_pdf: true,
        missing_file: true,
        ..Scenario::default()
    });
    h.signed_in("adult1");
    let (code, out) = h.export("adult1", "skips", &[]);
    assert_eq!(code, 0);
    let stream = lines(&out.join("records.ndjson"));
    let trailer = stream.last().unwrap();
    assert_eq!(trailer["complete"], true);
    let skipped = skips(trailer);
    assert!(skipped.contains(&("upstream".into(), "GetFiles".into())), "{skipped:?}");
    assert!(
        skipped.contains(&("verify_failed".into(), "doc-2001".into())),
        "{skipped:?}"
    );
    assert!(skipped.contains(&("no_file".into(), "doc-2002".into())), "{skipped:?}");
    // The documents stay, without the files that were not served.
    let consent = find(&stream, "DocumentReference", "doc-2001");
    assert!(consent["content"][0]["attachment"].get("url").is_none());
    assert!(!ids(&stream, "Binary").contains(&"doc-2001".to_string()));
    assert!(!ids(&stream, "DocumentReference").iter().any(|i| i.starts_with("file-")));
    // documents list says what it could not read and lists the rest.
    assert_eq!(h.run(&["documents", "list", "--profile", "adult1"]), 0);
    let one = h.dir.join("bad.pdf");
    let one_s = one.display().to_string();
    assert_eq!(
        h.run(&["documents", "download", "doc-2001", "--profile", "adult1", "-o", &one_s]),
        5
    );
    assert!(!one.exists(), "a file that is not what it says is not saved");
}

#[test]
fn lapsed_tokens_are_renewed_and_written_back() {
    let h = H::new(Scenario {
        expire_after: Some(6),
        ..Scenario::default()
    });
    h.signed_in("adult1");
    let first = h.store().get(&h.key("adult1")).unwrap().unwrap();
    let (code, out) = h.export("adult1", "renewed", &[]);
    assert_eq!(code, 0);
    assert_eq!(lines(&out.join("records.ndjson")).last().unwrap()["complete"], true);
    assert_eq!(h.stub.refreshes(), 2);
    let after = h.store().get(&h.key("adult1")).unwrap().unwrap();
    assert_ne!(
        after.id_token.expose(),
        first.id_token.expose(),
        "the renewed token is kept"
    );
    assert_eq!(after.refresh_token.expose(), first.refresh_token.expose());
    assert_eq!(h.stub.sign_ins(), 1, "a renewal is not a sign-in");
    assert_eq!(h.stub.codes_sent(), 1, "a renewal texts no code");

    // Tokens that are about to lapse are renewed before the first read.
    drop(h);
    let h = H::new(Scenario {
        short_tokens: true,
        ..Scenario::default()
    });
    h.signed_in("adult1");
    assert_eq!(h.run(&["patients", "list", "--profile", "adult1"]), 0);
    assert_eq!(h.stub.refreshes(), 0, "patients list reads the stored sign-in only");
    assert_eq!(h.run(&["auth", "status", "--check", "--profile", "adult1"]), 0);
    assert_eq!(h.stub.refreshes(), 1);
}

#[test]
fn a_sign_in_salve_revoked_ends_the_stream_incomplete() {
    let h = H::new(Scenario::default());
    h.signed_in("adult1");
    h.stub.revoke_all();
    let (code, out) = h.export("adult1", "cut", &[]);
    assert_eq!(code, 3);
    assert!(!out.join("records.ndjson").exists());
    let stream = lines(&out.join("records.incomplete.ndjson"));
    let trailer = stream.last().unwrap();
    assert_eq!(trailer["complete"], false);
    assert_eq!(trailer["error"]["code"], "auth");
    assert_eq!(trailer["error"]["exit_code"], 3);
    // auth status --check says so, and is not itself a failure.
    assert_eq!(
        h.run(&["auth", "status", "--check", "--profile", "adult1", "--json"]),
        0
    );
    // A sign-in Salve no longer takes can be replaced.
    assert_eq!(
        h.run(&[
            "auth",
            "login",
            "--profile",
            "adult1",
            "--from-env",
            SIGN_IN_VAR,
            "--overwrite"
        ]),
        3
    );
    assert_eq!(h.run(&["auth", "login", "--profile", "adult1", "--code", CODE]), 0);
    assert_eq!(h.export("adult1", "again", &[]).0, 0);
}

#[test]
fn a_refused_sign_in_stores_nothing_and_is_sent_once() {
    let h = H::new(Scenario::default());
    assert_eq!(h.run(&["profiles", "add", "adult2"]), 0);
    assert_eq!(
        h.run(&["auth", "login", "--profile", "adult2", "--from-env", WRONG_VAR]),
        3
    );
    assert_eq!(h.count("cognito InitiateAuth:USER_SRP_AUTH"), 1);
    assert_eq!(
        h.count("cognito RespondToAuthChallenge:PASSWORD_VERIFIER"),
        1,
        "not retried"
    );
    assert_eq!(h.stub.codes_sent(), 0);
    assert!(!h.waiting("adult2"));
    assert_eq!(
        h.settings("adult2").clinic_id,
        None,
        "nothing is kept of a refused sign-in"
    );
    // An email the pool does not know is refused at the first step.
    assert_eq!(
        h.run(&["auth", "login", "--profile", "adult2", "--from-env", STRANGER_VAR]),
        3
    );
    assert_eq!(h.count("cognito InitiateAuth:USER_SRP_AUTH"), 2);
    assert_eq!(h.count("cognito RespondToAuthChallenge:PASSWORD_VERIFIER"), 1);
    // A --code with nothing waiting is refused without a request.
    let before = h.stub.log().len();
    assert_eq!(h.run(&["auth", "login", "--profile", "adult2", "--code", CODE]), 3);
    assert_eq!(h.stub.log().len(), before);
    // No sign-in: every reading command is exit 3, before any request.
    for cmd in [
        &["patients", "list"][..],
        &["records", "export", "--ndjson"],
        &["documents", "list"],
        &["api", "{ me { patientid } }"],
    ] {
        let mut args = cmd.to_vec();
        args.extend(["--profile", "adult2"]);
        assert_eq!(h.run(&args), 3, "{cmd:?}");
    }
    assert_eq!(h.stub.log().len(), before);
}

#[test]
fn a_code_after_the_window_is_refused() {
    let h = H::new(Scenario::default());
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
    assert_eq!(
        h.run(&["auth", "login", "--profile", "adult1", "--from-env", SIGN_IN_VAR]),
        3
    );
    h.stub.expire_waiting();
    assert_eq!(h.run(&["auth", "login", "--profile", "adult1", "--code", CODE]), 3);
    assert!(h.store().get(&h.key("adult1")).unwrap().is_none());
    // Starting again texts a new code, which finishes it.
    assert_eq!(
        h.run(&["auth", "login", "--profile", "adult1", "--from-env", SIGN_IN_VAR]),
        3
    );
    assert_eq!(h.stub.codes_sent(), 2);
    assert_eq!(h.run(&["auth", "login", "--profile", "adult1", "--code", CODE]), 0);
}

#[test]
fn a_pool_that_asks_no_code_signs_in_at_once() {
    let h = H::new(Scenario {
        no_mfa: true,
        ..Scenario::default()
    });
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
    assert_eq!(
        h.run(&["auth", "login", "--profile", "adult1", "--from-env", SIGN_IN_VAR]),
        0
    );
    assert_eq!(h.stub.codes_sent(), 0);
    assert!(h.store().get(&h.key("adult1")).unwrap().is_some());
}

#[test]
fn an_account_salve_has_not_finished_setting_up_stores_nothing() {
    let h = H::new(Scenario {
        awaiting_sync: true,
        ..Scenario::default()
    });
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
    assert_eq!(
        h.run(&["auth", "login", "--profile", "adult1", "--from-env", SIGN_IN_VAR]),
        3
    );
    assert_eq!(h.run(&["auth", "login", "--profile", "adult1", "--code", CODE]), 3);
    assert_eq!(h.settings("adult1").clinic_id, None);
    // Nothing of the sign-in stays live at Salve: the device it confirmed
    // is forgotten and the sign-in revoked.
    assert_eq!((h.stub.confirms(), h.stub.forgets(), h.stub.revokes()), (1, 1, 1));
    assert!(!h.stub.holds_sign_in());
}

#[test]
fn a_long_conversation_is_read_a_full_page_at_a_time() {
    let h = H::new(Scenario {
        long_conversation: Some(317),
        ..Scenario::default()
    });
    h.signed_in("adult1");
    let (code, out) = h.export("adult1", "long", &[]);
    assert_eq!(code, 0);
    let stream = lines(&out.join("records.ndjson"));
    let trailer = stream.last().unwrap();
    assert_eq!(trailer["complete"], true);
    assert_eq!(trailer["counts"]["Communication"], 317);
    // 100 three times, then 17: the short page ends it, and its cursor is
    // not followed (Salve fails a request past the end). The other
    // conversation is one request.
    assert_eq!(h.count("patient GetConversationMessages"), 5);
    assert!(skips(trailer).is_empty(), "{:?}", skips(trailer));
}

#[test]
fn a_conversation_of_exactly_one_full_page_ends_on_the_empty_second() {
    let h = H::new(Scenario {
        long_conversation: Some(100),
        ..Scenario::default()
    });
    h.signed_in("adult1");
    let (code, out) = h.export("adult1", "exact", &[]);
    assert_eq!(code, 0);
    let stream = lines(&out.join("records.ndjson"));
    let trailer = stream.last().unwrap();
    assert_eq!(trailer["counts"]["Communication"], 100);
    // A full page, the empty one, and the other conversation's.
    assert_eq!(h.count("patient GetConversationMessages"), 3);
    assert!(skips(trailer).is_empty(), "{:?}", skips(trailer));
}

#[test]
fn the_conversation_list_is_read_a_full_page_at_a_time() {
    let h = H::new(Scenario {
        more_conversations: Some(120),
        ..Scenario::default()
    });
    h.signed_in("adult1");
    let (code, out) = h.export("adult1", "many", &[]);
    assert_eq!(code, 0);
    let stream = lines(&out.join("records.ndjson"));
    let trailer = stream.last().unwrap();
    assert_eq!(trailer["counts"]["Communication"], 3);
    // 122 conversations: a page of 100, then 22.
    assert_eq!(h.count("patient GetConversations"), 2);
    assert_eq!(h.count("patient GetConversationMessages"), 122);
    assert!(skips(trailer).is_empty(), "{:?}", skips(trailer));
}

#[test]
fn a_conversation_salve_fails_costs_only_its_own_messages() {
    let h = H::new(Scenario {
        broken_conversation: true,
        ..Scenario::default()
    });
    h.signed_in("adult1");
    let (code, out) = h.export("adult1", "broken", &[]);
    assert_eq!(code, 0);
    let stream = lines(&out.join("records.ndjson"));
    let trailer = stream.last().unwrap();
    assert_eq!(trailer["complete"], true);
    assert_eq!(trailer["counts"]["Communication"], 3);
    assert_eq!(
        skips(trailer),
        vec![(
            "upstream".to_string(),
            "GetConversationMessages?conversationId=7009".to_string()
        )]
    );
}

#[test]
fn a_sign_in_waits_while_salve_brings_the_clinics_records_in() {
    let h = H::new(Scenario {
        sync_after: Some(3),
        ..Scenario::default()
    });
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
    assert_eq!(
        h.run(&["auth", "login", "--profile", "adult1", "--from-env", SIGN_IN_VAR]),
        3
    );
    assert_eq!(h.run(&["auth", "login", "--profile", "adult1", "--code", CODE]), 0);
    let reads = h.stub.log().iter().filter(|l| *l == "app GetPatientAndClinic").count();
    assert_eq!(reads, 4, "three answered AwaitingSync, the fourth the records");
    assert_eq!(h.stub.codes_sent(), 1, "one code, however long the wait");
    assert!(h.store().get(&h.key("adult1")).unwrap().is_some());
}

#[test]
fn a_sign_out_salve_does_not_confirm_still_removes_the_sign_in() {
    let h = H::new(Scenario {
        revoke_unsupported: true,
        ..Scenario::default()
    });
    h.signed_in("adult1");
    assert_eq!(h.run(&["auth", "logout", "--profile", "adult1", "--json"]), 0);
    assert!(h.store().get(&h.key("adult1")).unwrap().is_none());
    assert_eq!(h.run(&["auth", "status", "--profile", "adult1"]), 0);
}

#[test]
fn profiles_and_reset() {
    let h = H::new(Scenario::default());
    h.signed_in("adult1");
    assert_eq!(h.run(&["profiles", "add", "adult2"]), 0);
    assert_eq!(h.run(&["profiles", "add", "adult2"]), 2, "adding one again is refused");
    assert_eq!(h.run(&["profiles", "add", "Adult 2"]), 2);
    assert_eq!(h.run(&["profiles", "list"]), 0);
    assert_eq!(h.run(&["orgs", "list", "--json"]), 0);
    // No profile, or one not configured: exit 2.
    assert_eq!(h.run(&["patients", "list"]), 2);
    assert_eq!(h.run(&["patients", "list", "--profile", "adult9"]), 2);
    // A command that needs no sign-in takes no --profile.
    assert_eq!(h.run(&["profiles", "list", "--profile", "adult1"]), 2);
    assert_eq!(h.run(&["profiles", "remove", "adult1", "--force"]), 0);
    assert!(h.entries().is_empty());
    assert_eq!(h.run(&["profiles", "remove", "adult1", "--force"]), 2);
    h.signed_in("adult3");
    assert_eq!(h.run(&["auth", "reset"]), 6);
    assert_eq!(h.run(&["auth", "reset", "--force"]), 0);
    assert!(h.store().get(&h.key("adult3")).unwrap().is_none());
}

/// `auth reset`'s document is the family's `auth-reset/v1`: `entries_removed`,
/// with `sessions_removed` kept for this version (deprecated),
/// `ended_at_provider`, and the command to sign in again, which its text says
/// too.
#[test]
fn a_reset_says_the_shared_fields() {
    let h = H::new(Scenario::default());
    h.signed_in("adult1");
    let stored = h.entries().len();
    assert!(stored > 0);
    let v = salve::auth::reset_done(&h.store()).unwrap();
    assert_eq!(v["schema"], "auth-reset/v1", "{v}");
    assert_eq!(v["entries_removed"], stored, "{v}");
    assert_eq!(v["sessions_removed"], v["entries_removed"], "{v}");
    assert_eq!(v["ended_at_provider"], false, "{v}");
    let remedy = "sign in again: `salve auth login --profile <NAME> --op-item op://VAULT/ITEM` (or \
                  `--stdin`, or `--browser`)";
    assert_eq!(v["remedy"], remedy, "{v}");
    assert!(h.entries().is_empty());
    assert_eq!(
        salve::auth::reset_text(&v),
        format!(
            "reset: {stored} stored sign-in(s) and the vault's key removed; Salve was not told, so \
             each stays live there until it lapses; {remedy}"
        )
    );
}

/// `auth key` returns its report's exit code through `run`: 0 for the key, 1
/// for a vault whose key is gone. It takes no `--profile`.
#[test]
fn auth_key_returns_its_code_through_run() {
    let h = H::new(Scenario::default());
    h.signed_in("adult1");
    assert_eq!(h.outcome(&["auth", "key", "--no-dialog"]).unwrap(), 0);
    let lost: Arc<dyn KeyStore> = Arc::new(MemoryKeys::new());
    let code = outcome_in(&h.dir, lost, &h.stub.origin(), &["auth", "key", "--no-dialog"]);
    assert_eq!(code.unwrap(), 1);
    let e = h.outcome(&["auth", "key", "--profile", "adult1"]).unwrap_err();
    assert_eq!(e.exit_code(), 2, "{e}");
    assert!(e.to_string().contains("--profile"), "{e}");
}

/// Salve's pool tracks devices: a sign-in confirms the device it names, as
/// Salve's web app does, and a renewal names that device. Without both,
/// Cognito answers "Invalid Refresh Token".
#[test]
fn a_sign_in_confirms_its_device_and_a_renewal_names_it() {
    let h = H::new(Scenario {
        short_tokens: true,
        ..Scenario::default()
    });
    h.signed_in("adult1");
    assert_eq!(h.stub.confirms(), 1);
    let bodies: Vec<Value> = h
        .stub
        .cognito_bodies()
        .iter()
        .map(|b| serde_json::from_str(b).unwrap())
        .collect();
    let confirm = bodies
        .iter()
        .find(|b| b.get("DeviceSecretVerifierConfig").is_some())
        .unwrap();
    let device = confirm["DeviceKey"].as_str().unwrap().to_string();
    assert!(confirm["AccessToken"].is_string() && confirm["DeviceName"].is_string());
    let config = confirm["DeviceSecretVerifierConfig"].as_object().unwrap();
    let mut keys: Vec<&str> = config.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(
        keys,
        ["PasswordVerifier", "Salt"],
        "the device's password never leaves salve"
    );
    assert_eq!(h.run(&["auth", "status", "--check", "--profile", "adult1"]), 0);
    assert_eq!(h.stub.refreshes(), 1, "the renewal was taken");
    let renewal: Value = serde_json::from_str(h.stub.cognito_bodies().last().unwrap()).unwrap();
    assert_eq!(renewal["AuthParameters"]["DEVICE_KEY"], device.as_str());
}

/// A pool that tracks no devices: nothing to confirm, and a renewal names
/// no device.
#[test]
fn a_pool_without_devices_renews_without_naming_one() {
    let h = H::new(Scenario {
        short_tokens: true,
        untracked_devices: true,
        ..Scenario::default()
    });
    h.signed_in("adult1");
    assert_eq!(h.stub.confirms(), 0);
    assert_eq!(h.run(&["auth", "status", "--check", "--profile", "adult1"]), 0);
    assert_eq!(h.stub.refreshes(), 1);
    let renewal: Value = serde_json::from_str(h.stub.cognito_bodies().last().unwrap()).unwrap();
    assert!(renewal["AuthParameters"].get("DEVICE_KEY").is_none());
}

/// A device Salve would not confirm: the sign-in is still stored (it works
/// for an hour), and its renewal is then refused, exit 3, as on Salve.
#[test]
fn a_device_salve_would_not_confirm_lasts_until_its_first_renewal() {
    let h = H::new(Scenario {
        short_tokens: true,
        confirm_device_fails: true,
        ..Scenario::default()
    });
    h.signed_in("adult1");
    assert_eq!(h.stub.confirms(), 0);
    let (code, _) = h.export("adult1", "unconfirmed", &[]);
    assert_eq!(code, 3);
    assert_eq!(h.stub.refreshes(), 0, "Cognito refused the renewal");
}

/// `auth logout` removes the device the sign-in confirmed, then revokes the
/// sign-in: forgetting takes a live access token, which revoking ends.
#[test]
fn logout_forgets_the_device_then_revokes_the_sign_in() {
    let h = H::new(Scenario::default());
    h.signed_in("adult1");
    assert_eq!(h.run(&["auth", "logout", "--profile", "adult1"]), 0);
    assert_eq!((h.stub.forgets(), h.stub.revokes(), h.stub.refreshes()), (1, 1, 0));
    let log = h.stub.log();
    let at = |entry: &str| log.iter().position(|l| l.starts_with(entry)).unwrap();
    assert!(at("cognito ForgetDevice") < at("cognito RevokeToken"));
    assert!(!h.stub.holds_sign_in());
}

/// With the access token lapsed, logout renews it once to forget the device.
#[test]
fn logout_with_lapsed_tokens_renews_them_to_forget_the_device() {
    let h = H::new(Scenario {
        short_tokens: true,
        ..Scenario::default()
    });
    h.signed_in("adult1");
    assert_eq!(h.run(&["auth", "logout", "--profile", "adult1"]), 0);
    assert_eq!((h.stub.refreshes(), h.stub.forgets(), h.stub.revokes()), (1, 1, 1));
}

/// `auth login --overwrite` ends the sign-in it replaces at Salve, its
/// device first, so each re-sign-in leaves one device listed, not one more.
#[test]
fn a_sign_in_that_replaces_another_ends_the_old_one_at_salve() {
    let h = H::new(Scenario::default());
    h.signed_in("adult1");
    let again = [
        "auth",
        "login",
        "--profile",
        "adult1",
        "--from-env",
        SIGN_IN_VAR,
        "--overwrite",
    ];
    assert_eq!(h.run(&again), 3);
    assert_eq!(h.run(&["auth", "login", "--profile", "adult1", "--code", CODE]), 0);
    assert_eq!((h.stub.confirms(), h.stub.forgets(), h.stub.revokes()), (2, 1, 1));
    assert_eq!(h.export("adult1", "after", &[]).0, 0, "the new sign-in reads on");
}

const RENEWAL: &str = "cognito InitiateAuth:REFRESH_TOKEN_AUTH";
const ACCOUNT: &str = "app GetPatientAndClinic";

/// The stub signs in with no code, and every token needs renewing.
fn short() -> H {
    H::new(Scenario {
        no_mfa: true,
        short_tokens: true,
        ..Scenario::default()
    })
}

fn login(profile: &str) -> [&str; 6] {
    ["auth", "login", "--profile", profile, "--from-env", SIGN_IN_VAR]
}

/// What v0.1.2 wrote (`fixtures/written-by-v0.1.2.json`) is read with no
/// sign-in and no new key, and a rename moves none of it. The config keeps
/// the shape v0.1.2 reads until then.
#[test]
fn what_v0_1_2_stored_works_without_a_new_sign_in() {
    let h = H::new(Scenario::default());
    let old: Value = serde_json::from_str(include_str!("fixtures/written-by-v0.1.2.json")).unwrap();
    std::fs::write(h.config(), old["config"].to_string()).unwrap();
    std::fs::create_dir_all(h.dir.join("vault")).unwrap();
    for (file, sealed) in old["vault"].as_object().unwrap() {
        let bytes = STANDARD.decode(sealed.as_str().unwrap()).unwrap();
        std::fs::write(h.dir.join("vault").join(file), bytes).unwrap();
    }
    let key = Secret::new(old["vault_key"].as_str().unwrap());
    h.keys.set("vault-key", &key).unwrap();
    let files = h.entries();
    assert_eq!(files.len(), 3, "two sign-ins, and adult2's waiting one");
    let patient = |profile: &str| {
        let key = h.settings(profile).key(&h.stored(profile)).unwrap();
        h.store().get(&key).unwrap().map(|s| s.patient_id)
    };

    assert_eq!(h.run(&["patients", "list", "--profile", "adult1"]), 0);
    assert_eq!(h.run(&["auth", "status", "--profile", "adult2"]), 0);
    assert_eq!(patient("adult1").as_deref(), Some("100301"));
    assert_eq!(patient("adult2").as_deref(), Some("100302"));
    assert!(h.waiting("adult2") && !h.waiting("adult1"));
    assert_eq!(h.settings("adult1").label.as_deref(), Some("kid1"));
    let config = || std::fs::read_to_string(h.config()).unwrap();
    assert!(!config().contains(NEWER_KEY) && !config().contains("storage_name"));

    // adult2's label was its name's default, and stays.
    assert_eq!(h.run(&["profiles", "rename", "adult2", "home"]), 0);
    assert_eq!(h.run(&["patients", "list", "--profile", "home"]), 0);
    assert_eq!(patient("home").as_deref(), Some("100302"));
    assert!(h.waiting("home"));
    assert_eq!(h.entries(), files);
    assert_eq!(h.keys.writes(), 1, "the key stays the one v0.1.2 made");
    assert!(config().contains(NEWER_KEY));
}

/// A rename is one config write; a profile removed and added again starts
/// signed out, and what a removal outside salve left is listed, ended at
/// Salve and removed by its storage name.
#[test]
fn a_profile_keeps_its_sign_in_through_a_rename_and_no_later_one_finds_it() {
    let h = H::new(Scenario::default());
    h.signed_in("adult1");
    let first = h.key("adult1");
    assert!(first.to_string().starts_with("adult1."), "{first}");
    assert_eq!(h.run(&["profiles", "rename", "adult1", "home"]), 0);
    assert_eq!(h.run(&["documents", "list", "--profile", "home"]), 0);
    assert_eq!(h.run(&["documents", "list", "--profile", "adult1"]), 2);
    assert_eq!(h.run(&["profiles", "rename", "home", "adult1"]), 0);

    // Parked before its profile goes: no leftover, and gone with the rest.
    assert_eq!(h.run(&[&login("adult1")[..], &["--overwrite"]].concat()), 3);
    let again = |c: &mut Config| {
        assert!(c.profiles.remove(&name("adult1")) && c.profiles.add(name("adult1")));
        Ok(())
    };
    h.config_store().update(again).unwrap();
    assert_eq!(h.run(&["patients", "list", "--profile", "adult1"]), 3);
    assert!(!h.waiting("adult1"));
    assert_eq!(h.run(&login("adult1")), 3);
    assert_eq!(h.run(&["auth", "login", "--profile", "adult1", "--code", CODE]), 0);
    assert_eq!(h.entries().len(), 3);
    let left = first.profile.storage().as_str();
    assert_eq!(h.run(&["profiles", "leftovers"]), 0);
    assert_eq!(h.ended(), (2, 0, 0));
    assert_eq!(h.run(&["profiles", "leftovers", "--remove", left, "--force"]), 0);
    assert_eq!(h.ended(), (2, 1, 1));
    assert_eq!(h.entries().len(), 1);
    assert_eq!(h.run(&["profiles", "leftovers", "--remove", "pending", "--force"]), 4);
    assert_eq!(h.run(&["documents", "list", "--profile", "adult1"]), 0);
}

/// `profiles remove` ends the sign-in at Salve, as `auth logout` does, while
/// it is still stored; another profile's stays.
#[test]
fn a_removal_ends_the_sign_in_at_salve() {
    let h = H::new(Scenario {
        no_mfa: true,
        ..Scenario::default()
    });
    for profile in ["adult1", "adult2"] {
        assert_eq!(h.run(&["profiles", "add", profile]), 0);
        assert_eq!(h.run(&login(profile)), 0);
    }
    let (vault, before) = (h.dir.join("vault"), h.entries());
    let (tell, left) = mpsc::channel();
    h.stub.meanwhile("cognito RevokeToken:", move || {
        let left = std::fs::read_dir(vault).unwrap().filter(is_entry).count();
        let _ = tell.send(left);
    });
    assert_eq!(h.run(&["profiles", "remove", "adult1", "--force"]), 0);
    assert_eq!(h.ended(), (2, 1, 1));
    assert_eq!(left.try_recv(), Ok(2), "ended while it is stored");
    let after = h.entries();
    assert_eq!(after.len(), 1);
    assert!(before.contains(&after[0]));
    assert_eq!(h.run(&["documents", "list", "--profile", "adult2"]), 0);
}

fn is_entry(file: &std::io::Result<std::fs::DirEntry>) -> bool {
    !file.as_ref().unwrap().file_name().to_string_lossy().starts_with('.')
}

/// With the vault's key lost, `auth logout` and `profiles remove` still take
/// the profile's entries, found by its settings. With the keychain out of
/// reach they change nothing: the tokens can be ended later.
#[test]
fn a_profile_goes_without_the_vaults_key() {
    let h = H::new(Scenario::default());
    for profile in ["adult1", "adult2", "adult3"] {
        h.signed_in(profile);
    }
    let (entries, config) = (h.entries(), std::fs::read(h.config()).unwrap());
    h.keys.cut_off();
    assert_eq!(h.run(&["profiles", "remove", "adult1", "--force"]), 5);
    assert_eq!(h.run(&["auth", "logout", "--profile", "adult2"]), 5);
    assert_eq!(h.entries(), entries);
    assert_eq!(std::fs::read(h.config()).unwrap(), config);
    assert_eq!(h.ended(), (3, 0, 0));

    h.keys.reconnect();
    h.keys.forget();
    assert_eq!(h.run(&["profiles", "remove", "adult1", "--force"]), 0);
    assert_eq!(h.entries().len(), 2);
    assert_eq!(h.run(&["auth", "logout", "--profile", "adult2"]), 0);
    assert_eq!(h.entries().len(), 1);
    let left: Vec<String> = h.profiles().names().map(|n| n.to_string()).collect();
    assert_eq!(left, ["adult2", "adult3"]);
    assert_eq!(h.ended(), (3, 0, 0), "nothing could be read to end");
}

/// A sign-in that ends after its profile was removed stores nothing, added
/// again under the name or not, and is ended at Salve. One whose profile was
/// renamed stores for it.
#[test]
fn a_sign_in_stores_only_for_the_profile_it_started_for() {
    let h = H::new(Scenario {
        no_mfa: true,
        ..Scenario::default()
    });
    for (n, added_again) in [(1, false), (2, true)] {
        assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
        let config = h.config_store();
        h.stub.meanwhile(ACCOUNT, move || {
            let gone = |c: &mut Config| {
                assert!(c.profiles.remove(&name("adult1")));
                Ok(added_again && c.profiles.add(name("adult1")))
            };
            config.update(gone).unwrap();
        });
        assert_eq!(h.run(&login("adult1")), 1, "added again: {added_again}");
        assert!(h.entries().is_empty());
        assert_eq!(h.ended(), (n, n, n));
        assert!(!h.stub.holds_sign_in());
    }
    assert_eq!(h.settings("adult1").clinic_id, None, "nor any settings");

    let config = h.config_store();
    h.stub.meanwhile(ACCOUNT, move || {
        let renamed = |c: &mut Config| c.profiles.rename(&name("adult1"), &name("home"));
        config.update(renamed).unwrap();
    });
    assert_eq!(h.run(&login("adult1")), 0);
    assert_eq!(h.settings("home").clinic_id.as_deref(), Some(CLINIC_ID));
    assert_eq!(h.run(&["patients", "list", "--profile", "home"]), 0);
}

/// Two sign-ins of one profile that overlap. Under different labels the first
/// to finish is kept, and the other refused and ended at Salve; under one
/// label the last is kept and the one it replaced ended. Either way a
/// sign-out leaves nothing in the vault or at Salve.
#[test]
fn overlapping_sign_ins_leave_one_entry() {
    for (label, code) in [("kid1", 2), ("kid2", 0)] {
        let h = H::new(Scenario {
            no_mfa: true,
            ..Scenario::default()
        });
        assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
        let second = h.meanwhile(ACCOUNT, &[&login("adult1")[..], &["--label", "kid2"]].concat());
        let first = [&login("adult1")[..], &["--label", label]].concat();
        assert_eq!((h.run(&first), second.try_recv()), (code, Ok(0)), "{label}");
        assert_eq!(h.entries().len(), 1);
        assert_eq!(h.settings("adult1").label.as_deref(), Some("kid2"));
        assert_eq!(h.ended(), (2, 1, 1));
        assert_eq!(h.run(&["documents", "list", "--profile", "adult1"]), 0);
        assert_eq!(h.run(&["auth", "logout", "--profile", "adult1"]), 0);
        assert!(h.entries().is_empty() && !h.stub.holds_sign_in());
    }
}

/// A sign-in that Salve answers and the vault does not take: the profile
/// keeps the one it had, settings included, and the new one ends at Salve.
#[test]
fn a_sign_in_that_does_not_store_leaves_the_one_before() {
    let h = H::new(Scenario {
        no_mfa: true,
        ..Scenario::default()
    });
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
    assert_eq!(h.run(&login("adult1")), 0);
    let other_clinic = |id: &str| {
        let set = |c: &mut Config| {
            let mut s: LoginSettings = c.profiles.settings(&name("adult1"))?;
            s.clinic_id = Some(id.into());
            c.profiles.set_settings(&name("adult1"), &s)
        };
        h.config_store().update(set).unwrap();
    };
    // The account read another clinic before.
    let held = h.store().get(&h.key("adult1")).unwrap().unwrap();
    let file = h.dir.join("vault").join(&h.entries()[0]);
    h.store().delete(&h.key("adult1")).unwrap();
    other_clinic("clinic-0002");
    let before = h.settings("adult1").key(&h.stored("adult1")).unwrap();
    h.store().put(&before, &held).unwrap();

    let again = [&login("adult1")[..], &["--overwrite"]].concat();
    // Nothing can be written where the new entry goes.
    let at = file.clone();
    h.stub.meanwhile(ACCOUNT, move || std::fs::create_dir(at).unwrap());
    assert_eq!(h.run(&again), 1);
    std::fs::remove_dir(&file).unwrap();
    assert_eq!(h.ended(), (2, 1, 1));
    assert_eq!(h.settings("adult1").clinic_id.as_deref(), Some("clinic-0002"));
    let kept = h.store().get(&before).unwrap().unwrap();
    assert_eq!(kept.refresh_token.expose(), held.refresh_token.expose());
    assert_eq!(h.run(&["documents", "list", "--profile", "adult1"]), 0);

    // And one that does: the old clinic's entry goes, ended at Salve.
    let ended = h.stub.revokes();
    assert_eq!(h.run(&again), 0);
    assert_eq!(h.settings("adult1").clinic_id.as_deref(), Some(CLINIC_ID));
    assert_eq!(h.entries().len(), 1);
    assert_eq!(h.stub.revokes(), ended + 1);
    assert_eq!(h.run(&["documents", "list", "--profile", "adult1"]), 0);
}

/// The label is part of the sign-in's entry: it changes only with none
/// stored, so no entry is left that the settings do not name.
#[test]
fn a_label_changes_after_a_sign_out_only() {
    let h = H::new(Scenario {
        no_mfa: true,
        ..Scenario::default()
    });
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
    assert_eq!(h.run(&login("adult1")), 0);
    let relabel = [&login("adult1")[..], &["--label", "kid1", "--overwrite"]].concat();
    assert_eq!(h.run(&relabel), 2);
    assert_eq!(h.stub.sign_ins(), 1);
    assert_eq!(h.run(&["auth", "logout", "--profile", "adult1"]), 0);
    assert_eq!(h.run(&relabel), 0);
    assert_eq!(h.settings("adult1").label.as_deref(), Some("kid1"));
    assert_eq!(h.run(&["profiles", "remove", "adult1", "--force"]), 0);
    assert!(h.entries().is_empty());
}

/// A sign-in waiting on its code goes with `auth logout`, for a profile that
/// never finished one too.
#[test]
fn a_logout_drops_a_waiting_sign_in() {
    let h = H::new(Scenario::default());
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
    assert_eq!(h.run(&login("adult1")), 3);
    assert!(h.waiting("adult1"));
    assert_eq!(h.run(&["auth", "logout", "--profile", "adult1"]), 0);
    assert!(h.entries().is_empty());
}

/// `auth status --check` says whether Salve still takes the sign-in. A
/// keychain that does not give the key when the renewal stores the new tokens
/// says nothing of that: the command's error is the keychain's, and no status
/// is printed (it is printed only on success), so nothing reads "not valid".
/// The key's id moving stands in for another run that made the key again,
/// which makes this run read the keychain for the write.
#[test]
fn a_check_whose_keychain_refuses_is_not_a_sign_in_that_lapsed() {
    let cases = [
        (1, Some(Refusal::Denied), Reason::KeyNotRead),
        (3, Some(Refusal::Refused), Reason::KeyNotRead),
        (5, None, Reason::KeychainUnreachable),
    ];
    for (code, refusal, reason) in cases {
        let h = short();
        assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
        assert_eq!(h.run(&login("adult1")), 0);
        let (keys, id) = (h.keys.clone(), h.dir.join("vault").join(".key.id"));
        h.stub.meanwhile(RENEWAL, move || {
            std::fs::write(&id, "0123456789abcdef0123456789abcdef").unwrap();
            match refusal {
                Some(how) => keys.refuse(how),
                None => keys.cut_off(),
            }
        });
        let e = h
            .outcome(&["auth", "status", "--check", "--profile", "adult1", "--json"])
            .unwrap_err();
        assert_eq!((e.exit_code(), e.reason()), (code, Some(reason)), "{e}");
        assert_eq!(h.stub.refreshes(), 1);
        h.keys.reconnect();
    }
}

/// A check during which the profile was signed in to another account is that
/// change (`sign_in_changed`), not a sign-in Salve no longer takes: the
/// other sign-in ends this run's, so its query is refused, and the renewal
/// finds the other patient stored.
#[test]
fn a_check_whose_profile_changed_account_says_so() {
    let h = H::new(Scenario {
        no_mfa: true,
        ..Scenario::default()
    });
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
    assert_eq!(h.run(&login("adult1")), 0);
    let (store, key) = (h.store(), h.key("adult1"));
    let (dir, keys, stub) = (h.dir.clone(), h.keys.clone(), h.stub.origin());
    h.stub.meanwhile("app GetPatientId", move || {
        // `auth login --overwrite` with another patient's account.
        let again = [&login("adult1")[..], &["--overwrite"]].concat();
        outcome_in(&dir, keys, &stub, &again).unwrap();
        let mut other = store.get(&key).unwrap().unwrap();
        other.patient_id = "100999".into();
        store.put(&key, &other).unwrap();
    });
    let e = h
        .outcome(&["auth", "status", "--check", "--profile", "adult1", "--json"])
        .unwrap_err();
    assert_eq!((e.exit_code(), e.reason()), (3, Some(SIGN_IN_CHANGED)), "{e}");
}

/// A renewal whose profile goes meanwhile puts nothing back, with the name
/// added again or not.
#[test]
fn a_renewal_stores_nothing_for_a_removed_profile() {
    for added_again in [false, true] {
        let h = short();
        assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
        assert_eq!(h.run(&login("adult1")), 0);
        let (config, vault) = (h.config_store(), h.dir.join("vault"));
        h.stub.meanwhile(RENEWAL, move || {
            let gone = |c: &mut Config| {
                assert!(c.profiles.remove(&name("adult1")));
                Ok(added_again && c.profiles.add(name("adult1")))
            };
            config.update(gone).unwrap();
            for file in std::fs::read_dir(vault).unwrap().filter(is_entry) {
                std::fs::remove_file(file.unwrap().path()).unwrap();
            }
        });
        assert_ne!(h.run(&["auth", "status", "--check", "--profile", "adult1"]), 0);
        assert_eq!(h.stub.refreshes(), 1);
        assert!(h.entries().is_empty(), "added again: {added_again}");
    }
}

/// Two runs that find the same lapsing tokens renew them once: the second
/// waits for the lock and takes what the first stored.
#[test]
fn a_renewal_another_run_made_is_used() {
    use salve::live::{unix_now, Live};
    use salve::pull::Reader;
    let h = H::new(Scenario {
        no_mfa: true,
        ..Scenario::default()
    });
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
    assert_eq!(h.run(&login("adult1")), 0);
    let (store, key) = (h.store(), h.key("adult1"));
    let read = || store.get(&key).unwrap().unwrap();
    let profiles = || Ok(h.profiles());
    let first = Live::new(&store, key.clone(), read(), &profiles, &unix_now).unwrap();
    let second = Live::new(&store, key.clone(), read(), &profiles, &unix_now).unwrap();
    h.stub.expire_ids();
    for run in [&first, &second] {
        run.query(&salve::queries::PATIENT_ID, &serde_json::json!({})).unwrap();
    }
    assert_eq!(h.stub.refreshes(), 1);
}

/// Salve texting a code refuses nothing; a wrong code is a refusal.
#[test]
fn a_texted_code_is_no_refusal() {
    let h = H::new(Scenario::default());
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
    let texted = h.outcome(&login("adult1")).unwrap_err();
    assert!(texted.message().contains("texted a code"), "{texted}");
    assert_eq!(texted.reason(), None);
    let wrong = ["auth", "login", "--profile", "adult1", "--code", "000000"];
    let refused = h.outcome(&wrong).unwrap_err();
    assert_eq!(refused.reason(), Some(Reason::CredentialRefused));
}

/// A keychain that holds the vault's key and does not give it: the read fails
/// as it does when the person denies the dialog, or it hangs on a dialog that
/// nobody answers.
struct Refuses {
    keys: Arc<MemoryKeys>,
    denial: Option<fn() -> CliError>,
}

impl KeyStore for Refuses {
    fn get(&self, account: &str) -> Result<Option<Secret>, CliError> {
        if let Some(denial) = self.denial {
            return Err(denial());
        }
        std::thread::sleep(KEY_WAIT * 3);
        self.keys.get(account)
    }
    fn set(&self, account: &str, value: &Secret) -> Result<(), CliError> {
        self.keys.set(account, value)
    }
    fn delete(&self, account: &str) -> Result<bool, CliError> {
        self.keys.delete(account)
    }
}

/// A key that is refused or out of reach is not a lost one: each command that
/// would end or replace a sign-in stops with nothing deleted and nothing
/// sent, and works once the keychain answers.
#[test]
fn a_keychain_that_refuses_stops_a_removal_with_nothing_changed() {
    let h = H::new(Scenario {
        no_mfa: true,
        ..Scenario::default()
    });
    for profile in ["adult1", "adult2"] {
        assert_eq!(h.run(&["profiles", "add", profile]), 0);
        assert_eq!(h.run(&login(profile)), 0);
    }
    // adult2's sign-in becomes a leftover.
    let left = h.stored("adult2").storage().to_string();
    let gone = |c: &mut Config| Ok(c.profiles.remove(&name("adult2")));
    assert!(h.config_store().update(gone).unwrap());
    // adult3 has none, beside adult1's: it could not be stored either.
    assert_eq!(h.run(&["profiles", "add", "adult3"]), 0);
    let commands: [Vec<&str>; 5] = [
        [&login("adult1")[..], &["--overwrite"]].concat(),
        login("adult3").to_vec(),
        vec!["auth", "logout", "--profile", "adult1"],
        vec!["profiles", "remove", "adult1", "--force"],
        vec!["profiles", "leftovers", "--remove", &left, "--force"],
    ];
    // How cli-common's own stand-in refuses (`MemoryKeys::refuse`): a denial
    // (exit 1), macOS's refusal (exit 3, `key_not_read`), and a dialog nobody
    // answers past salve's wait (exit 3); then a keychain out of reach (exit 5).
    let unanswered: Arc<dyn KeyStore> = Arc::new(Refuses {
        keys: h.keys.clone(),
        denial: None,
    });
    let refusals = [
        (1, Some(Refusal::Denied), h.keys.clone() as Arc<dyn KeyStore>),
        (3, Some(Refusal::Refused), h.keys.clone()),
        (3, None, unanswered),
        (5, None, h.keys.clone()),
    ];
    let state = || (h.entries(), std::fs::read(h.config()).unwrap(), h.stub.log().len());
    let before = state();
    for (code, refusal, keys) in refusals {
        match (code, refusal) {
            (5, _) => h.keys.cut_off(),
            (_, Some(how)) => h.keys.refuse(how),
            _ => {}
        }
        for command in &commands {
            let e = outcome_in(&h.dir, keys.clone(), &h.stub.origin(), command).unwrap_err();
            assert_eq!(e.exit_code(), code, "{command:?}: {e}");
            if code < 5 {
                assert_eq!(e.reason(), Some(Reason::KeyNotRead), "{command:?}: {e}");
            }
            assert_eq!(state(), before, "{code} {command:?}");
        }
        h.keys.reconnect();
    }
    h.keys.reconnect();
    for command in &commands[3..] {
        assert_eq!(h.run(command), 0, "{command:?}");
    }
    assert_eq!(h.ended(), (2, 2, 2));
    assert!(h.entries().is_empty());
}

/// A stored sign-in that is damaged (it does not decrypt into a session) is the
/// other case: lost, not refused. `auth status` names it, and `auth logout`
/// deletes it without telling Salve, which it cannot read to tell.
#[test]
fn a_damaged_sign_in_is_lost_not_refused() {
    let h = H::new(Scenario::default());
    h.signed_in("adult1");
    let key = h.key("adult1");
    Vault::new(h.keys.clone(), h.dir.join("vault"))
        .put(&key.to_string(), &Secret::new("not a session"))
        .unwrap();
    match h.store().held(&key) {
        Ok(Held::Lost(e)) => assert_eq!(e.reason(), Some(Reason::CredentialUnreadable), "{e}"),
        Ok(_) => panic!("a damaged entry read as something else"),
        Err(e) => panic!("a damaged entry is an error: {e}"),
    }
    assert_eq!(h.run(&["auth", "status", "--profile", "adult1"]), 0);
    let sent = h.stub.log().len();
    assert_eq!(h.run(&["auth", "logout", "--profile", "adult1"]), 0);
    assert!(h.entries().is_empty());
    assert_eq!(h.stub.log().len(), sent, "nothing was sent for it");
}

/// A command that cannot ask says so before it reads anything: no dialog, no
/// request, nothing changed.
#[test]
fn a_run_that_cannot_ask_reads_no_key() {
    let h = H::new(Scenario::default());
    h.signed_in("adult1");
    let keys: Arc<dyn KeyStore> = Arc::new(Refuses {
        keys: h.keys.clone(),
        denial: Some(|| panic!("the keychain was read")),
    });
    let before = (h.entries(), h.stub.log().len());
    // `--json` never asks, at a terminal too.
    for command in [
        &["--json", "auth", "reset"][..],
        &["--json", "profiles", "remove", "adult1"],
        &["--json", "profiles", "leftovers", "--remove", "adult9"],
    ] {
        assert_eq!(
            outcome_in(&h.dir, keys.clone(), &h.stub.origin(), command)
                .unwrap_err()
                .exit_code(),
            6,
            "{command:?}"
        );
    }
    assert_eq!((h.entries(), h.stub.log().len()), before);
}

/// An export stays with the patient it started with: when the profile is
/// signed in to another account in the middle of it, the stream ends
/// incomplete and has nothing of the other patient. Due a renewal or not, the
/// other sign-in's tokens are not used.
#[test]
fn a_run_never_goes_on_with_another_patients_sign_in() {
    for short_tokens in [false, true] {
        let h = H::new(Scenario {
            no_mfa: true,
            ..Scenario::default()
        });
        assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
        assert_eq!(h.run(&login("adult1")), 0);
        let (store, key) = (h.store(), h.key("adult1"));
        let (dir, keys, stub) = (h.dir.clone(), h.keys.clone(), h.stub.origin());
        h.stub.meanwhile("app GetDocuments", move || {
            // `auth login --overwrite` with another patient's account.
            let again = [&login("adult1")[..], &["--overwrite"]].concat();
            outcome_in(&dir, keys, &stub, &again).unwrap();
            let mut other = store.get(&key).unwrap().unwrap();
            other.patient_id = "100999".into();
            if short_tokens {
                other.expires_at = 1;
            }
            store.put(&key, &other).unwrap();
        });
        let before = h.stub.refreshes();
        let (code, out) = h.export("adult1", "swap", &[]);
        assert_eq!(code, 3);
        let stream = lines(&out.join("records.incomplete.ndjson"));
        assert_eq!(stream[0]["patient"]["id"], PATIENT_ID);
        let trailer = stream.last().unwrap();
        assert_eq!(trailer["complete"], false);
        assert!(
            trailer["error"].to_string().contains("another Salve account"),
            "{trailer}"
        );
        assert_eq!(h.stub.refreshes(), before);
        let log = h.stub.log();
        let last_login = log.iter().rposition(|l| l.contains("RespondToAuthChallenge")).unwrap();
        let after = log[last_login..]
            .iter()
            .filter(|l| l.starts_with("app Get") || l.starts_with("patient "));
        // What the sign-in itself reads of the account.
        let own = ["app GetPatientAndClinic", "app GetPatientId"];
        assert!(
            after.clone().all(|l| own.contains(&l.as_str())),
            "{:?}",
            after.collect::<Vec<_>>()
        );
        assert_eq!(h.store().get(&h.key("adult1")).unwrap().unwrap().patient_id, "100999");
    }
}

/// A sign-in that is stored while a sign-out or a removal waits for the refresh
/// lock is taken and ended too, under whatever label. A renewal of the sign-in
/// ended first is taken and not ended again: Salve would refuse it, and the
/// device would be reported as still listed.
#[test]
fn a_sign_out_takes_a_sign_in_stored_while_it_waits() {
    let logout = &["--json", "auth", "logout", "--profile", "adult1"][..];
    let remove = &["profiles", "remove", "adult1", "--force"][..];
    for (command, renewal) in [(logout, false), (logout, true), (remove, false), (remove, true)] {
        let h = H::new(Scenario {
            no_mfa: true,
            ..Scenario::default()
        });
        assert_eq!(h.run(&["profiles", "add", "spare"]), 0);
        assert_eq!(h.run(&login("spare")), 0);
        let second = h.store().get(&h.key("spare")).unwrap().unwrap();
        h.store().delete(&h.key("spare")).unwrap();
        assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
        assert_eq!(h.run(&login("adult1")), 0);
        let (store, key) = (h.store(), h.key("adult1"));
        let mut other = h.key("adult1");
        let mut stored = second;
        if renewal {
            let first = store.get(&key).unwrap().unwrap();
            stored.refresh_token = first.refresh_token;
            stored.access_token = first.access_token;
        } else {
            other.patient = "kid2".into();
        }
        let code = std::thread::scope(|s| {
            let held = store.lock.hold(|| {
                let (dir, keys, stub) = (h.dir.clone(), h.keys.clone(), h.stub.origin());
                let ending = s.spawn(move || outcome_in(&dir, keys, &stub, command).unwrap());
                let started = std::time::Instant::now();
                while store.contains(&key)? {
                    assert!(started.elapsed().as_secs() < 10, "nothing was removed");
                    std::thread::sleep(Duration::from_millis(5));
                }
                // What a sign-in that waited for this lock before it stores.
                h.config_store().update(|c: &mut Config| {
                    let mut now: LoginSettings = c.profiles.settings(&name("adult1"))?;
                    now.label = Some(other.patient.clone());
                    c.profiles.set_settings(&name("adult1"), &now)
                })?;
                store.put(&other, &stored)?;
                Ok(ending)
            });
            held.unwrap().join().unwrap()
        });
        assert_eq!(code, 0, "{command:?}");
        assert!(h.entries().is_empty());
        // The spare sign-in was never this profile's when a renewal is stored.
        let ended = if renewal { 1 } else { 2 };
        assert_eq!(h.ended(), (2, ended, ended), "{command:?}");
        assert_eq!(h.count("cognito ForgetDevice:"), ended, "{command:?}");
        assert_eq!(h.stub.holds_sign_in(), renewal, "{command:?}");
    }
}

/// A sign-in that finishes while a sign-out, or a removal, ends the one before:
/// it is taken with the lock held and ended too, so nothing is live at Salve
/// that is not stored.
#[test]
fn a_sign_in_stored_during_a_revoke_is_ended_too() {
    for command in [
        &["auth", "logout", "--profile", "adult1"][..],
        &["profiles", "remove", "adult1", "--force"],
    ] {
        let h = H::new(Scenario {
            no_mfa: true,
            ..Scenario::default()
        });
        assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
        assert_eq!(h.run(&login("adult1")), 0);
        let again = [&login("adult1")[..], &["--overwrite"]].concat();
        let sign_in = h.meanwhile("cognito RevokeToken:", &again);
        assert_eq!(h.run(command), 0);
        assert_eq!(sign_in.try_recv(), Ok(0), "{command:?}");
        assert!(h.entries().is_empty(), "{command:?}");
        assert!(!h.stub.holds_sign_in(), "{command:?}");
    }
}

/// `--code` with a keychain that refuses: the sign-in waits still, and the
/// same command finishes it. Nothing is sent, so no other code is texted.
#[test]
fn a_code_waits_for_a_keychain_that_refuses() {
    let h = H::new(Scenario::default());
    assert_eq!(h.run(&["profiles", "add", "adult1"]), 0);
    assert_eq!(h.run(&login("adult1")), 3);
    let code = ["auth", "login", "--profile", "adult1", "--code", CODE];
    let before = (h.entries(), h.stub.log().len());
    let unanswered: Arc<dyn KeyStore> = Arc::new(Refuses {
        keys: h.keys.clone(),
        denial: None,
    });
    for (exit, refusal, keys) in [
        (1, Some(Refusal::Denied), h.keys.clone() as Arc<dyn KeyStore>),
        (3, Some(Refusal::Refused), h.keys.clone()),
        (3, None, unanswered),
    ] {
        if let Some(how) = refusal {
            h.keys.refuse(how);
        }
        let e = outcome_in(&h.dir, keys, &h.stub.origin(), &code).unwrap_err();
        assert_eq!(e.exit_code(), exit, "{e}");
        assert_eq!(e.reason(), Some(Reason::KeyNotRead), "{e}");
        assert_eq!((h.entries(), h.stub.log().len()), before);
        h.keys.reconnect();
    }
    assert_eq!(h.run(&code), 0);
    assert_eq!(h.stub.codes_sent(), 1);
}

/// A removal that is interrupted once the sign-in is ended and not yet deleted
/// can be run again: the sign-in is still there to find.
#[test]
fn a_sign_in_is_ended_while_it_is_still_stored() {
    for command in [
        &["auth", "logout", "--profile", "adult1"][..],
        &["profiles", "remove", "adult1", "--force"],
    ] {
        let h = H::new(Scenario::default());
        h.signed_in("adult1");
        let (tell, stored) = mpsc::channel();
        let (store, key) = (h.store(), h.key("adult1"));
        h.stub.meanwhile("cognito ForgetDevice:", move || {
            let _ = tell.send(store.contains(&key).unwrap());
        });
        assert_eq!(h.run(command), 0);
        assert_eq!(stored.try_recv(), Ok(true), "{command:?}");
        assert!(h.entries().is_empty());
    }
}

/// With the vault's key lost nothing can be stored: a sign-in stops before it
/// sends anything, for a profile that has none beside another's too. Each
/// command that needs the key names `auth reset`.
#[test]
fn a_lost_key_stops_a_sign_in_and_names_the_way_out() {
    let h = H::new(Scenario {
        no_mfa: true,
        ..Scenario::default()
    });
    for profile in ["adult1", "adult3"] {
        assert_eq!(h.run(&["profiles", "add", profile]), 0);
    }
    assert_eq!(h.run(&login("adult1")), 0);
    h.keys.forget();
    let before = (h.entries(), h.stub.log().len());
    for command in [
        &login("adult1")[..],
        &login("adult3"),
        &["profiles", "leftovers"],
        &["profiles", "leftovers", "--remove", "adult9", "--force"],
    ] {
        let e = h.outcome(command).unwrap_err();
        assert_eq!(e.exit_code(), 1, "{command:?}: {e}");
        assert!(e.remedy().unwrap().starts_with("salve auth reset"), "{command:?}: {e}");
        assert_eq!((h.entries(), h.stub.log().len()), before, "{command:?}");
    }
}

/// The refresh lock is not had in time, and another sign-in was stored while
/// the first was being ended. The delete has gone through all the same, so both
/// are ended before the error, which says to run it again. That finishes it.
#[test]
fn a_removal_without_the_lock_ends_what_it_deleted() {
    for command in [
        &["auth", "logout", "--profile", "adult1"][..],
        &["profiles", "remove", "adult1", "--force"],
    ] {
        let h = H::new(Scenario {
            no_mfa: true,
            ..Scenario::default()
        });
        for profile in ["spare", "adult1"] {
            assert_eq!(h.run(&["profiles", "add", profile]), 0);
            assert_eq!(h.run(&login(profile)), 0);
        }
        let (store, spare, key) = (h.store(), h.key("spare"), h.key("adult1"));
        let second = store.get(&spare).unwrap().unwrap();
        store.delete(&spare).unwrap();
        h.stub
            .meanwhile("cognito RevokeToken:", move || store.put(&key, &second).unwrap());
        let held = h.store().lock.hold(|| Ok(h.outcome(command)));
        let e = held.unwrap().unwrap_err();
        assert_eq!(e.exit_code(), 5, "{command:?}: {e}");
        assert!(h.entries().is_empty(), "{command:?}");
        assert_eq!(h.ended(), (2, 2, 2), "{command:?}");
        assert!(!h.stub.holds_sign_in(), "{command:?}");
        assert_eq!(h.profiles().names().count(), 2, "{command:?}");
        assert_eq!(h.run(command), 0, "{command:?}");
    }
}
