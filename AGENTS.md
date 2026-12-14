# AGENTS.md — salve-cli

`salve` is a read-only CLI for Salve, the patient app fertility clinics give
their patients. It signs in as the patient (Amazon Cognito, SRP and a texted
code), reads the GraphQL APIs Salve's own web app calls, and emits FHIR for
the household's medical-records system (`records-stream/v1`, `medrec import
--from salve`). It conforms to piekstra-cli/1 and the `health-records/v1` and
`documents/v1` profiles, on the `pk-cli-*` crates from
[cli-common](https://github.com/piekstra/cli-common) and `pk-med-records`
from [medical-common](https://github.com/own-your-health/medical-common), which owns
the records stream, the export file and the profile's DTOs. Every `pk-cli-*`
stays on the cli-common tag medical-common pins.

## Layout

| File | Owns |
|---|---|
| `src/cli.rs` | the clap tree |
| `src/app.rs` | the commands, argument checks, output; `Env` (where sign-ins are kept, whether the run is hermetic, whether it may prompt, a stub's address and the config's lock folder), `Profiled` (what `profiles` removes) and `run`, which the in-process tests call |
| `src/auth.rs` | `auth login` (stdin, environment, 1Password, browser, `--code`), `status`, `logout`, `reset` (`reset_done`, `auth-reset/v1`'s shared fields); `LoginSettings`, the profile's clinic and label in config. `auth key` is in `src/app.rs`; it and `auth reset` refuse `--profile` |
| `src/srp.rs` | Cognito's SRP: the password's proof, never the password |
| `src/cognito.rs` | the Cognito calls: sign-in, the texted code, renewal, revocation, and how its errors map to exit codes |
| `src/endpoints.rs` | Salve's hosts, as constants, or a loopback stub's |
| `src/salve.rs` | the GraphQL client, the file links and downloads, `check_read`, and how answers map to exit codes |
| `src/queries.rs` | every query salve sends, as the web app writes it |
| `src/live.rs` | a stored sign-in as a reader: renews lapsing tokens under the refresh lock and writes them back |
| `src/session.rs` | `SessionStore`: a profile's sign-in in the vault, keyed `<storage name>/<clinic>/<label>`, the waiting sign-in's slot, and the refresh lock around every write; the only code that knows where they live |
| `src/model.rs` | Salve's answers, every field optional and lenient about its JSON type |
| `src/pull.rs` | `Reader`, the documents listing and the export: every list in order, both messagings, skips, `--since` |
| `src/fhir.rs` | the FHIR mapping, by hand |
| `docs/api.md` | the route decision, every call, and the traps |

## Medical data rules

These come from the household's plan and are not negotiable.

- The repository carries no personal data, in code, fixtures, docs, commits,
  pull requests or issues: no names, clinics the household uses, ids or real
  answers. Fixtures are synthetic (`tests/fixtures/salve/README.md`);
  `tests/no_personal_data.rs` scans every tracked file and checks every
  identity field in the fixtures against its dummy value.
- Records and their contents are never sent to an outside service: no
  health-data aggregator, cloud OCR or other company's API. A Claude session
  is not one of these. A session may read records
  when the work needs it; real data stays out of tracked files, commits, pull
  requests and issues, and out of messages to other sessions unless they need
  it. A raw capture is deleted from `/tmp` once it has served.
- `records export -o DIR` is refused for Salve itself (only the stub on this
  machine may write a file); real records go straight into medrec through a
  pipe.
- No FHIR, SMART or DICOM libraries, no aggregators, no AWS or Amplify SDK,
  no one else's integration. The household's own crates (cli-common,
  medical-common) are not third party. General-purpose crates (big integers,
  SHA-256, HMAC) are fine.
- Read-only. salve sends only the queries in `src/queries.rs`, and
  `check_read` refuses any GraphQL document with a mutation or subscription,
  `salve api`'s included. A write would need SPEC §1.3's confirmation gate
  and a change to this paragraph in the same commit. The one exception is
  Cognito's device record: a sign-in confirms its device, as Salve's app
  does, and `auth logout` forgets it (`src/cognito.rs`).
- No credential, token, code, session handle or download link is printed,
  logged or put on a command line. The password is never stored, and SRP
  means it is never sent.

## Profiles and sign-ins

A profile is cli-common's (`pk_cli_config::profile`, DESIGN.md §2.5), and
`profiles` is its `ProfilesWithoutAdopt`. A command that uses a sign-in calls
`Ctx::profile` (`require_profile`) before any other work: a missing or
unknown `--profile` is exit 2, listing the configured names. Nothing else
picks one. A new command goes into the table in `tests/profile_required.rs`.

Pass the `StoredProfile` on, not its name: `storage()` is for keys, `name()`
for messages. A rename then moves nothing. Config writes go through
`ConfigStore::update`, with the request done before it.

A sign-in is one vault entry (`pk_cli_auth::vault::Vault::for_binary`: one
keychain item, `vault-key` in `piekstra.salve`, and an encrypted file per
entry under `~/.config/salve/vault/`). Its name comes from the profile's
settings (clinic and label), so a sign-in saves those before the session, and
`auth logout` and `profiles remove` can delete it without the vault's key. A
profile has one sign-in at most: one under another label is refused while the
stored one is there, before it starts and again under the lock, since another
sign-in of the profile may have finished meanwhile. A sign-in waiting on its code is the entry `pending/<storage name>`, through
`pk_cli_auth::otp`'s parking slot, for at most `auth::CODE_WINDOW_SECS`;
`pending` is in `reserved_names`, so no new profile is called that.

Every write and removal of a session goes through `SessionStore::lock`,
renewals included; the lock is not re-entrant. Tokens salve drops are ended
at Salve: a replaced sign-in, a sign-in that did not store, `auth logout`,
`profiles remove`, `profiles leftovers --remove`. `auth reset` is the one that
does not. A removal ends the sign-in it read while that is still stored, so it
can be run again when it is interrupted. Then it takes the sign-in the profile
has once the lock is held, and ends that after, if it is another
(`auth::Removal`).
Only `Held::Lost` may be removed unread: a keychain that refused, did not
answer or is out of reach is an error, whatever its `reason`. A key read
without a terminal ends after 60 seconds (exit 3, `key_not_read`): stop calling
the command and tell the owner, since each run raises another dialog.

A run that takes a stored session again (`Live::renew`) compares its patient
and clinic with those it started with, before it spends the refresh token and
before it reads with it.

## Salve

Read `docs/api.md` before changing a call. Every call is one request, never
retried, 60 seconds at most, following no redirect. A refused password or
code is spent once.

**The texted code costs the patient something.** Every sign-in texts one to
a real phone, and Cognito limits how many it sends. Sign in to the real
account only when the work needs it and the person is there to read the
code, and never in a loop. The test suite never reaches Cognito.

Map Salve by reading its web app's code and, signed in, its traffic (the
`browser-explore` loop). Be gentle: one request at a time, no crawling.

## Tests are offline, always

`cargo test` reads no real keychain item or browser profile, contacts
nothing beyond loopback, and reads no real record.

- `tests/common/mod.rs`: a stub Salve on 127.0.0.1. It holds one user's SRP
  verifier and checks the proof as Cognito does, texts the dummy code,
  issues, renews and revokes tokens, answers the GraphQL queries from
  `tests/fixtures/salve/`, serves files through presigned links, and logs
  every request and any credential sent where it does not belong.
- `tests/e2e.rs`: every command in process (`app::run`) against the stub,
  with sign-ins in `Vault::new(MemoryKeys, dir)` and prompts off: the parked
  code, export, both messagings, skips, renewal, a revoked sign-in, refused
  passwords and codes, documents, the passthrough's refusals, sign-out,
  reset, a profile that goes or is renamed meanwhile (`Stub::meanwhile`),
  and what v0.1.2 wrote (`tests/fixtures/written-by-v0.1.2.json`). It asserts the password is never sent and nothing writes.
- `tests/cli_surface.rs`: the binary, with `SALVE_KEYCHAIN_SERVICE` set to
  an empty service and a per-test `XDG_CONFIG_HOME`; only paths that store
  nothing: every `--help`, exit codes, the JSON error, `info`, completions,
  `NO_COLOR`, a refused sign-in against the stub.
- `tests/profile_required.rs`: medical-common's shared tests over salve's
  command table: each command without its profile, with any look in the vault
  or request failing the run.
- `tests/srp_vector.rs`: the SRP maths against AWS's reference client.
- `tests/fixture_shapes.rs`: the models over the fixtures, and each
  fixture's keys against its query's selection.
- `tests/no_personal_data.rs`.

`examples/stub-salve.rs` runs the same stub as a process, for driving the
binary by hand (README § Development). That writes a vault key to the
keychain under the scratch service: remove it with `auth reset --force`
using the same build, because macOS asks before a rebuilt binary reads it.

`make verify` = fmt-check, clippy, test, smoke.
