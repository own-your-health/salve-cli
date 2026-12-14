# salve

Unofficial; not affiliated with or endorsed by Salve Health (Salve
Technologies Ltd) or any clinic.

`salve` is for anyone whose fertility clinic gives them the Salve app. It
signs in to Salve as you, with your own email, password and texted code, and
reads your records: the documents the clinic sent, the files on your record,
messages and their attachments, the forms you filled in, and video visits.
It writes them as FHIR (`records-stream/v1`), which
[medrec](https://github.com/own-your-health/medrec-cli) files
(`medrec import --from salve`) and any other reader of the stream can use. It
is read-only: it sends Salve's own queries, and none of the app's writes.
Like the app, a sign-in also confirms its device with Salve, so the
account's devices list `salve (command line)`.

Salve publishes no patient API and has no developer program, so there is
nothing to register. salve reads the APIs Salve's own web app calls, as the
patient, with the patient's sign-in. `docs/api.md` records how that was
decided and every call salve makes.

## Salve's terms

Salve's end-user licence forbids automated access to the service, and salve
is automated access. It reads only your own account, one request at a time,
each list once, and changes nothing there. Whether to use it on your account
is your decision.

## Install

```sh
cargo install --git https://github.com/own-your-health/salve-cli --locked
# or download a release: salve-<target>.tar.gz, then `salve self-update` later
```

## Quick start

```sh
salve profiles add me
printf '%s\n' 'you@example.com' "$PASSWORD" | salve auth login --profile me --stdin
# Salve texts a code to your phone; at a terminal salve asks for it.
# Without a terminal: printf '%s' <CODE> | salve auth login --profile me --code -
salve records export --profile me --ndjson | tail -1    # the trailer: what was read

# File the records with medrec (it runs the export itself):
medrec config set providers salve
medrec import --from salve --from-profile me --patient <ID> --profile <records folder>
```

`<ID>` is the patient id `salve patients list --profile me` prints. A
1Password item works in place of stdin: `--op-item op://<VAULT>/<ITEM>` reads
its `username` and `password` fields.

## What needs you

| Step | When | What you do |
| --- | --- | --- |
| The texted code | every sign-in | read it from your phone within about 3 minutes; a late or wrong code means a new sign-in, and a new text |
| A 1Password approval | each sign-in with `--op-item` | approve the two reads (username, password) |
| The macOS Keychain | the first run of a new or upgraded binary | allow it to read salve's one vault key ("Always Allow") |
| An account still syncing | a sign-in while Salve is still bringing your clinic's records in | nothing salve can do: salve waits up to 3 minutes, as Salve's app does, then stops and keeps nothing; sign in again once the app shows your records |

## How long a sign-in lasts

The ID token lasts an hour, and salve renews it on its own from the refresh
token, with no password or code. The refresh token lasts as long as Salve's
sign-in settings allow (Amazon Cognito's default is 30 days; salve has not
measured Salve's). Salve takes a renewal only for the device the sign-in
confirmed, so a sign-in made with salve before 0.1.2, which confirmed no
device, stops working after its first hour. Once the refresh token lapses,
every command that reads Salve is exit 3
and names the sign-in to run, which texts a new code. `salve auth status
--profile <NAME> --check` asks Salve whether it still takes the sign-in,
without a text.

## Use

One profile per Salve account:

```sh
salve profiles add me
salve auth login --profile me --op-item "op://Private/Salve"   # Salve texts a code; type it when asked
salve auth status --profile me --check    # one read: does Salve still take the sign-in?
salve patients list --profile me
salve documents list --profile me
salve documents download --all --profile me -o ~/Archive/Salve
salve records export --profile me --ndjson | head -1    # the stream's header

# medrec runs the export itself:
medrec config set providers salve
medrec import --from salve --from-profile me --patient <id> --profile <records folder>

# One GraphQL query, printed as the data it answers (docs/api.md lists them):
salve api '{ me { patientid } }' --profile me
```

Every command that uses a sign-in takes `--profile <NAME>`. No variable,
default or lone profile stands in for it: without it, or with a profile that
is not configured, the command is exit 2 and lists the configured profiles,
before the keychain is read or a request made. `profiles`, `orgs`, `auth
reset`, `info`, `self-update` and `completions` refuse `--profile` (exit 2).

`salve profiles rename <FROM> <TO>` keeps the profile signed in. A profile
removed and added again starts signed out. `salve profiles leftovers` lists
the sign-ins and browser profiles that no profile in the config has, and
`--remove <STORAGE_NAME>` ends its sign-ins at Salve and deletes it, after
asking or with `--force`. Another `--config` of yours may still use a listed
one, and would be signed out too.

Every command takes `--json` and prints one schema-tagged document, except
`records export --ndjson`, whose NDJSON stream is the output (`--json` with
it is exit 2).

| Command | Output schema |
| --- | --- |
| `patients list` | `patient-list/v1` |
| `records export` | `records-stream/v1` (NDJSON) |
| `documents list` / `download` | `document-list/v1` / `document-download/v1`, `document-download-batch/v1` |
| `orgs list` | `org-list/v1`: the clinics the profiles signed in to, from local config |
| `api` | `api-response/v1`: the query's `data` and `errors`, as Salve answers them |
| `auth login` / `status` / `logout` | `auth-login/v1` / `auth-status/v1` / `auth-logout/v1` |
| `auth reset [--force]` | `auth-reset/v1`, the family's: `entries_removed`, and `sessions_removed`, the same count, deprecated: it goes at the next minor version; `ended_at_provider: false`, since Salve is not told; `remedy`, the command that signs in again. No profile |
| `auth key [--no-dialog\|--wait <SECONDS>]` | `auth-key/v1`: reads the vault's key past every cache and says whether macOS asked. No profile. Run it once at the screen after an install or an update and choose Always Allow. Exit 0 when it read the key; 1 when the key is lost (its remedy names `salve auth reset`); 3 when the key was not given (`key_not_read`: a denied dialog, `--no-dialog` when one is needed, `--wait` ran out); 2 with `--profile` |
| `profiles list` | `profile-list/v1` |
| `profiles add` / `rename` / `remove` | `profile-change/v1` |
| `profiles leftovers` / `--remove` | `profile-leftovers/v1` / `profile-leftover-removed/v1` |
| `info` | `cli-info/v1`: profiles `health-records/v1` and `documents/v1`, capability `login-profiles` |

Exit codes:

- 0: ok.
- 1: other errors, among them the vault's key lost (`vault_key_unusable`; `salve
  auth reset` is the way out, and `auth key` says so with exit 1 too), or the
  key not given at a terminal: its dialog was denied there, or the keychain is
  locked (`key_not_read`: allow the dialog and run the command again).
- 2: usage, a GraphQL document with a mutation in it among them, and `--profile`
  given to `auth key` or `auth reset`.
- 3, sign in again: not signed in, a refused password or code, or a sign-in
  Salve no longer takes. `error.remedy` has the command.
- 3, a profile signed in to another account while the command ran
  (`sign_in_changed`): check which account it holds, then run the command again.
- 3, allow the keychain's dialog and run the command again (`key_not_read`;
  nothing is lost): the vault's key not given with nobody to answer, a read
  without a terminal that waited 60 seconds for its dialog
  (`SALVE_KEYCHAIN_WAIT` sets another wait in seconds, `0` for none; do not run
  it again at once, since each run raises another dialog: answer it, or run
  `salve auth key` at the screen); a keychain that refused; `profiles leftovers`
  with `--no-dialog` or `--wait`; and `auth key` whenever the key was not given
  (a denied dialog, `--no-dialog` when one is needed, `--wait` ran out).
- 4: not found, a document id Salve does not list.
- 5: Salve's answer could not be read or it failed, the keychain is out of
  reach (`keychain_unreachable`), or another salve run held the stored sign-in's
  lock too long (run the command again).
- 6: a destructive command (`auth reset`, `profiles remove`, `profiles leftovers
  --remove`) without a terminal to ask on and without `--force`.

A key that was not given has `error.reason` `key_not_read`, whatever the exit
code: exit 1 at a terminal, exit 3 without one past its wait, and exit 3 from
`auth key` always (cli-common's `auth key` contract, DESIGN.md §1.4). A lost key
is another error, `vault_key_unusable`, exit 1 from every command, `auth key`
included. A script that must tell "allow the keychain's dialog" from "sign in
again" reads `error.reason`.

`records export --ndjson` that fails before its stream begins prints the error
line, then its `--json` error document as the last line of stderr, so medrec
reads why; stdout stays empty. `--ndjson` with `--json` is refused (exit 2),
with its document on stdout as `--json` asks, since no stream begins.

## Signing in

Salve signs in with Amazon Cognito, which proves the password without it
ever being sent (SRP), then texts a code to the account's phone. The email
and password come from one of:

| Flag | Where they come from |
| --- | --- |
| `--op-item op://VAULT/ITEM` | the 1Password item's `username` and `password` fields, one `op read` each (1Password may ask to approve) |
| `--stdin` | two lines on stdin: the email, then the password |
| `--from-env VAR` | the same two lines in an environment variable |
| `--browser` | Salve's own sign-in page, in a Chrome window salve opens; you type the code there, and salve reads the sign-in once you are in |

They are never taken on the command line and never stored. A refused
password is exit 3, sent once and never retried.

At a terminal, salve asks for the texted code. Without one, it keeps the
waiting sign-in in its vault and exits 3; `printf '%s' <CODE> | salve auth
login --profile <NAME> --code -` finishes it. The code goes on stdin, not
the command line, where other processes could read it.
Cognito holds a waiting sign-in about 3 minutes. A wrong code is exit 3 and
the sign-in still waits.

After the code, Salve may answer that it is still bringing the clinic's
records into the account (its web app shows a "syncing" page). salve reads
the account again every 3 seconds for up to 3 minutes, as that page does,
and stores the sign-in once the records are there. If they are not, it is
exit 3 and nothing is kept.

What is kept is Cognito's tokens. The ID token lasts an hour; salve renews it
from the refresh token when it is about to lapse or Salve refuses it, with no
password or code, and writes the renewed one back. When the refresh token
lapses or is revoked, every reading command is exit 3 naming the sign-in
that starts again (`auth login --profile <NAME> --overwrite`). With a
sign-in already stored for the profile, `auth login` is exit 2 unless
`--overwrite`.

| What | Where | Removed by |
| --- | --- | --- |
| The sign-in: the ID, access and refresh tokens, when they lapse, the patient's id, name and birth date, the clinic's id and name, the sign-in time; one entry `<storage name>/<clinic>/<label>` | salve's vault: one encrypted, owner-only (`0600`) file per entry under `~/.config/salve/vault/`, sealed with one key, the keychain item `vault-key` in service `piekstra.salve` | `salve auth logout --profile <NAME>` or `salve profiles remove <NAME>`, which first has Salve forget the sign-in's device and revokes the sign-in; `salve auth reset` removes every entry and the key without telling Salve, so each sign-in and its device stay there until the refresh token lapses |
| A sign-in waiting on its code | the same vault, entry `pending/<storage name>` | finishing it, `auth logout`, or `profiles remove` |
| The Chrome profile `--browser` signs in through, one per profile | `~/Library/Application Support/piekstra.salve/browser-profile-<storage name>`, owner-only (`0700`); under `$XDG_DATA_HOME` on Linux | `salve auth logout --profile <NAME>`, after the sign-in; `salve profiles remove <NAME>`, before it |
| The profile's clinic and label | salve's config file | `salve profiles remove <NAME>`, after its sign-in and browser profile |

The vault is one per Mac or Linux account, whatever `--config` says: `salve
auth reset` removes the sign-ins of every config. It is for a lost or damaged
key, and asks first, or takes `--force`. `auth logout` and `profiles remove`
work without the key, but then cannot end the sign-in at Salve, and say so.

A profile's storage name is the name it was added with; a profile added by
v0.2.0 or later has 16 random hex digits after it. A rename does not change
it.

## Upgrading to v0.4.0

Nothing to do for sign-ins. Scripts change where they relied on one of these:

- `auth-reset/v1` counts what went as `entries_removed`, with
  `ended_at_provider: false` and a `remedy`. `sessions_removed`, the same count,
  is still there and deprecated: it goes at the next minor version.
- A command that nobody watches no longer waits for ever for the keychain:
  without a terminal it ends after 60 seconds with exit 3 (`key_not_read`).
  `SALVE_KEYCHAIN_WAIT` sets another wait in seconds, `0` for none. At a
  terminal nothing changes.
- A missing, unknown or malformed `--profile` has a reason in the JSON error:
  `profile_required`, `profile_unknown`, `profile_invalid`. Exit 2, as before.
- `records export --ndjson` without `--json` that fails before its stream begins
  ends stderr with its error document.
- New: `auth key`.

Going back to v0.3.0 needs nothing: the config and the vault are as v0.3.0 left
them.

## Upgrading to v0.3.0

Nothing to do for sign-ins. Scripts change where they relied on one of these:

- A keychain that did not give the vault's key has `error.reason`
  `key_not_read`: exit 1 for a denied dialog, exit 3 for a refusal or a dialog
  nobody answered. A lost key is `vault_key_unusable`, a keychain out of reach
  `keychain_unreachable` (exit 5). `credential_unreadable` is only a stored
  sign-in that is damaged.
- `auth status --check` returns that error when the keychain does not give the
  key, and `sign_in_changed` (exit 3) when the profile was signed in to another
  account meanwhile. It reported the sign-in as not valid (exit 0).
- `auth logout` and `profiles remove` that fail to delete the sign-in report
  that, with a Chrome open on the browser profile as a warning beside it. The
  browser profile's error replaced it.

Going back to v0.2.0 works.

## Upgrading from v0.1.x

Nothing to do for sign-ins: the profiles you have keep their names, sign-ins
and browser profiles. Scripts may need these changes:

- `SALVE_PROFILE` is not read: pass `--profile <NAME>` on each command.
- `profiles add` of a configured profile is exit 2 (it was 0). A setup step
  that may run twice checks `profiles list --json` first, and adds only a
  name that is not in it.
- `profiles remove` of an unknown profile is exit 2 with `--force` or at a
  terminal (it was 4). Without either it is exit 6, as for a known one.
- `profiles add` and `profiles remove` print `profile-change/v1`, with
  `action` and `name`. `profile-add/v1` and `profile-remove/v1`, with their
  `profile`, `added`, `session_removed` and `browser_profile_removed`, are
  gone.
- `profiles remove` ends the sign-in at Salve, as `auth logout` does.

Going back to v0.1.2 works as long as no profile was added or renamed since
the upgrade. After that v0.1.2 refuses the config (exit 1, "was written by a
newer version") and changes nothing. Before you install it, remove each
profile added since and rename each renamed one back, with this release; or
put back a copy of the config made before the first such change.

## What the export carries

| Salve | FHIR |
| --- | --- |
| The signed-in patient | `Patient`, with the birth date from the sign-in |
| Documents the clinic sent, files on the record | `DocumentReference` and `Binary` |
| Forms the patient started or finished | `DocumentReference` (`final` once submitted, `preliminary` before) and a `Binary` holding Salve's JSON: the form and the answers. Forms never opened stay out |
| Video visits | `Encounter`, class virtual, `planned` before its start and `finished` after |
| Messages | `Communication`, the conversation as its topic; each attachment a `DocumentReference` and `Binary`. Deleted and system messages stay out |

Every resource carries `meta.source` `salve:app`, a stable id, and a tag
saying it was mapped from Salve. A `Binary` follows the resource that names
it. What Salve does not serve (a list that fails, a file that is missing or
not the PDF it claims to be) is a skip in the stream's trailer with its
code, not an error. A sign-in Salve stops taking mid-export ends the stream
incomplete (`complete: false`, exit 3), and medrec files nothing from it.

`--since D` leaves out what is dated before D. Forms and the patient carry
no date of their own and are always included; the header lists them in
`since_unbounded`.

`-o DIR` writes the stream to `DIR/records.ndjson` instead (`0600`, under a
temporary name renamed into place). It is for the stub on this machine only:
against Salve it is exit 2, and real records go straight into medrec.

## Development

`make verify` runs fmt-check, clippy, the tests and the smoke test. The
tests are offline: a stub Salve on 127.0.0.1 checks the SRP proof as
Cognito does and answers from synthetic fixtures
(`tests/fixtures/salve/README.md`), and sign-ins live in an in-memory vault.
See `AGENTS.md` and `CONTRIBUTING.md`.

To try salve by hand on synthetic data, run the same stub as a process and
point salve at it and at a scratch vault:

```sh
cargo run --example stub-salve        # prints its address, email, password and code
export XDG_CONFIG_HOME=$(mktemp -d) SALVE_KEYCHAIN_SERVICE=piekstra.salve.stub-$(date +%s)
export SALVE_STUB_URL=<address>
salve profiles add test
printf '%s\n' patient@example.com right-password | salve auth login --profile test --stdin
printf '%s' 123456 | salve auth login --profile test --code -
```

The scratch service holds a vault key while you try it: `salve auth reset
--force` removes it, with the same build that made it (a rebuilt binary is a
new code identity, and macOS asks before it reads an item another build
made). `STUB_SCENARIO` (`no-mfa`, `v0-messaging`, `patient-api-fails`,
`files-fail`, `bad-pdf`, `missing-file`, `short-tokens`, `refresh-revoked`,
`revoke-unsupported`, `awaiting-sync`, `sync-after=N`,
`broken-conversation`, `long-conversation=N`, `more-conversations=N`,
`untracked-devices`, `confirm-device-fails`, `expire-after=N`) makes it
answer the
way the tests' cases do.

## License

Copyright (C) 2026 Caleb Piekstra. Licensed under the GNU Affero General
Public License, version 3 only (AGPL-3.0-only); see LICENSE. Releases up to
and including v0.1.2 were published under MIT OR Apache-2.0.
