# Security

Report a vulnerability privately through GitHub's "Report a vulnerability"
(Security tab), not in an issue.

## What salve touches

- Contacts no server except GitHub, for `self-update`, and Salve's hosts,
  which are constants in salve (`docs/api.md`): Amazon Cognito in eu-west-2
  for the sign-in, Salve's two GraphQL APIs, its file-link service, and the
  short-lived `https` download links that service answers. Every request is
  a sign-in step, a renewal, a revocation, one of salve's queries or a file,
  sent once, never retried, with a 60-second limit, following no redirect.
  `salve api` is held to queries, checked before anything is sent.
- Reads the email and password once per sign-in from stdin, a named
  environment variable, or a 1Password item (`op read`, one bounded call per
  field), or not at all with `--browser`, where they are typed into Salve's
  own page. The password is never sent: Cognito's SRP proves it. Neither is
  stored, logged or put on a command line. The texted code is read at the
  terminal, from `--code`, or from stdin with `--code -`.
- Stores one credential per profile, Cognito's ID, access and refresh
  tokens, with the patient's id, name and birth date and the clinic's id and
  name, as one vault entry; and, for about 3 minutes, a sign-in waiting on
  its code. The vault (`pk_cli_auth::vault`) is encrypted owner-only files
  under `~/.config/salve/vault/`, with one key in the keychain (service
  `piekstra.salve`, account `vault-key`).
- Keeps one Chrome profile per salve profile for `auth login --browser`:
  `~/Library/Application Support/piekstra.salve/browser-profile-<storage name>`
  (under `$XDG_DATA_HOME` on Linux), owner-only (`0700`). It holds Salve's
  site storage, including its tokens. `--fresh-profile` signs in without it.
- Writes only where asked: `documents download` (owner-only `0600` files,
  never replacing one without `--overwrite`, each checked against what its
  type says it is) and `records export -o` (the stub on this machine only).
- `auth logout --profile <NAME>` has Salve forget the sign-in's device and
  revokes it (a failure of either is a warning), then removes it and any
  sign-in waiting on a code, then the Chrome profile. One that another salve
  stored meanwhile is removed and ended too. Interrupted, it can be run
  again. `auth login --overwrite` ends
  the sign-in it replaces at Salve the same way, and a sign-in that cannot
  be stored is ended there too. With Chrome open on the profile the sign-in
  is gone and the Chrome profile stays, and the command is an error.
- `profiles remove <NAME>` removes the Chrome profile first, then does with the
  sign-in as `auth logout` does, then removes the profile from the config. With Chrome open on
  it, it refuses and removes nothing. `profiles leftovers` lists what is
  kept under a storage name that no profile in the config has, and
  `--remove` ends it at Salve and deletes it after asking.
- A keychain dialog that is denied or not answered, or a keychain out of
  reach, stops each of these with nothing changed at Salve or in the vault.
  Only with the vault's key lost, or an entry damaged, do `auth logout` and
  `profiles remove` go on without Salve being told, and say so. With the key
  lost, `profiles leftovers` stops with an error; `auth reset` is the way out.
- A command that reads records stays with the patient and clinic it started
  with. When the profile is signed in to another Salve account meanwhile, it
  stops (exit 3) and an export ends incomplete.
- `auth reset` removes every sign-in and the vault key without contacting
  Salve, so each sign-in and its device stay at Salve until the refresh
  token lapses. Every `--config` shares the vault, so this covers the
  profiles of all of them.
- Revocation signs out this sign-in only, not the patient's phone.
- Every command that uses a sign-in must name its profile with `--profile`.
  No variable, setting or default stands in for it.
- A sign-in, a renewal and each removal hold one lock file
  (`~/.config/salve/token-refresh.lock`) while they change what is stored,
  and a renewal stores nothing for a profile that was removed meanwhile.
- The config file holds the profile names and each one's clinic and label. The
  first storage name written to it leaves a copy of the file as it was beside
  it, `config.json.before-storage-names` (owner-only), for going back to a
  release before.
- A keychain dialog nobody answers: at a terminal the command waits for it;
  without one, it ends after 60 seconds with exit 3 (`key_not_read`), and
  `SALVE_KEYCHAIN_WAIT` sets another wait.

## What salve never does

- Writes to Salve: no message is sent or marked read, no form submitted, no
  document marked read, no setting changed. Salve's mutations are listed in
  `docs/api.md`; none is ever sent. The one exception is Cognito's own
  device record: a sign-in confirms its device (`ConfirmDevice`), as Salve's
  app does, which adds `salve (command line)` to the account's devices.
  `auth logout` forgets it (`ForgetDevice`), and so does a sign-in that
  stores nothing.
- Sends a record or its contents anywhere but stdout or a file you name.
- Sends a credential to a host it was not issued for: the ID token goes to
  Salve's APIs and file-link service only, the clinic's token to the patient
  API and file-link service only, and a download link is fetched with no
  credential.
