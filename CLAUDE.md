# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

# Authelia Configurator

Read `SPEC.md` before doing anything. It is the source of truth; if something
here conflicts with it, ask.

## Current state
Phase 0 (foundation) is done. **Phase 1 is delivered in three reviewed steps**; **1a** (draft UI),
**1b** (apply/rollback/history/audit/version check) and **1c** (disabled rules, access tests with a
live probe after restart, external-change auto-commit, main-config banner, notifications, production
examples in `examples/`, `docs/migration.md`) are implemented; 1c awaits the owner's review.
**Phase 2 (OIDC clients)** is delivered in two steps: **2a** (clients document, three-file draft,
one-time secrets, lint, apply, editor UI) is reviewed; **2b** (app presets in `app/oidc_templates/*.yml`,
picker, setup-info box) is implemented and awaits review. **Phase 3 (users)**: **3a** core (users document, checks, lockout guards, passwords,
`ApplyEngine.update_users`) is reviewed; **3b** (`app/web_users.py`: Users and Groups pages, password
dialogs) is implemented and awaits review. Signal restart mode later. Target layout: SPEC §14.
The UI edits a **draft** only (`CONFIG_MANAGED_DIR/.draft/`: rules + disabled rules, one combined
revision); the live files are written only by `app/apply/engine.py`. Access tests are the exception:
they never touch Authelia, so `ApplyEngine.save_tests` commits them at once (no draft, no restart).
Protection of the configurator rules is derived from env (there is no `protected_rules.yml`).

## Architecture notes (open sessions, optional)
- `app/sessions.py` reads Authelia's sessions from **Redis** (memory sessions are out of reach) and
  deletes them per user, one by one, or all. Opt-in: `SESSIONS_REDIS_URL` + `SESSIONS_SECRET_FILE`
  (settings validate them together); `app.state.sessions` is None otherwise and every page looks
  as before. UI in `app/web_sessions.py` (the user editor's block, the sign-out routes, the counts for
  the Users page and Overview). Guide: `docs/sessions.md`; add-on: `examples/production/compose.sessions.yml`.
- Format (Authelia 4.39.x): key `authelia-session:<id>`, value = AES-256-GCM, key SHA-256(`session.secret`),
  12-byte nonce first, no AAD, around a MessagePack map `{"KV": {"UserSession": <JSON>}}`. The browser's
  cookie value **is** the key id. **Re-run `tests/integration/test_sessions_redis.py` on every Authelia bump**
  (real Authelia + Redis); a changed format must fail there, never in production.
- Invariants, all tested: it only scans/reads/deletes (the Redis user is `-@all +scan +get +del +pttl
  +ping` on `authelia-session:*`, so a compromised configurator cannot forge a login); a session key is
  a live login and **never** reaches a template, URL, log or audit entry (the buttons carry an opaque
  HMAC handle keyed from `APP_SECRET_KEY`, which only ends a session of the user whose page posts it);
  a decrypted session is reduced to a few fields (it can hold a pending TOTP secret); anything unexpected
  is "unavailable"/"unreadable" and deletes nothing; your own session is kept; reads are bounded and
  a failed read short-circuits for 15 s. The Redis client may send **no command on connect** beyond
  what that ACL allows: no `client_name` (CLIENT SETNAME was refused and killed the whole connection
  in production), no RESP3, and a database other than 0 needs `+select`; a unit test pins the
  client options and `test_the_app_connects_through_its_own_settings...` logs in as the restricted
  user through `from_settings`. Do not use `msgpack.unpackb(max_buffer_size=...)`: that option
  belongs to `Unpacker` and the `TypeError` was swallowed as "unreadable" once.
- Authelia creates empty sessions (no username) for any visitor: they are ignored, not counted.

## Architecture notes (Phase 4b: overview and logs)
- `app/logs.py` is the only log reader: bounded (line/byte budget), newest first, plain files read
  backwards in chunks, `.gz` streamed with only the tail kept. Paging cursor = `file:offset`.
  Every line is cut at 4 KB and `scrub()`bed (hashes, PEM, JWT, bearer, cookies) *before* parsing.
- `app/web_overview.py`: `/` computes "Needs attention" from existing modules; each check is
  isolated so one failure becomes a note, never a 500. `/logs`, `/logs/download` live there too.
- Log lines are scrubbed **before** they are cut (a cut must not split a PEM or token), and the
  reader never follows symlinks (`O_NOFOLLOW`): Authelia can write the log folder.
- Routes that render pages are plain `def` (worker thread): `render()` does blocking work
  (status probe, git), so an `async def` route must call it through `run_in_threadpool`.
- The production example mounts the log **folder** (logrotate replaces the file; a single-file
  bind mount would go stale). The test stack writes `generated/stack/logs/authelia.log`.

## Architecture notes (backup and emergency access)
- `app/backup.py`: tar.gz of `managed/` (tracked files, `.git`, `secrets/`, audit log; no `.draft`,
  `.apply`, locks, symlinks). The download is a GET with a one-minute signed token issued by the
  confirming POST (a browser cannot send the CSRF header on a download), built under the apply lock,
  audited. It contains hashes and private keys: never log or store the archive.
- `app/emergency.py` + `app/serve.py`: one uvicorn server on two sockets (8080 and
  `EMERGENCY_PORT`). `SecurityMiddleware` branches on the **local port**: on the emergency port it
  ignores Remote-*/X-Forwarded-For, requires Host `localhost`/`127.0.0.1`, an own signed
  `HttpOnly`/`SameSite=Strict` cookie (30 min idle, 2 h), CSRF and a local Origin. Password check
  = `authelia crypto hash validate` on a pty (`AutheliaCLI.validate_password`; a mismatch exits 0,
  so only the exact positive message counts). 5 failures lock **that address** 15 min (a neighbour
  container cannot lock the owner out), 20 from all addresses lock everyone; kept in
  `.apply/emergency.json`. The cookie is bound to the password digest and a generation counter that
  sign-out increments; the emergency door has its own CSRF key. Host: any port of
  localhost/127.0.0.1/[::1] or an IP in `EMERGENCY_HOSTS` (IP literals only; names are refused
  because of DNS rebinding); a POST's Origin must equal `http://<Host>`.
  `/emergency/*` is a 404 on the normal port. `make dev` (uvicorn --reload) has no emergency port.
- Compose must publish the port as `127.0.0.1:` only; the test stack does and an integration test
  asserts it.

## Architecture notes (Phase 4c: keys and certificates)
- Signing keys are **files** (`managed/secrets/jwks/<kid>.pem`, mode 600, git-excluded in
  `.gitignore` and `.git/info/exclude`); `managed/oidc_jwks.yml` names them through Authelia's
  template filter, so it is *not valid YAML* before templating: `app/oidc/jwks.py` edits it as text,
  strictly. Authelia and the configurator both need the filter (`X_AUTHELIA_CONFIG_FILTERS` /
  `CONFIG_FILTERS=template`), and `validate_candidate` includes the live keys file.
- `app/apply/keys.py` is one rotation step (prepare / promote / retire) through the same
  validate -> write -> commit -> restart -> health -> verify -> rollback flow; verification is the
  live `/jwks.json` kid set. A private key file is deleted only after a successful retire and a new
  one only after a failed prepare. Key commits have no "Revert to this" in History.
- `app/certs.py`: chains from the keys file or main config, live TLS handshakes (never trusted,
  only read), `CertWatcher` in a background thread, one notification per certificate and threshold.
- With the template filter on, `ApplyEngine.preconditions` refuses drafts containing `{{`/`}}`.
- The test stack is migrated like a real deployment (`scripts/migrate_jwks.py` in
  `tests/fixtures/stack.py`); never hand-edit the keys file format.

## Architecture notes (Phase 3: users)
- The users file must live in `CONFIG_MANAGED_DIR` to be writable (`ApplyEngine.users_name`);
  outside it the UI is read-only. Changes save at once via `update_users` (no draft, no
  restart: Authelia reloads the file with `watch: true`, measured in `docs/users-file.md`).
- Authelia keeps the old users **silently** when a new file is invalid: validate before writing
  (`app/users/lint.py`). Lockout guards: nobody removes/disables/demotes themselves; the
  `ADMIN_GROUP` never ends up empty.
- `app/users/document.py` edits per-user text blocks; only changed keys are rewritten and every
  edit is re-parsed and compared. `users()` never returns `password`.
- Typed passwords go to `authelia crypto hash generate --config` on a **pseudo-terminal**
  (it does not read stdin; `--password` would expose the password as a command line). Generated
  ones come from `--random`. Both use the main config's algorithm.
- Authelia rewrites the users file on password resets: the engine commits that as an external
  change first and compares-and-swaps before writing.

- With `authentication_backend.ldap` in the main config (`app/users/backend.py`) users are external:
  no Users/Groups pages or counts, `USERS_FILE` is ignored everywhere (use `known_users(settings)`,
  never `load_users` directly), and the tester takes a typed user. Never connect to LDAP.

## Architecture notes (Phase 2: OIDC clients)
- `app/blocklist.py` is the text-block machinery (prefix | items | suffix) shared by the rules
  (`app/rules/document.py`) and the clients (`app/oidc/document.py`). Untouched items stay
  byte-identical. Rotating a secret rewrites only the `client_secret` line.
- The draft is a snapshot of three files (`access_control`, `disabled_rules`, `oidc_clients`);
  `state_sha`/`rev` cover all three; one apply commits and rolls back all of them (`Snapshot`).
- **Secrets**: generated by the bundled binary (`AutheliaCLI.hash_random_pbkdf2`, `--random`: the
  plaintext never goes on a command line), shown once in the response that created it
  (`Cache-Control: no-store`, `partials/secret_modal.html`), only the PBKDF2-SHA512 hash is stored.
  Every diff passes through `redact()`; the form and the raw-YAML box never carry `client_secret`.
- Main-config values (hmac, jwks) are never read into objects: `app/oidc/names.py` returns names only.
- Authelia only answers OIDC for the portal URL in `session.cookies[].authelia_url`, port included
  (`apply/probe.py::portal_host`); the verify step checks discovery after a restart when there are clients.
- Presets (`app/oidc/templates.py`) are YAML copied from Authelia's integration guides; the
  integration test validates all of them with the real binary (it caught LibreChat's
  refresh_token-without-offline_access warning). Re-check them on an Authelia bump.
- `client_credentials` clients need `one_factor` and may not have the `openid` scope; the
  validator says so on the review page (the e2e test builds such a client).

## Architecture notes (Phase 1b: apply)
- `app/apply/engine.py` is the only code that writes the live file. Order: preconditions ->
  `authelia config validate` -> atomic write -> git commit -> restart -> wait until `StartedAt`
  changed **and** health is 200 -> else revert commit, restart, report. `.apply/in-progress.json`
  marks an interrupted apply; `engine.recover()` resolves it at startup.
- Docker is only reachable through the socket proxy (`app/apply/runtime.py`); nothing else
  mounts the socket. The proxy allows exactly inspect + restart of `AUTHELIA_CONTAINER`.
- Authelia restarts sign everyone out (memory sessions). `JobBoard` persists the last result
  (`.apply/last.json`, re-read when it changes, so several instances agree); the progress panel's
  script sends the browser to `/apply/result` once Authelia answers again.
- Test-only pieces (never in examples/production): `configurator-broken` + `health-switch`
  (unhealthy while the live rules contain `break-health`), and the bypassed `forge.example.test`
  host. e2e tests that apply restart Authelia; `AliceSession` re-logs in when a session is gone,
  and `tests/e2e/test_zz_apply.py` sorts last for that reason.

## Architecture notes (Phase 1a)
- `app/rules/document.py` treats `access_control.yml` as **text blocks** (prefix | rule blocks |
  suffix). Untouched rules stay byte-identical; a comment directly above a rule travels with it.
  Only a rule edited through the form is re-serialised (ruamel round trip on that one rule).
- `app/rules/tester.py` is a port of Authelia's matcher; `tests/integration/test_tester_vs_authelia.py`
  compares it with the real forward-auth endpoint. Re-run it on every Authelia bump.
- `app/rules/protected.py` checks protected rules by **behaviour** (probing the tester), not by
  rule text, so reordering or widening a protected rule is caught too.
- Every UI mutation carries the draft revision; HTMX applies out-of-band swaps *before* the main
  swap, so scripts must wait for the new section (see `tests/e2e/screenshots.py`).
- The Authelia binary runs with a minimal environment (`child_environment`): Authelia reads every
  `AUTHELIA_*` variable as config, and the app's own settings use that prefix.
- Strict CSP: no inline scripts/styles/handlers anywhere (a unit test scans the templates).
- The editor uses one-entry-per-line textareas for list fields instead of the chip/list inputs in
  the SPEC wireframes (simpler, accessible, mobile friendly); the owner can override with an
  annotated screenshot.

## Local dev login
`make dev`, then `make browse` (a browser already logged in as alice) or `make totp`.
The admin page always needs 2FA: it is a protected rule, and weakening it blocks every apply. Add `127.0.0.1 auth.example.test authcfg.example.test
locked.example.test` to `/etc/hosts`; open https://authcfg.example.test:8444 (self-signed cert).
The fake test user is `alice` with the static, test-only password `alice-test-only-password`
(`tests/fixtures/generate.py`; only its hash is written, into the gitignored
`tests/fixtures/generated/`) and a fixed TOTP seed (`tests/fixtures/stack.py`). Authelia rejects a TOTP code used twice
(`tests/e2e/auth.py::fresh_totp` waits for the next one).

## Real-world reference
`docs/real-world-patterns.md` lists the structural patterns found in a real
deployment (commented-out rules, inline comments, mixed quoting and indent,
redundant rules, OIDC field variants). `tests/fixtures/realistic/*.example.yml`
is a synthetic replica of it, with `__GEN_*__` placeholders that are filled at
test time. Use the replica for migration, round-trip, lint and form tests.
Update the replica when you learn new patterns; never add real data to it.

## CI and repository security
- `ci.yml` runs on PRs and is called by `release.yml` on every push to `main` (and weekly), which
  then publishes. Never trigger a release with `workflow_run`: its branch filter also matches a
  fork's branch named `main`.
- Every action is pinned to a commit SHA; checkouts use `persist-credentials: false` (except
  authelia-watch, which pushes a branch); values from outside (API answers) reach `run:` only
  through `env:` and are validated. `uvx zizmor --offline .github/workflows` must stay clean.
- `main` is protected (PR + green CI). Dependabot: security PRs only; Renovate: versions.
- `ghcr-cleanup.yml` (monthly) deletes only untagged images and orphaned cosign/attestation
  artifacts; tags are never deleted (people pin `authelia-<version>`). It runs for real; a manual
  run can choose dry run.

## Naming
Repo `authelia-webui`. Product name "Authelia Configurator". Image
`ghcr.io/<owner>/authelia-configurator`.

## Claude Code setup
- `.claude/settings.json` (shared): sessions start in **plan mode**. It
  allow-lists the project toolchain and denies reading `.env`, keys, real
  `configuration.yml`/`users.yml`, `managed/` and sqlite files. Leave those
  deny rules in place; real deployment data must never enter the context.
- Personal overrides go in `.claude/settings.local.json` (gitignored).
- `gitleaks` must be installed locally (`brew install gitleaks`).

## Architecture (big picture)
- **Config split.** Authelia merges several files listed in `X_AUTHELIA_CONFIG`.
  The hand-edited `configuration.yml` is mounted read-only. The app owns only
  `CONFIG_MANAGED_DIR` (`access_control.yml`, `oidc_clients.yml`,
  `protected_rules.yml`, `disabled_rules.yml`, `access_tests.yml`,
  `audit.log`), which is a local git repo that is never pushed. Phase 0 must
  confirm the nested-merge behaviour of `identity_providers.oidc.clients`
  (results go in `docs/merge-behaviour.md`) before any app code depends on it.
- **Draft → apply pipeline** (SPEC §6, §16.2): edits accumulate in a draft.
  Review shows the diff, lint results and access-test results for the draft
  vs. live. Then: file lock → check that managed files haven't changed on disk
  → write temp → `authelia config validate` → atomic move → git commit
  (author = `Remote-User`) → restart through the socket proxy or the signal
  file → poll health and probe forward-auth for anonymous test cases → on
  failure, git revert and restart. History "revert" reuses this same flow.
- **Trust model** (SPEC §8): the client IP comes from `X-Forwarded-For` only
  when the peer is in `TRUSTED_PROXY_CIDRS`. The app then requires the client
  IP to be in `ALLOWED_CLIENT_CIDRS` and requires
  `Remote-User`/`Remote-Groups` (containing `ADMIN_GROUP`), which are also
  ignored from untrusted peers.
- **Version coupling** (SPEC §11): the image bundles the `authelia` binary from
  `authelia/authelia:${AUTHELIA_VERSION}`, which is used for validation,
  hashing and key generation. The running container's version is checked at
  startup and before every apply.
- **Rule tester** is a pure-Python reimplementation of Authelia's matching:
  first match wins, subjects are OR-of-ANDs, otherwise `default_policy`. It
  backs the tester modal, the shadowing lint and the access test suite, so its
  semantics must stay in step with Authelia.

## This is a PUBLIC repository
- Never commit real domains, hostnames, IPs, emails, usernames, secrets,
  password hashes, OIDC client IDs/secrets, keys or certificates.
- Use only `example.com`, `*.example.test`, RFC 5737 (`192.0.2.0/24`) and
  RFC 1918 ranges, and fake users (`alice`, `bob`).
- If the user pastes their real config for context, use it only to understand
  structure. Never copy values from it into code, docs, fixtures or commit
  messages.
- Generated test data (hashes, keys) is created at test time in a gitignored
  directory.
- Run `gitleaks detect` before declaring any task done.

## How to work
- Start each phase in **plan mode**: propose design, files and test list; wait
  for approval.
- One phase at a time (SPEC §17). Stop after each phase for review.
- Check current Authelia docs for field names and behaviour (access_control,
  OIDC clients, multi-file config, template filter, CLI flags). Don't guess.
- `AUTHELIA_VERSION` (Dockerfile ARG) is the single version source; compose
  test files and CI read it from there.

## Hard rules
- Never write to the main Authelia config. Only files in `CONFIG_MANAGED_DIR`.
- Never reimplement hashing/randomness — call the bundled `authelia` binary.
- Never put plaintext secrets in files, logs, git, snapshots or HTML (except
  the one-time secret modal).
- Never mount the Docker socket directly; use the socket proxy or signal mode.
- Every apply: validate → atomic write → git commit → restart → health check →
  auto-revert on failure.
- Preserve unknown YAML keys and comments (ruamel.yaml round-trip).
- Protected rules cannot be deleted or weakened.
- Internal-only by default: fail closed if `ALLOWED_CLIENT_CIDRS` is unset; trust
  forwarded/identity headers only from `TRUSTED_PROXY_CIDRS`. The owner's explicit
  `ALLOW_ANY_CLIENT_NETWORK=true` drops only the network check (never identity, group or 2FA)
  and shows a banner; `check_protected` then skips the outside-address probes.
- Apply is blocked when bundled and running Authelia versions differ (default).

## UI work
- **One table system:** every table is `table.data` in `.table-scroll` with a `<colgroup>` of
  `<col class="w-...">` (fixed layout; one flexible column), so columns never shift with content.
  Truncate long values with `.trunc` + `title`. Below ~66rem a row becomes a card (rem, so it follows
  the font size). `tests/e2e/test_ui.py` measures column alignment.
- **Compact type:** Pico grows its root font up to 131% on wide screens; `app.css` sets
  `--pico-font-size: 87.5%` after Pico. Screenshots include 1920 px for exactly this reason.
- Mind selector specificity against Pico (e.g. its full-width `button[type=submit]`).
- Follow SPEC §15: Pico.css + HTMX + SortableJS (all vendored), wireframes as
  the layout reference.
- After every UI change run `make screenshots`, open the PNGs and review them
  yourself against the wireframes (desktop 1280 px and mobile 390 px, light
  and dark). Fix issues before saying the work is done.
- Include updated screenshots in the PR description.
- When the owner sends an annotated screenshot, that overrides the wireframe.

## Testing
- Tests alongside code. A phase is done only when unit, integration, e2e,
  secret scan and image scan pass in CI.
- Integration tests use a real Authelia container at the pinned version —
  never mock `authelia config validate`.

## Commands
Docker must be running for integration, e2e and scan. Tooling: uv.
- `make lint` — ruff, mypy, public-repo hygiene (`scripts/check_public_hygiene.py`)
- `make test` — unit tests; one test: `uv run pytest tests/unit/test_split_config.py::test_name`
- `make test-integration` — real pinned Authelia (merge behaviour, image, split script)
- `make test-e2e` — compose stack + Playwright (first: `uv run playwright install chromium`)
- `make scan` — gitleaks + Trivy via Docker images; `make fixtures` / `make stack` — generate
  gitignored test data; `make version` — pinned Authelia version; `make dev` / `make totp` /
  `make dev-down` — local stack with hot reload
- `make screenshots` — brings the stack up, captures every screen, tears it down; then open the PNGs

## Gotchas learned in Phase 0
- The Authelia binary is glibc-linked: keep the runtime image Debian, never Alpine.
- Authelia 403s portal requests whose host is outside the session cookie domain; e2e maps
  `auth.example.com` with a Chromium host-resolver rule.
- `authelia config validate` exits 0 with warnings; parse them, don't rely on the exit code.
- Lists are replaced, maps merged, across config files: never split one section over two files.
- gitleaks `dir` scans gitignored generated fixtures; use `git --staged` for the commit check.
