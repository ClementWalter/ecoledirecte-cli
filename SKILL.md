---
name: ecoledirecte-cli
description: >
  Read a French school's EcoleDirecte account from the terminal using
  ecoledirecte_cli.py — grades (notes), homework (cahier de textes), timetable
  (emploi du temps) and the internal mailbox (messagerie), and reply to or send
  messages with attachments (dry run unless --yes). Talks to the private
  EcoleDirecte JSON API (api.ecoledirecte.com/v3), the same back-end the web and
  mobile apps use, authenticating as the user (parent or student) with a rotating
  session token; handles the mandatory two-factor "question secrète" on first
  login. Every read supports --json for piping. Use when the user wants to check
  their child's or their own grades, homework, schedule or EcoleDirecte messages,
  or answer / write to the school through the messagerie.
  Triggers: "check my kid's grades", "ecoledirecte", "notes ecole directe",
  "cahier de textes", "emploi du temps", "mes messages ecole directe",
  "réponds à ce message ecole directe", "envoie un message à l'école".
allowed-tools:
  - Bash
  - Read
---

# ecoledirecte-cli

Single-file client for **EcoleDirecte**, the portal French private schools use
for grades, homework, timetables and parent↔school messaging. There is no
official public API; this drives the private JSON API at
`https://api.ecoledirecte.com/v3/` — the same one the website and apps use.

It authenticates **as the user** (a parent or student login), not via an API
key. The session token **rotates on every response**, and the first login on a
new device triggers a **two-factor security question** ("question secrète")
that the user answers once; the resulting trusted-device tokens are then stored
so future logins skip it.

## How to invoke

Invoke it as **`ecoledirecte`**, on `$PATH` through the `~/.local/bin` link that
`uv run claudine/scripts/link_clis.py` creates onto this repo's
`bin/ecoledirecte`. The link points at the checkout, so a `git pull` or an
uncommitted edit takes effect immediately with nothing to reinstall.

```bash
ecoledirecte notes
```

If `ecoledirecte` is not on `$PATH`, run `<skill-dir>/bin/ecoledirecte` (a
symlink onto the PEP 723 script; `uv` resolves the pinned deps on first run).
## Authentication

First login is **interactive** (the 2FA question can't be answered
non-interactively): in a real terminal, run `login`; without one (Claude
Desktop, an agent), run `link`; on a machine with no browser (a Claude Code
cloud session, a server), run `link --public`:

```bash
ecoledirecte login            # prompts in the terminal
ecoledirecte link             # opens a local page in the browser and returns at once
ecoledirecte link --public    # prints an HTTPS link for the user's phone, blocks until done
```

`link` serves a page on 127.0.0.1 under a random path for 5 minutes. The user
types the identifiant and password there (never in the chat or a command line)
and clicks the answer to the security question; the session is then saved as
`login` saves it. Check the result with `whoami`.

`login` prompts for the identifiant (username) and password — the password is
typed at a hidden prompt, or read from `$ECOLEDIRECTE_PASSWORD` for automation —
then, on a new device, prints the security question and its numbered choices.
The user picks the number. On success the session is written to
`~/.config/ecoledirecte-cli/config.json` (mode 600): identifiant, the
trusted-device tokens (`cn`/`cv`, so 2FA is not asked again), and the session
token.

### Reconnecting from a cloud session (`link --public`)

The same page, reached through a temporary HTTPS link. The server stays bound to
127.0.0.1 and answers only under the random token path (anything else is a 404),
and that path stays in the link whichever way it is served:

- **The one-conv relay, tried first.** When `one-conv` is on `$PATH` and joined
  to a relay (a Claude Code cloud session's bridge is), the command runs `one-conv
  live expose PORT` and the link is `https://<relay>/x/<random id>/<token>/`. It
  needs only outbound HTTPS (through `HTTPS_PROXY` when set), the relay holds
  request bodies in memory only, and the link lasts at most 15 minutes, so the
  page waits at most 840 s whatever `--timeout` says.
- **A Cloudflare quick tunnel otherwise** (no account, a random
  `*.trycloudflare.com` hostname that dies with the command). `cloudflared` comes
  from `$PATH`, else a pinned release is downloaded once to
  `~/.cache/ecoledirecte-cli/` (SHA-256 checked, no sudo), and the command waits
  for the hostname to resolve (up to 2 min) before printing the link. It needs a
  direct connection to Cloudflare on port 7844, so it is never tried when an
  HTTPS proxy is set: there the command fails with exit 1 and says why the relay
  was not available (fix: `one-conv live join`).

The password travels over HTTPS to this machine, is used in memory to sign in,
and is not stored (no Keychain on Linux).

Agent flow, step by step:

1. Run it in the background (it blocks until the user is done):
   `ecoledirecte link --public --json` (optionally `--timeout SECONDS`, default 600).
2. Read its first stdout line:
   `{"status": "waiting", "url": "https://<relay>/x/<id>/<token>/", "expires_at": "…Z"}`
   (or `https://<words>.trycloudflare.com/<token>/`). If the command exits 1
   before printing it, no link could be opened: its error says why.
3. Send the user the `url` verbatim (it carries the secret token path) and say:
   open it on your phone, sign in with your EcoleDirecte identifiant and
   password, and tap the answer to the security question if asked. Never ask for
   the password in the chat.
4. Wait for the command to exit; its last stdout line and exit code say how it went:

   | exit | last line `status` | meaning / next step |
   | ---- | ------------------ | ------------------- |
   | 0 | `connected` (+ `name`) | signed in; link closed; run the user's command |
   | 1 | `failed` (+ `error`) | sign-in failed for good (e.g. network); tell the user, run again |
   | 4 | `timeout` | nobody signed in before `--timeout`; offer a new link |
   | 130 | `cancelled` | stopped (Ctrl-C, SIGTERM, SIGINT, SIGHUP); link closed |

   A wrong password or a rejected answer does not end the command: the page
   shows the error and asks again until the timeout.
5. Confirm with `ecoledirecte whoami`, then carry on.

Without `--json` the first line is
`Open this link on your phone … (valid until …Z):<TAB><url>` and success prints
`Connected as …`; failures go to stderr with the same exit codes.

**Password storage.** EcoleDirecte has no static bearer token — the session
token rotates and expires, and re-login always needs the password. The password
is **never written to disk in cleartext**, on any OS:

- **macOS**: it goes into the login Keychain (via the `security` tool) and is
  synced to the 1Password broker; the config file never holds it. A password
  left in an older config file moves to the Keychain on first use.
- **No Keychain (Linux, a cloud VM)**: it is used in memory to sign in and then
  dropped. Only the session (token, `twofaToken`, trusted device `fa`, accounts,
  identifiant) is saved, to the file and to the broker. A password left in an
  older config file is stripped on the next command. When the token expires
  (520/525) and no password is at hand, the command fails with a message
  pointing to `link --public`: run the agent flow above.
- `login --no-store-password` keeps nothing (re-prompts on expiry); `logout`
  clears both file and Keychain.

Agents should **not** try to bypass or auto-answer the 2FA question — ask the
user to run `login` once, or run `link` (`link --public` remotely) and let them
answer on the page. Without a terminal, a command that hits the question again
fails with a message pointing to `link` instead of prompting. After that, read
commands work unattended and, where a Keychain holds the password, re-login on
their own when the token expires.

`ecoledirecte auth-status [--json]` reports where the credential lives (1Password
broker or the mode-600 working copy) and whether a sync is pending, without
secrets; `ecoledirecte auth-sync` retries a pending sync (exit 3 while pending).

## Output conventions

- **`--json` everywhere.** Every read command emits the API's own `data`
  payload — use it to chain commands or extract fields; never parse the human
  output.
- **Default output is compact tables**, one line per grade / lesson / message,
  with the id you need for the next call (message IDs, student ids) in view.
- **No silent fallbacks.** A disabled module, an unknown student or an expired
  session is an error with a one-line reason and a non-zero exit, never an
  empty result — surface it rather than reporting "nothing found".

## Commands

### 1. Check login + see what's available

```bash
ecoledirecte whoami --json
```

Shows the account (parent vs élève), the reachable students with their ids, and
each student's **enabled modules**. Use the module list to know whether `notes`,
`homework`, `timetable` will return data for a given student. If it errors with
"Not connected" or "session expired", run `link` (`link --public` in a cloud
session, see the agent flow above) or ask the user to run `login` in a terminal.

### 2. Read

All read commands accept `--json` (raw API `data`) and, where a parent has more
than one child, `--student <id-or-name>` to pick one.

```bash
ecoledirecte notes [--student NAME] [--year 2025-2026] [--json]
ecoledirecte homework [--student NAME] [--date YYYY-MM-DD] [--json]
ecoledirecte timetable [--student NAME] [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--json]
ecoledirecte messages [--folder received|sent|archived|draft] [--year 2025-2026] [--json]
ecoledirecte read <MESSAGE_ID> [--folder received] [--year 2025-2026] [--json]
ecoledirecte download <MESSAGE_ID> [--file FID] [--out DIR] [--folder received] [--year 2025-2026]
ecoledirecte mark <MESSAGE_ID>... [--read | --unread] [--year 2025-2026]
```

- `notes` — grades with per-devoir value, scale, coefficient and subject.
- `homework` — the cahier de textes: without `--date`, upcoming days and which
  have work to do; with `--date`, the detail for that day.
- `timetable` — lessons in a date range (defaults today → +7 days).
- `messages` — lists a mailbox folder in full (not just the first page of 20),
  printing each message's **ID**. `--folder` selects `received` (default),
  `sent`, `archived` or `draft`. Defaults to the **current** school year, which
  is often empty early on; pass `--year 2025-2026` (EcoleDirecte's own string
  form) to read a **previous** year — the "Année précédente" dropdown.
- `read <ID>` — opens one message: subject, sender, date, the body (base64 HTML
  decoded to plain text), and any attachments. Use `--folder sent` for a message
  from the sent folder, and the same `--year` you listed it under.
- `download <ID>` — saves the message's attachment(s) to disk (`--out DIR`,
  `--file FID` for just one) using the server's filename. The CLI only fetches
  the bytes; to *read* a PDF/image, open the saved file with your own tools (an
  agent can read the downloaded file directly). Pass the same `--folder`/`--year`
  used to find the message.
- `mark <ID>...` — marks message(s) `--read` (default) or `--unread`. Note that `read` and `download` already mark a message
  read as a side effect (the API does this on fetch, like the website); use
  `mark --unread` to undo. Pass `--year` if the message is from a past year.

For a parent account, grades/homework/timetable use the **student** id; messages
use the **family** id — the CLI picks the right one automatically.

### 3. Write to the school (reply / send)

```bash
ecoledirecte contacts [--search TEXT] [--json]
ecoledirecte reply <MESSAGE_ID> [--body TEXT | --body-file PATH] [--attach FILE]... [--all] [--no-quote] [--draft] [--yes] [--folder …] [--year …]
ecoledirecte send --to TYPE:ID... [--cc TYPE:ID]... --subject S [--body TEXT | --body-file PATH] [--attach FILE]... [--draft] [--yes]
```

Both are **dry runs by default**: they print TO/CC, subject, attachments and the
body, then stop with *"Dry run — nothing sent"*. Re-run with `--yes` to send, or
`--draft` to save into Brouillons without sending. Nothing is uploaded during a
dry run. Recommended flow for an agent: run without `--yes`, show the preview to
the user, send only once they confirm.

- Body: `--body "text"`, `--body-file PATH` (`-` = stdin), or pipe stdin. Plain
  text — blank lines become paragraphs, single newlines line breaks; markup is
  escaped. Accents are fine (entity-encoded like the website does).
- `--attach FILE` (repeatable) uploads each file through `televersement.awp`
  first, then posts the message carrying the returned descriptors; the server
  turns them into `PIECE_JOINTE` entries you can see with `read`.
- `reply <ID>` answers the original **sender**; `--all` adds every other
  recipient (minus yourself). Subject becomes `Re: …` (not stacked); the original
  is quoted below your text like the web composer (`--no-quote` to skip). A
  message with `canAnswer: false` (a circular) is refused before anything is
  sent. Opening it marks it read, as `read` does.
- `send --to` accepts the **`TYPE:ID`** printed by `contacts` (e.g. `A:301` — a
  staff member) or a name / function fragment matching exactly one contact;
  ambiguity is an error listing the candidates. `--cc` takes the same forms.
- `contacts` lists only the directories the **school** opens to this account
  (`parametrage.destAdmin` → staff, `destProf` → each child's teachers) and
  prints a note for each closed one. Many schools let parents write only to the
  administration. The teachers lookup (`professeurs.awp?idEleve=…`) is not
  verified live because the test school has `destProf` off.
- `--json` prints the API response (`{"id": <new message id>}`); the new message
  appears in `messages --folder sent` (or `draft`).

## Recipes

```bash
# Latest grades for one child, as data
ecoledirecte notes --student Alice --json

# Homework due tomorrow
ecoledirecte homework --date 2026-10-28

# This week's timetable
ecoledirecte timetable --from 2026-10-26 --to 2026-10-30

# New messages, then read one and save its attachments
ecoledirecte messages
ecoledirecte read 12345
ecoledirecte download 12345 --out ~/Downloads

# Last year's messages (the "Année précédente" dropdown)
ecoledirecte messages --year 2025-2026

# Answer the school with a document: preview first, send after the user confirms
ecoledirecte reply 12345 --body-file reply.txt --attach justificatif.pdf
ecoledirecte reply 12345 --body-file reply.txt --attach justificatif.pdf --yes

# Write to the administration: find the TYPE:ID, then draft
ecoledirecte contacts --search compta
ecoledirecte send --to A:301 --subject "Absence" --body-file msg.txt --draft
```

## Gotchas

- **Rotating token**: handled internally; each response's token is reused on the
  next call and persisted, so sequential commands don't re-login. A token the
  server no longer accepts comes back as `520 Token invalide !` or
  `525`, and both trigger one silent re-login from the Keychain password plus
  trusted device, so an unattended read on the Mac recovers on its own. Without
  a Keychain password (a cloud VM) the read fails pointing to `link --public`. Note that `whoami`
  reads the cached config and makes no API call, so it succeeds even when the
  session is dead: to check a session is alive, run a real read (`messages`).
- **Module names** (from `whoami`): `NOTES`, `CAHIER_DE_TEXTES`, `EDT`
  (emploi du temps), `MESSAGERIE`, `VIE_SCOLAIRE`, `DOCUMENTS_ELEVE`, …
- The `--year` values follow EcoleDirecte's own strings: school years like
  `2025-2026` for notes, and `2026-2027`-style for messages.

## When to use

- "Quelles sont les dernières notes de mon fils / ma fille ?"
- "Y a-t-il des devoirs pour demain ?"
- "Montre l'emploi du temps de la semaine."
- "Ai-je des nouveaux messages sur EcoleDirecte ?"
- "Réponds à la secrétaire avec le justificatif en pièce jointe."

## When NOT to use

- Paying invoices, submitting forms, deleting or archiving messages — the only
  writes are `mark` (read state) and `reply`/`send` (mailbox), and a message
  never leaves the account without `--yes` (or lands in Brouillons with
  `--draft`). Show the user the dry-run preview before passing `--yes`.
- A feature the school hasn't enabled. Availability is **per account**: each
  school turns modules on or off. If a module is off the CLI says so clearly
  (e.g. *"The 'Notes' module (NOTES) is disabled for Alice"*) — that is not a
  bug, the API genuinely won't serve it for that account. Check `whoami` to see
  which modules are enabled before promising a feature.

## Tests

```bash
uv run --script tests/test_ecoledirecte_cli.py
uv run --script tests/test_auth_contract.py
uv run --script tests/test_link.py
uv run --script tests/test_link_public.py
uv run --script tests/test_no_plaintext_password.py
```

Network-free tests: the link page flow, `link --public` (the tokenized server,
the relay link through a stub one-conv, the pinned cloudflared download and a
stub tunnel, the proxy rule, exit codes), proof that no
save path writes the password without a Keychain, and the layers below: body encoding, student resolution,
module gating, HTML/base64 decoding, message composition (HTML body, entity
escaping, recipients, payload, dry-run guard), password-storage precedence, and
the CLI help/version surface. The auth dance and the endpoints are verified live
against a real account (sending verified with `--draft`), not mocked.
