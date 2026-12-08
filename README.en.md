# dsh-link

[中文](README.md) | **English**

> Remote control for a **local-only** dev service — no port forwarding, no public IP,
> no VPN client on your phone.
> A self-hosted relay lets a **plain mobile browser** drive the web UI that your machine
> binds to `127.0.0.1`. The connection password is **never uploaded**.
>
> **This is not end-to-end encrypted.** Everything except the connection password travels
> through the relay in cleartext, and anyone who controls the relay can fully operate the
> machine once you connect. Read [Read this first](#-read-this-first-the-relay-sees-your-data-and-can-drive-your-machine)
> before using it.

[Protocol spec](docs/PROTOCOL.md) · [Same-instance setup](docs/SAME-INSTANCE.md) · [Changelog](CHANGELOG.md) · [Deploy scripts](ops/)

> `<your-host>`, `<server-ip>`, `<host>` and `<your-key>` below are placeholders — replace them.

---

## What problem this solves

DSH is a local-first AI coding agent whose web UI listens on `127.0.0.1` only, so a phone on a
different network cannot reach it.

`dsh-link` builds a path **through a server you own**:

```
controlled (PC)                relay (server)              controller (phone)
     │                              │                            │
     │  ① register account + host   │                            │
     │─────────────────────────────►│                            │
     │                              │                            │
     │                              │  ② request a host          │
     │                              │◄───────────────────────────│
     │  ③ push request              │                            │
     │◄─────────────────────────────│                            │
     │                              │                            │
     │  ④ encrypt token with the    │                            │
     │     LOCAL password           │                            │
     │  ─ ─ ciphertext ─ ─ ─ ─ ─ ─ ►│                            │
     │                              │  ⑤ forward ciphertext      │
     │                              │───────────────────────────►│
     │                              │                            │
     │                              │      ⑥ decrypt locally → token
     │                              │                            │
     │  ◄══════ ⑦ then cleartext /ui forwarding (see warning) ════►│
```

- **①–⑥ matchmaking**: the relay sees only a username, ciphertext, and a timestamp. It cannot
  recover the token.
- **⑦ usage**: the controller then reaches the DSH UI through `/ui/<host>/` in an iframe.
  **All traffic in this phase is visible to the relay in cleartext.** That is the core trust
  assumption of this project.

Once connected, the controller loads the **real, uncut DSH web UI** from your machine:

| You can | Details |
|---|---|
| Read local files | Anything DSH can reach — file contents, attachments referenced in a session |
| View images / attachments | Rendered inline; the `/ui` upload allowlist covers common image formats |
| Run commands and tools | Identical to sitting at the machine, with live output |
| Read and write files | Equivalent to local operation |
| Resume a session | Start it at your desk, continue it on the bus |
| Use your installed plugins | Install the plugin into the desktop profile and the controller talks to the **same DSH instance** — your plugins, skills, tools and model config are all there |
| Streaming output | WebSocket forwarding, not polling |

![Controller preview: driving DSH on a controlled PC from a phone browser — session on the left, file panel on the right, two Python-generated images](docs/images/remote-preview.webp)

> Screenshot: session on the left, file panel on the right. `drafts/draw_two.py` is a plotting
> script DSH wrote on the spot during that session.

> "Being able to read local files" is another way of saying **file contents pass through the
> relay**. How much is visible depends on DSH's own permissions — and whatever the controller
> can see, the relay can see too.

---

## ⚠️ Read this first: the relay sees your data and can drive your machine

### In one sentence

**This is not end-to-end encryption.** The relay server can read your plaintext data, and once
a session is established, **whoever controls the relay can do anything that you can do** on
that machine.

Transport is protected by TLS, but the relay is the TLS endpoint — it holds the **decrypted**
result. "The password never leaves your machine" protects the token, and nothing after it.

### Two phases — only the first one is ciphertext

| Phase | What happens | What the relay sees | Cleartext? |
|---|---|---|---|
| ① Matchmaking | Controller tells the controlled host "I want to connect" | username, hostname, DLS1 ciphertext, timestamp | ciphertext ✅ |
| ② Usage | The actual page, chat, files and commands | **every request and response, WebSocket frames, the auth cookie** | **cleartext ❌** |

Phase ② is where the real work happens. **Why cleartext?** Because the relay is a TLS endpoint:

```
browser ──HTTPS──► relay ──WSS──► plugin ──► DSH on 127.0.0.1
                   ↑
          decrypts here, re-encrypts and forwards
```

Both TLS connections terminate at the relay, so it forwards already-decrypted content. This is
not a bug — it is what a content-aware HTTP/WebSocket reverse proxy does.

### What exactly the relay can read

| Data | Visible to the relay | Notes |
|---|---|---|
| Connection password (unwraps the DSH token) | ❌ **never** | Never uploaded; used only for local scrypt derivation |
| DSH token in plaintext | ❌ **never** | Relayed as DLS1 ciphertext; the relay has no key |
| Account password | ⚠️ hash only | Sent at login; stored as a scrypt hash, never plaintext |
| Account session cookie | ✅ **cleartext** | Issued and verified by the relay itself. `Path=/` means it also arrives with `/ui/*` requests; the tunnel strips it before forwarding to the controlled machine |
| `/ui` request line, path, query string | ✅ **cleartext** | |
| Page content (HTML / JS / CSS) | ✅ **cleartext** | Your UI structure and which sessions exist |
| **Chat content, attachments, uploaded images** | ✅ **cleartext** | They ride in request/response bodies |
| **File contents, command and tool output** | ✅ **cleartext** | What the controller sees, the relay sees |
| **DSH auth cookie** | ✅ **cleartext** | The relay must rewrite `Set-Cookie`, so it reads the value. Holding it = being logged in |
| WebSocket frames | ✅ **cleartext** | Streaming replies, realtime events |
| On-disk logs | ⚠️ deliberately minimal | host / method / path / status / byte count — **never bodies** |

> ⚠️ **"Logs don't record bodies" is not the same as "cannot be seen"**: forwarding cleartext
> means it passes through the relay process's memory. Anyone who controls that box — an operator,
> a cloud provider, an intruder — can add body logging at any time. Minimal logging reduces
> *retroactive* exposure; it does nothing against *live* inspection.

### The controlled machine is fully operable

Once connected, the following become possible against the device:

- Read and write **every file DSH can reach**
- **Execute commands and scripts**
- Change DSH settings and credentials; write startup / persistence config
- Read the **entire session history and all attachments**
- **Invoke every plugin and tool you have installed** — the more plugins, the larger the surface.
  Anything a plugin itself can do (send messages, call external APIs, drive other programs) is
  reachable

> This is not a vulnerability; it is the definition of "remote control". You are not attaching a
> chat window — you are attaching **a terminal with no second confirmation step**.

Who might end up holding that control:

| Who | How |
|---|---|
| **The relay operator** (you, or whoever lends you their relay) | Reads forwarded content directly; or lifts the `dsh-auth` cookie to impersonate the controller |
| **Cloud provider / intruder** | Root on the relay host = process memory plus the database |
| **A lost or unlocked controller device** | Operable within the session lifetime, no re-entry of the password |
| **A weak connection password** | DLS1 ciphertext is offline-bruteforceable; scrypt raises the cost, it does not make a weak password safe |
| **A hijacked link** | If TLS is not enforced, or a client ignores certificate errors |

### Do not use this for

- ❌ **Shared or multi-tenant public relays** — the operator sees everyone's data
- ❌ As "secure remote work" or a way to bypass corporate network controls
- ❌ On a controlled machine holding **customer data, PII, production credentials, private keys**
- ❌ Regulated environments (healthcare, finance, audit-trail requirements)
- ❌ Controlling machines **you do not own** or are not authorized to operate

### Want real end-to-end encryption? You have to write your own client

Making the relay blind is **not achievable with the current web client**, and it is not a config
issue — it is architectural.

The controller renders DSH's own pages inside an iframe; those pages must receive plaintext to
run, and today that plaintext is exactly what the relay forwards. To close this you must change
the shape of the controller:

- the controller stops embedding DSH's UI and becomes a **client you implement yourself**;
- every request/response is encrypted between *client ↔ plugin*, and only the plugin speaks
  plaintext to local DSH;
- the relay then handles ciphertext only, and "end-to-end" becomes a fair claim.

The cost is **rebuilding DSH's frontend request layer**, plus a client that can run the crypto.
That is too much work, and **this project does not do it today**.

### When is the web client good enough?

One question decides it: **would you accept the owner of that server reading your chats and
files?**

| Whose relay is it | Is the web client fine? |
|---|---|
| **Your own server** | ✅ Yes. The risk collapses to "I trust myself" |
| **A fully trusted friend's**, and you both know what the other is doing | ✅ Yes. The trust relationship already exists |
| Someone else's, you are just borrowing it | ⚠️ Think first: they can read all your chats, files and command output |
| Public / shared / of unknown provenance | ❌ Don't |

If relay ownership and the trust relationship are clear, the web client is functionally complete.
**You do not need to build a custom client for the phrase "zero-knowledge" alone.**

### If you are going to use it anyway

1. **Self-host the relay, single user, for yourself only.** Don't borrow someone else's; don't
   leave registration open.
2. Keep the controlled machine **separate** — a dedicated box or account, not your primary
   workstation holding production keys.
3. Turn **tool-call confirmation on** in DSH. Never let the controller auto-execute commands.
4. Disconnect when done: `tunnelEnabled: false`, or stop the plugin.
5. Rotate the **connection password** and `ui_ticket_secret` periodically; keep TLS valid.
6. Give the relay host **least privilege plus log retention**, so incidents are investigable.

> Published under MIT with **no warranty of any kind** regarding the consequences of use.
> Choosing it means placing trust in the *middle* of the path, in a server you administer —
> make sure that is the trade you want.

---

## How it works

### Encryption (DLS1)

Used **only during matchmaking**: the controller fetches ciphertext from the relay and unwraps the
DSH token with its local connection password.

| Item | Value |
|---|---|
| Key derivation | `scrypt(password, salt, N=16384, r=8, p=1)` → 32 bytes |
| Cipher | AES-256-GCM (authenticated; tampering fails loudly) |
| Format | `DLS1.` + base64url(salt16 + iv12 + tag16 + ciphertext) |
| Cost | ~50 ms per operation |
| Cross-language | Implemented in Node / Python / browser with **identical derivation** (golden-vector regression tests) |

> DLS1 protects "**the token is not visible to the relay**". It protects **nothing after**
> matchmaking. Post-matchmaking traffic is protected by TLS — and the relay lives inside that TLS.

### Two separate passwords

| Password | Where it goes | Purpose |
|---|---|---|
| **Account password** | Uploaded to the server for verification | Proves who you are |
| **Connection password** | **Never sent in any request** | Unwraps the DSH token locally |

The point of splitting them: **a database dump of the relay does not hand over the controlled
machine** — without the connection password the token cannot be decrypted. It does **not** protect
against live inspection; those are two different things.

### The `/ui` gate: exchange a ticket for a cookie

`/ui/<host>/` is an iframe navigation, which cannot carry an `Authorization` header, so `ses_`
sessions cannot gate it directly. The flow is split in two:

```
controller Web ──GET /api/v1/ui/ticket?host=<host>  (Bearer ses_xxx)──> relay
                                                                     ↓ 200 {ticket:"v1...."}
controller Web ──navigate /ui/<host>/?t=<ticket>──> relay ──verify(HMAC)──> Set-Cookie Path=/ui/<host>/
```

- The ticket is `v1.<b64url(payload)>.<b64url(HMAC-SHA256)>`; the payload contains only
  `{u: username, a: account id, e: expiry epoch}` — **no key material**.
- A ticket is valid only for the hostname it was signed for; swapping `host` invalidates it.
- Every gate failure (no ticket / expired / wrong host / host does not exist) returns
  **the same 404**. There is no 401/502 distinction, so hostname enumeration has no oracle.
- `policy.ui_require_session=false` reverts to "know the hostname and you're in" — intranet or
  migration use only. On the public internet that is effectively no gate.

See [docs/PROTOCOL.md](docs/PROTOCOL.md) §11.6 (gate and tickets) and §12.4 (session semantics).

### Threat model

| Scenario | Outcome |
|---|---|
| Relay database dumped | Account hashes, DLS1 ciphertext, timestamps. **No connection password, no DSH token** |
| Relay live-compromised (matchmaking) | Can forge ciphertext, but the controller cannot decrypt it (wrong password) |
| **Relay live-compromised (`/ui` forwarding)** | ⚠️ **Reads all plaintext data and can impersonate the controller with the cookie to take over the machine** |
| Link eavesdropping | TLS, plus ciphertext during matchmaking |
| Ciphertext replay | Consumed on read — usable exactly once |
| Weak connection password | The server publishes a strength policy and the client validates before registering, but offline brute force is still on you |

> ⚠️ Holding the token — **or that auth cookie on the relay** — is equivalent to a shell on the
> controlled machine: read and write files, execute commands, change settings, read all history
> and attachments.
> **"The relay cannot see the token" is not a security boundary** — it holds the equivalent.

---

## Quick start

### 1. Server (the relay)

```bash
# First deployment: the release archive must ship a sha256
# (the script verifies it before stopping the running service)
Get-FileHash -Algorithm SHA256 relay.zip | ForEach-Object { $_.Hash.ToLower() } |
  Set-Content -NoNewline relay.zip.sha256
scp -i ~/.ssh/<your-key> relay.zip relay.zip.sha256 \
  ops/server/install-relay-first-time.sh root@<server-ip>:/root/
ssh -i ~/.ssh/<your-key> root@<server-ip> \
  'bash /root/install-relay-first-time.sh --relay-host <your-host>'
```

Details in [ops/server/README.md](ops/server/README.md).

### 2. Controlled machine (your PC)

```bash
cd plugin
dsh plugin --profile web add $(pwd)
```

Copy the template (the real `cordis.patch.yml` holds credentials, is gitignored, and stays local):

```bash
cp plugin/cordis.patch.example.yml plugin/cordis.patch.yml
```

Then fill in your own values:

```yaml
config:
  relayUrl: "https://<your-host>/dsh-relay"
  username: "<hostname>"        # globally unique; accountname-devicename works well
  password: "<connection pwd>"  # stays on this machine, never transmitted
  bindCode: "<one-time code>"   # generated by the controller, expires in 15 min
  dshPort: <local DSH port>
```

You can skip hand-editing YAML: open DSH settings, find the `dsh-link` section, fill in relay URL,
hostname, connection password and bind code. It saves to `$DSH_HOME/dsh-link/settings.json` and
takes effect after a DSH restart. Passwords are never echoed back to the page; leaving a field
empty keeps the existing value.

> **Why `files` lists the template `cordis.patch.example.yml`:**
> `npm publish` packages only what `files` explicitly lists, and `.npmignore` cannot override
> that — putting the real `cordis.patch.yml` in the list would publish your local password.
> So the allowlist contains only the template.
>
> Side effect: a package installed from npm has no `cordis.patch.yml`, and DSH's bundle patch is
> **required** — without it the whole plugin layer is skipped. Therefore this project is
> **installed from the source directory only** (`dsh plugin add <path>`), not distributed on npm.

### 3. Controller (your phone)

Registration on a public relay is **invite-only**; codes are generated by the server admin and are
single-use.

1. Open `https://<your-host>/remote/` and register with an invite code.
2. After logging in, generate a one-time device bind code (valid 15 minutes).
3. Install the plugin on the machine to be controlled and put the code in `bindCode`
   (or DSH settings → dsh-link).
4. The plugin binds automatically on start. Once the device appears, enter the connection password.

The sign-in page and the connect page are separate URLs: `#/login` while signed out, then
`#/u/<account>` — your own page — once you sign in. **A page refresh does not sign you out**: the
relay issues an HttpOnly session cookie at login, page scripts cannot read it, and the browser
sends it for you. An already-connected device is restored after a refresh too. Use *Sign out* to
switch accounts; it revokes the server-side session and clears the cookie.

Accounts only see devices bound to them; the default quota is 3 hosts per account.

Then just open `https://<your-host>/remote/` in a browser — **no app to install**. Adding it to the
home screen is close to native (responsive layout, CSP already in place).

> There used to be a Flutter controller (`app/`). It was finished but never verified on a real
> device, and the web client covers the same functionality, so it was removed rather than
> maintained twice.

---

## API

| Method | Path | Caller | Purpose |
|---|---|---|---|
| GET | `/health` | anyone | Health check |
| GET | `/api/v1/config` | controller | Registration policy, quotas |
| POST | `/api/v1/account/register` | controller | Register an account (issues a session cookie) |
| POST | `/api/v1/account/login` | controller | Log in (issues a session cookie) |
| POST | `/api/v1/account/logout` | controller | Log out (revokes the session and clears the cookie) |
| POST | `/api/v1/device/code` | controller | Generate a one-time device bind code |
| POST | `/api/v1/device/bind` | controlled | Bind a device with a bind code |
| GET | `/api/v1/account/me` | controller | My profile (how a refresh recovers the session from the cookie) |
| GET | `/api/v1/hosts` | both | Host list (scoped to your account with a session) |
| POST | `/api/v1/register` | controlled | Register a host |
| GET | `/api/v1/poll` | controlled | Long poll for requests |
| POST | `/api/v1/respond` | controlled | Return ciphertext |
| POST | `/api/v1/fail` | controlled | Report failure |
| POST | `/api/v1/request` | controller | Initiate a request |
| GET | `/api/v1/result` | controller | Fetch ciphertext (once only) |
| GET | `/api/v1/policy` | both | Password / session / ticket policy (public subset) |
| GET | `/api/v1/ui/ticket?host=<host>` | controller | Mint a short-lived `/ui` ticket (needs an account session: `Bearer ses_xxx` header or the session cookie) |
| POST | `/api/v1/account/sessions/revoke-all` | controller | Revoke all other sessions of this account |
| * | `/ui/<hostname>/*` | controller | DSH UI delivery (gated by `policy.ui_require_session`) |
| * | `/dsh-tunnel` | controlled | The WSS tunnel dialed by the plugin |

---

## Configuration

Everything lives in `/etc/dsh-relay/config.json` (mode `640 root:dsh-relay`). **Security-relevant
parameters are deliberately configurable and the deployer decides.** The built-in set is a safe
default; override it key by key in the `policy` section. Invalid values make the service **fail at
startup** and print the offending key rather than booting half-configured.

```jsonc
{
  "host": "172.20.0.1",            // listen address — for the Caddy container only, not 0.0.0.0
  "port": 18090,                   // API port
  "tunnel_port": 18091,            // tunnel port (/ui and /dsh-tunnel)
  "db": "/var/lib/dsh-relay/relay.db",
  "relay_host": "<your-host>",     // public domain, used to derive site origin and default CORS
  "ui_ticket_secret": "",          // HMAC key for /ui tickets; pre-provision as root (see below)
  "registration": "invite",        // open | invite | closed
  "default_max_hosts": 3,
  "require_account": true,
  "bind_code_ttl_minutes": 15,
  "trusted_proxies": ["127.0.0.1", "::1", "172.20.0.3"],
  "allow_origins": [],             // CORS allowlist; empty = relay_host's own origin only
  "ui": { /* transport limits, see below */ },
  "policy": { /* security policy, see below */ }
}
```

> JSON has no comments — strip `//` lines before writing them into `config.json`. Unknown keys are
> ignored; a missing `policy` section falls back to the built-in defaults.

**`ui` (transport policy)** — `max_body_bytes` 16 MB, `upload_max_bytes` 10 MB, upload path
`/api/session/uploadFileBinary` with an image-extension allowlist (anything else → 415),
`max_ui_connections` 200, `max_tunnel_connections` 20, `max_inflight_per_tunnel` 32,
`max_ws_per_tunnel` 16, `header_timeout_seconds` 20, `body_timeout_seconds` 60,
`ui_session_per_ip_per_minute` 10, `ui_session_global_per_minute` 120,
`ui_log_cookies` false, `ui_ticket_cookie_secure` true, `ui_ticket_cookie_samesite` "None",
`deny_log_throttle_seconds` 60.

**`policy` (security)** — `password_min_length` 12, `password_max_length` 128,
`require_mixed_chars` true, `require_mixed_kinds` 3, `session_ttl_days` 7, `session_idle_hours` 24,
`session_cookie_name` "dsh-link-session" (must differ from `ui_ticket_cookie_name`),
`session_cookie_path` "/" (set it to the mount prefix, e.g. "/dsh-relay", to keep the cookie away
from `/ui` and other services on the same site — note this does **not** isolate same-origin scripts,
see the deployment-shape section),
`login_max_attempts` 5, `login_lock_seconds` 900, `ui_require_session` true,
`ui_ticket_ttl_seconds` 300, `request_per_host_per_minute` 12, `request_per_ip_per_minute` 30,
`poll_per_ip_per_minute` 600, `cooldown_threshold` 5, `cooldown_steps_seconds` [60,300,900,3600],
`forward_authorization` false.

The session cookie is issued on successful login/registration as
`HttpOnly; SameSite=Lax; Path=<session_cookie_path>`, with `Secure` decided by the
`X-Forwarded-Proto` a trusted proxy sends (omitted for direct loopback debugging). `Path` defaults to
`/` because the reverse proxy strips the mount prefix (`/dsh-relay`), so the relay never sees it —
only the deployer can narrow it. Narrowing it keeps the browser from sending the cookie to
`/ui/<host>/` and to other services on the same site.

**Do not mistake this for same-origin isolation.** `Path` only decides *which paths the browser
attaches the cookie to*. A script inside the `/ui` iframe calling
`/dsh-relay/api/v1/ui/ticket?host=other` targets a path that *matches* the narrowed prefix, so the
cookie is still sent. Measured against RFC 6265 §5.1.4:

```
session_cookie_path = "/dsh-relay"
  blocked  /ui/my-laptop/                          <- this is what it blocks
  blocked  /ui/my-laptop/api/session/uploadFileBinary
  SENT     /dsh-relay/api/v1/ui/ticket?host=other  <- lateral takeover uses exactly this
  SENT     /dsh-relay/api/v1/device/code           <- mint a bind code for an attacker device
```

What the narrowing *does* buy you: fewer places the cookie can surface (relay logs, other services
on the same site). It does not buy you isolation. Left at `/`, the cookie rides along with `/ui`
requests and the tunnel layer strips it — together with the gate ticket — before forwarding to the
controlled machine, so "don't hand it to the controlled side" is already covered in code.

**CORS and cross-origin deploys.** The remote page now sends `credentials: 'include'` on every
request (after a refresh it may only have the cookie, no bearer token). A browser accepts that
only when the response carries both `Access-Control-Allow-Origin: <exact origin>` and
`Access-Control-Allow-Credentials: true`. The relay sends the latter for any origin listed in
`allow_origins`; it is deliberately **not** sent when you configure `["*"]`, because the CORS
spec forbids a wildcard origin with credentials — such a config can only serve anonymous
requests. So a separately-hosted remote page keeps working, as long as its exact origin is listed.

**Subpath vs. subdomain.** Subpath (the default: `/remote/` + `/dsh-relay/` + `/ui/` on one host)
keeps everything same-origin. Splitting the relay onto its own subdomain (`relay.example.com`) buys
you a real origin boundary between the remote page and the `/ui` iframe — the controlled machine's
scripts can no longer reach `window.parent` — at the cost of: a CORS allowlist entry, adding the
relay origin to both `connect-src` and `frame-src` (in `index.html` **and** the Caddy header; the
browser intersects them), and keeping both names inside one registrable domain so `SameSite=Lax`
still applies. It does **not** fix the iframe borrowing the session cookie to call relay APIs:
`/ui` and the API share that subdomain, so they are still same-origin to the iframe. The Chinese
README has the full comparison table (section 四, 部署形态).

> The full table — every key, its allowed range, and what happens if you raise or lower it — is in
> the Chinese README, section 八 (8.1 / 8.2).

Two settings worth knowing:

- **`ui_ticket_secret`** — if absent the program generates one and tries to write it back to
  `config.json`, but the service runs as `dsh-relay` against a `root:dsh-relay 640` file and
  **cannot write it**. The key then lives only for that process, so every restart invalidates all
  issued tickets. Pre-provision it once as root:

  ```bash
  python3 -c "import json,secrets;p='/etc/dsh-relay/config.json';c=json.load(open(p));c.setdefault('ui_ticket_secret',secrets.token_urlsafe(48));json.dump(c,open(p,'w'),indent=2)"
  ```

  Do not copy the same secret across relays; leaking it lets anyone mint tickets for any host.

- **`trusted_proxies`** — must be the **real source IP of the reverse proxy**, not the host's
  docker gateway. Getting it wrong shows up as the plugin stuck at
  `tunnel error: upgrade rejected status=403` **with no rejection entry in the relay log**, because
  the block happens in the tunnel layer's origin check.

- **`bootstrap_token` gates the first account.** `bootstrap_unbound: true` only takes effect when
  the account table is empty **and** the request carries a matching `bootstrapToken`. Without it,
  anyone who registers first would adopt every unbound device (`assign_unbound_hosts` picks them up
  in creation order) — measured: an attacker registering first got `adopted=1`. Prefer creating the
  first account server-side with `ops/server/create-account.sh` and leaving `bootstrap_unbound` off.
- **Device registration is unauthenticated by design** (the device has no account yet), so
  `registration: "closed"` does not cover it. Two limits keep it from being an exhaustion vector:
  `policy.max_unbound_hosts` (default 200) caps how many unbound rows can exist at once, and
  `policy.unbound_host_retention_days` (default 7) reaps the ones that never come online. The port
  pool is only 900 slots (18100–18999) and nothing else reclaims them. Bound devices are never
  auto-deleted.

- **`registration` / `require_account` defaults are fail-closed.** If the config file omits them,
  the relay uses `registration: "closed"` and `require_account: true`. With `require_account: false`
  an anonymous `GET /api/v1/hosts` returns *every* online host and unbound devices can be matched
  anonymously, so only relax it on a fully trusted network. `open` registration must now be
  written explicitly.

After any change: `systemctl restart dsh-relay`. If the config is invalid the service will not come
up — read the offending key with `journalctl -u dsh-relay -n 30`.

### Switching registration mode and minting invites

```bash
python3 -c "import json;c=json.load(open('/etc/dsh-relay/config.json'));c['registration']='invite';json.dump(c,open('/etc/dsh-relay/config.json','w'),indent=2)"
systemctl restart dsh-relay

python3 -c "import sys;sys.path.insert(0,'/opt/dsh-relay');from relay.accounts import Accounts;import sqlite3;c=sqlite3.connect('/var/lib/dsh-relay/relay.db');c.row_factory=sqlite3.Row;print(Accounts(lambda: c).create_invite())"
```

---

## Single-user deployment: what to care about, what to skip

If this is just for **you** (one account, a handful of devices), most of the multi-tenant
risk above does not apply. The table below is the conclusion for that path.

| Item | Needed? | Why |
|---|---|---|
| `/ui` on its own origin (same-origin isolation) | Skip | The trigger is "a script in the controlled page laterally reaches **other devices on the same account**". With one account and one device there is nothing to reach; anything that can run script inside `/ui` (a plugin you installed) already has equivalent authority |
| Narrowing `session_cookie_path` | Optional | Only buys "fewer places the cookie can surface". It is **not** same-origin isolation |
| `registration: "closed"` | Yes | Keeps strangers from registering |
| `require_account: true` | Yes | Otherwise anonymous callers can enumerate online hosts |
| `bootstrap_unbound` + `bootstrap_token` | Create the first account with `ops/server/create-account.sh`; leave bootstrap off | That path has a "first to register adopts every unbound device" window |
| **Bind the device to the account** | Do it right after install | Unbound devices are reaped by `unbound_host_retention_days` (7 days by default) |

### The one thing that actually needs your attention

**If the relay server is compromised, the controlled machine is compromised.**

The relay terminates TLS, so it must decrypt in order to forward, which means it handles the
`dsh-auth` cookie in **plaintext** (`rewrite_cookie` only rewrites `Path`; the value passes through).
Anyone holding that string can replay it as a `Cookie` header and get into that machine's DSH
**without the connection password**. "The connection password never leaves your machine" protects
the DLS1 envelope (the token hand-off); it does not protect this. That is architectural — no code
change fixes it, only operations:

- keep that server for this purpose only; patch promptly; SSH keys only, no passwords;
- run `bash ops/server/harden-relay.sh` (ufw tightening, permission audit, systemd hardening score);
- if you suspect a leak: `POST /api/v1/account/sessions/revoke-all`, and restart DSH so `dsh-auth` rotates;
- lower `policy.session_ttl_days` / `session_idle_hours` to shrink the window a stored token is worth.

### A pitfall only single-user setups hit

`policy.unbound_host_retention_days` (default **7 days**) deletes devices that stay offline and still
have `account_id=0`. Come back from a week away and a machine that registered but was never bound
has lost its record. It self-heals (the plugin's `probeCredential` gets a 401, clears the local
`state.json` secret, and re-registers under the same host name) — but the **binding is gone**, so you
need a fresh bind code. Bind the device right after install; do not leave it unbound.

---
## Layout

```
dsh-link/
├── plugin/                 controlled-side DSH plugin (Node, single index.js)
├── relay/                  relay service (Python)
├── remote-web/             controller web app (forked from deepseek-ai/chat-demo, MIT — see its NOTICE.md)
├── docs/PROTOCOL.md        protocol specification
├── docs/SAME-INSTANCE.md   attaching the desktop instance (verified on real hardware)
├── docs/images/            documentation screenshots
├── test/                   test suites (test/tunnel/ = closed-loop tunnel tests)
├── ops/                    deploy and hardening scripts
├── _runone.py              unified runner: python _runone.py all
├── LICENSE                 MIT (remote-web/ carries an additional upstream license)
└── CHANGELOG.md            change log
```

---

## Tests

Every suite uses temporary directories and random ports and **does not touch a live server**.
`_runone.py` isolates each suite in a subprocess so service ports and class-level state cannot
bleed into one another.

| Suite | Result |
|---|---|
| Relay core | 15/15 |
| Accounts | 16/16 |
| Hardening details | 9/9 |
| Transport and abuse protection | 5/5 |
| CORS (site origin / preflight / cross-origin credentials) | 23/23 |
| Crypto (Node) | 13/13 |
| Crypto (Python) | 6/6 |
| End-to-end | 9/9 |
| Tunnel closed loop (mock DSH) | 18/18 |
| Tunnel on real hardware (dsh web) | 6/6 |
| Tunnel over the public link | 3/3 |
| Live remote-login chain | 10/10 |
| Account session cookie (new) | 23/23 |

```bash
# All relay suites in one shot (python on Windows, python3 on Linux/macOS)
python _runone.py all

# Individual suites
python test/test_relay.py
python test/test_ticket.py       # UI ticket signature / tampering / expiry
python test/test_atomic.py       # concurrent double-spend (invites, bind codes, host_busy, ports)
python test/test_ui_gate.py      # /ui gate: the enumeration oracle must be gone

# Plugin side
cd plugin && node test-crypto.mjs && node test-identity.mjs && node test-session.mjs

# Tunnel closed loop (mock upstream HTTP/SSE/WS, no internet needed)
cd test/tunnel && node run.mjs

# Real-hardware integration (requires a live DSH and a local token)
#   node test/tunnel/real-dsh.mjs
# Full live chain (requires a deployed relay)
#   node test/tunnel/live-login.mjs
```

---

## Component status

| Component | Status | Verification |
|---|---|---|
| Relay service | ✅ live | `https://<your-host>/dsh-relay/health` |
| Multi-user system | ✅ live | registration / login / quota / ownership checks |
| Controlled plugin | ✅ verified live | desktop native settings section verified; ticket login now exchanges `/?token=` for a browser cookie |
| Controller web | ✅ live | `https://<your-host>/remote/`, multi-host via `/ui/<host>/` |
| WS tunnel (data plane) | ✅ live | 10/10 public logins, including real DSH WebSocket |
| Desktop same-instance | 🧪 experimentally verified | plugin installed into the desktop profile; writes no longer rejected as `writer-held` |

### Roadmap

> The author has moved on to their studies; development is paused. Unchecked items will not move in
> the near term.

- [x] Protocol and crypto (identical across three languages)
- [x] Relay v0.2 (zero-knowledge matchmaking)
- [x] Relay v0.3 (multi-user)
- [x] Controlled-side plugin
- [x] Controller web app
- [x] Hardening (offline / concurrency / cooldown)
- [x] WS tunnel prototype (real HTTP/SSE/WS verified on hardware)
- [x] Desktop same-instance attachment (writes no longer `writer-held`)
- [x] Tunnel merged into plugin and relay (local closed loop, 13+6 checks)
- [x] Server deployment: 18091 + Caddy `/ui/*`, `/dsh-tunnel` + ufw
- [x] Controller web built and uploaded to `/remote/`, iframe through `/ui/<host>/`
- [x] Full public login verification (request → decrypt → cookie → home → WS, 10/10)
- [ ] **End-to-end encryption covering the `/ui` phase** — today the iframe receives DSH's pages
      directly and the browser must get plaintext; this requires a custom client plus
      plugin-side crypto
- [ ] Push notifications
- [ ] Multi-account switching

---

## About this project

- **Every line of code here was written by AI.** The author is a **physics student**, not a
  security, backend or operations engineer.
- The only reason it exists: **to let the author reach their own home DSH from outside.**
  It is not a product. It was not designed for other people, and it was not hardened to production
  standards.
- The author is going back to their studies. **The project is no longer actively maintained** and
  issues may not be handled promptly.

> Treat it as a **readable, modifiable, at-your-own-risk reference implementation**, not something
> to entrust a production environment to. Every security conclusion in these documents is a best
> effort engineering judgement and **is not a substitute for a professional audit**.

---

## Gotchas already hit

| Pitfall | Symptom | Fix |
|---|---|---|
| Node's built-in WebSocket | always 1006 | hand-rolled RFC 6455 |
| DSH VFS ignores subdirectories | `./src/x.js` not found | merged into a single `index.js` |
| `Config` must be a Schema | `validate` crashes | not exported; self-checked inside `apply` |
| Multiple instances on one bot | reconnects every 2–3 minutes | one bot allows exactly one long connection |
| Username case | `UPPER` silently renamed | validate the raw input |
| Missing CORS | browser `Failed to fetch` | implement OPTIONS preflight |
| Long polling saturates the proxy | Caddy 502 everywhere | keep hold time below the proxy timeout |
| Caddy container reaching the host | `127.0.0.1` unreachable | use `172.20.0.1` |
| iframe cookies | `authentication required` | cookies need `SameSite=None; Secure` |
| PowerShell 5.1 process API | `PropertyNotFound` | use PowerShell 7 |
| Cross-instance writes | `session/writer-held` | install the plugin into the desktop profile — see [docs/SAME-INSTANCE.md](docs/SAME-INSTANCE.md) |
| Desktop startup ordering | `gateway/service-unavailable` | retry after successful login, available in ~3 s |
| `/ui/<host>/` cookie loss | still unauthenticated after login | reverse-proxy must rewrite `Set-Cookie` `Path` |
| zstd session files | `Unknown frame descriptor` | multi-frame format — do not single-shot decompress; switched to RPC |
| Stopping the service before unpacking | a corrupt archive takes production down | unpack + `py_compile` + import check must all pass before `systemctl stop` |
| `ssh -R 0.0.0.0:18022:...` | workstation port 22 hung on the public internet | bind `127.0.0.1` remotely; `harden-relay.sh` removes the ufw rule for 18022 |
| `/ui` checked only the hostname | knowing the name was enough | `policy.ui_require_session=true` + ticket-for-cookie, uniform 404 |
| `/ui` used 502 to distinguish state | hostname enumeration oracle | nonexistent and unauthorized now return the identical 404 and body |
| Periodic tunnel drops | works for a while, then `/ui` 404s until reconnect | idle links are silently reclaimed by NAT / cloud security groups; added WebSocket keepalive (25 s ping, dead after 75 s without pong) and cut reconnect backoff to 10 s |

---

## License

The project as a whole is **MIT** — see the root [LICENSE](LICENSE).

The single exception is [`remote-web/`](remote-web/), forked from
[deepseek-ai/chat-demo](https://github.com/deepseek-ai/chat-demo) (MIT,
`Copyright (c) 2026 DeepSeek`). The original license and copyright notice are preserved in
[`remote-web/LICENSE`](remote-web/LICENSE).

The remote-control functionality (`components/link/`, `services/link/`) is original. Some generic
base components are still carried over unmodified from upstream, so that subdirectory must keep the
upstream license. Per-file attribution: [`remote-web/NOTICE.md`](remote-web/NOTICE.md).

The root [LICENSE](LICENSE) contains MIT text only (no appendix) so GitHub recognizes it as MIT;
third-party attribution lives in this section and [`remote-web/NOTICE.md`](remote-web/NOTICE.md).