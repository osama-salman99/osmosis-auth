# osmosis-auth

The single login in front of every service. It shows a login form, checks the password, and sets
a signed cookie, `osmosis_sso`, that every service under the same domain accepts. The services check
that cookie with the auth-core library, which also sends a visitor here when they have none.

There is one **owner**, set in the environment, who can reach everything. Anyone else can ask for an
account; it opens nothing until the owner gives it one or more **roles** on the admin dashboard.

## What it does

- One login page and one cookie for every service under a domain.
- Sign-up by invite, with an admin dashboard where the owner hands out roles, for good or for a while.
- Answers the services' question "who is this cookie, and what may they do?" (`/api/me`).
- Guards sites that cannot check the cookie themselves, through the proxy (`/verify`).
- Slows password guessing per address and per account.

## How it fits together

- The login runs at `auth.<your domain>` (say `auth.example.org`), the services at other hosts under
  the same domain (`app.example.org`, ...).
- It is a Spring Boot service (Java 25) with server-made pages; other accounts, roles and phone
  sign-ups are kept in PostgreSQL, the owner in the environment.
- Only this service holds **`SSO_SIGNING_KEY`**, which signs the cookie. The services hold no key: they
  ask this service about every cookie with `GET /api/me`. auth-core asks at `http://127.0.0.1:8209/api/me`
  by default, a local-only port of your reverse proxy that passes to this service; or set
  `OSMOSIS_AUTH_LOOKUP_URL` in each service to this service's own address (`http://127.0.0.1:8210/api/me`).
- Every one of them gets the **same domain**: `OSMOSIS_AUTH_DOMAIN` here and in each service.
- The admin dashboard is this same service, reached at `admin.<your domain>`. Requests are told apart
  by the host asked for: the admin host serves only the dashboard and its icons, and the login host
  never serves the dashboard (anything else is a 404 on either).

## Accounts and roles

- **The owner** lives in the environment (`ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`) and needs nothing
  else: with the database down, the owner still signs in and every service still lets them in. The
  owner can't be changed, signed out or removed from the dashboard.
- **Everyone else** lives in PostgreSQL, in `users` (name, password hash, when they signed up and last
  signed in, and a "signed out everywhere" time) and `user_roles` (each role someone holds, and when it ends if
  it was given for a while). The service makes the tables
  itself, and starts and keeps working for the owner while the database is unreachable; other
  accounts then get "Accounts are down for a moment" (503).
- **Roles** give **privileges**, written `<app>:<what>`; `*` is everything and `<app>:*` is anything
  in that app. Someone can hold several roles at once, each for good or until its own end, and may do whatever any
  of them allows.

  The roles and the privileges they hand out live in two tables beside `users`: `privileges` (name,
  the app's name as people know it, what it lets someone do, whether it reaches the whole server or
  is the owner's alone, and its place in the list) and `roles` (name, its privileges separated by
  commas, and its place). The dashboard hands roles out but never changes them: edit the tables
  with SQL, and the service reads them again within a minute. A new database starts with a small
  made-up set, the server's own apps and an example:

  | Role | Privileges | Who |
  |---|---|---|
  | `osmosis` | `*` | The owner only, always, whatever the tables say. It can never be given to anyone. |
  | `guest` | `notes:view` | An example: visitors may read the notes, nothing else. |
  | `editor` | `notes:view`, `notes:edit` | An example: may change the notes too. |

- **Which privilege a sign-in needs** comes from where it goes back to: `cart.<domain>/...` needs
  `cart:*`, `coder.<domain>` needs `coder:*`, and so on (the first part of the host name). The bare
  domain and the login page need only some role; the admin host needs `admin:*`, which only the
  owner has. An account with no role yet is answered exactly like a wrong password, so nobody can tell
  which names exist; one whose roles don't reach the place it asked for sees "No access to <app>" (403).
  Neither gets a cookie.

## Signing up

`/signup` (linked from the login page, and where any app can send people) needs an invite; without one it only
says to ask the owner for a link. With one it asks for a name and a password twice.

- An invite is a link the owner makes on the admin dashboard (`/signup?invite=...`, `POST /api/invites`). It
  works once, for 7 days. Opening it uses nothing up, nor does a form that is refused (a typing mistake, a
  limit below). Only its hash is kept, in the `signup_invites` table.
- Names: 3 to 32 of `a-z 0-9 . _ -`, starting with a letter or a digit, kept in lower case. A taken
  name, a reserved one (`admin`, `root`, `guest`, `osmosis`, ...) and the owner's own get the same answer as
  a free one and use the invite up like one, and nothing is made.
- The answer shows a six-digit code. The owner sees the code of every account that waits, and lets in
  whoever can tell them theirs: someone who took another person's name first has a different code. The same
  name and password always give the same code, so a lost one comes back by asking again with a new invite.
- Passwords: 8 to 128 characters.
- Limits: 5 sign-ups an hour from one address (or one IPv6 network, a /64), 30 a day from everywhere together, and at most 50
  accounts waiting for a role at once. The form only counts when the browser says it came from
  this page (`Origin` / `Sec-Fetch-Site`).
- A sign-up sets no cookie and shows that code. The owner gets a notification from Admin
  itself saying that someone is waiting; a tap opens the dashboard. It never names anyone. Admin
  sends it with Web Push (plain JDK) to every phone that tapped
  "Turn on" in the Admin home-screen app (`/sw.js`, `/api/push/key`, `PUT /api/push/subscription`,
  owner only; phones and the signing key live in the `push_phones` and `push_key` tables). Until a
  phone has, or when none can be reached, it goes to `OSMOSIS_AUTH_NOTIFY_URL` (a notification
  inbox of your own, say) when that is set.

## The admin dashboard

`https://admin.<domain>/`, the owner only (anyone else signed in gets "No access to Admin", anyone
signed out is sent to the login). It lists every account with its roles, whether it is waiting, and
when it last signed in, and lets the owner:

- give any number of roles or take them away, each for good or **for a while** (1 day, 1 week or 1 month); once
  the while is over that role opens nothing and shows as ended. An account with no other role left signs in to
  "Your access has ended" until the owner gives it one again;
- **sign out everywhere**: every cookie the account already has stops working;
- remove the account;
- **invite** someone: each tap makes a new link to `/signup` that works once, for a week, and opens the phone's
  share sheet with it (or copies it where there is none).

Here each change counts at once; the services keep the login's answer for up to 15 seconds, so a
role taken away or a sign-out reaches them within that.

A link to `/logout` signs out at once when it is followed on one of the domain's own sites; from anywhere else
(another site, a message, a typed address) it asks first, so nobody else's link can sign you out.

Signing out ends that sign-in on the server too: the cookie is listed (only its SHA-256, until
it would have run out) in the `signed_out_cookies` table, and the login refuses it from then on, the
owner's included, so a copy of it left anywhere is worth nothing. Other devices stay signed in.

The owner's own row is shown but has no actions. Below the list, next to **Sign out**, the owner has
**Sign out other devices** (it asks once more): every owner cookie handed out before stops working, a
lost phone's included, and the device that asked gets a fresh one so it stays signed in. The moment is
kept in a small file (`OSMOSIS_AUTH_OWNER_SIGN_OUT_FILE`), not the database, so the owner still signs in,
and a lost device still stays out, while the database is down; deleting the file undoes it. Its API is
`POST /api/owner/sign-out-others`, which answers with the page's new `csrf` token.

Behind it is a small JSON API on the admin host:
`GET /api/users`, `POST /api/users/<name>/roles` with every role the account holds from now on,
`{"roles": [{"role": "guest", "days": 7}, {"role": "editor"}]}` (a role left out is taken away; `days`, 1 to 366,
ends it that many days from now, `"keep": true` leaves the end it has), `POST /api/users/<name>/sign-out` and `DELETE /api/users/<name>`. A change is accepted only
from the dashboard itself: the request's `Origin` must be the admin host and it must carry the
page's `X-CSRF-Token`. The server refuses `osmosis` as a role and any change to the owner, whatever
the request says.

## Who is signed in: `/api/me`

`GET /api/me` answers with the visitor's own id, name, roles and privileges, nothing about anyone else:

```json
{"id":"5f0c1a52-6d1b-4c0e-9f57-0f2f3a8d9c11","user":"someone","owner":false,"roles":["guest"],"privileges":["notes:view"]}
```

Signed out, expired, signed out everywhere or removed: 401 with
`{"user":null,"roles":[],"privileges":[]}`. The owner is answered without the database. The
landing page at `https://<domain>` may read it from the browser (CORS, with credentials, GET only,
for exactly that origin); no other origin and no other route gets CORS headers.

**What an app keeps for a person belongs under `id`, not under the name.** The id is made with the account, never
changes and never comes back; a name is free again once its account is removed. The owner's is always
`00000000-0000-0000-0000-000000000001`, which no other account can get.

An app with no cookie at hand (a program acting for someone) asks `GET /internal/rights?id=<id>` or `?user=<name>`,
answered on this machine only: the id, today's name, the privileges, and the moment (`since`) up to which anything
given in their name no longer counts. Someone without any rights is answered exactly like a name or an id nobody has.

## Settings

Everything comes from environment variables; nothing secret or personal lives in this repository.
See [`.env.example`](.env.example).

| Variable | | What it does |
|---|---|---|
| `SSO_SIGNING_KEY` | required | Signs the cookie. Any long random string (`openssl rand -hex 32`). The service refuses to start without it. |
| `PASSWORD_PEPPER` | required | A secret mixed into every password before it is hashed, at least 32 bytes (`openssl rand -hex 32`). The service refuses to start without it. Never change it: every Argon2id hash, the owner's included, depends on it (see break-glass below). |
| `ADMIN_PASSWORD_HASH` | required | The owner's password hash: Argon2id made by this service, or bcrypt (which is moved to Argon2id at the next correct sign-in, see `OSMOSIS_AUTH_PASSWORD_HASH_FILE`). Without it the owner can't sign in. |
| `ADMIN_USERNAME` | required | The owner's name. The service refuses to start without it. |
| `OSMOSIS_AUTH_DB_PASSWORD` | | The database password. The others: `OSMOSIS_AUTH_DB_URL` (default `jdbc:postgresql://localhost:5432/osmosis_auth`) and `OSMOSIS_AUTH_DB_USER` (default `osmosis_auth`). |
| `OSMOSIS_AUTH_ADMIN_URL` | | The dashboard's address. Default `https://admin.<domain>/`. |
| `OSMOSIS_AUTH_LANDING_ORIGIN` | | The one origin that may read `/api/me` from a browser. Default `https://<domain>`. |
| `OSMOSIS_AUTH_NOTIFY_URL` | | Where a sign-up's notification is posted while no phone has turned on Admin's own. Unset: no such notification (e.g. `http://127.0.0.1:8201/notify`). |
| `OSMOSIS_AUTH_SIGNUP_PER_IP_PER_HOUR`, `OSMOSIS_AUTH_SIGNUP_PER_DAY`, `OSMOSIS_AUTH_SIGNUP_MAX_WAITING` | | The sign-up limits. Defaults 5, 30 and 50. |
| `OSMOSIS_AUTH_OWNER_SIGN_OUT_FILE` | | Where the owner's "sign out other devices" moment is kept. Default `/var/lib/osmosis-auth/owner-signed-out-before`; its folder is made readable by the service's user only. |
| `OSMOSIS_AUTH_HASH_WAIT` | | How long a password check waits for a free hashing slot before "Busy for a moment" (503). Default `5s`. |
| `OSMOSIS_AUTH_DOMAIN` | required | The domain the services live under. The service refuses to start without it. `localhost` (or an IP address) for everything on one machine: plain http is then allowed and the cookie is kept to that one host. |
| `OSMOSIS_AUTH_HOME_URL` | | Where a login with nowhere else to go lands. Default `https://<domain>/`. |
| `OSMOSIS_AUTH_CLIENT_IP_HEADER` | | A header the proxy in front always overwrites with the visitor's real IP (`CF-Connecting-IP` behind Cloudflare). Used to throttle password guessing per visitor. Unset, the first `X-Forwarded-For` address is used. |
| `OSMOSIS_AUTH_PASSWORD_HASH_FILE` | | The settings file that holds `ADMIN_PASSWORD_HASH`. When set, a correct owner sign-in with a bcrypt (or weaker Argon2id) hash saves a fresh Argon2id one there (same password; the old file is kept as `.bak-<time>`). Unset, the owner's hash is never changed. Other accounts' hashes are always upgraded in their database row. |
| `OSMOSIS_AUTH_LOGIN_URL` | | This login page's own address, where `/verify` and the dashboard send a visitor without a valid cookie. Default `https://auth.<domain>/`. |
| `SERVER_ADDRESS`, `SERVER_PORT` | | Where it listens. Default `127.0.0.1:8210`. |

## Passwords

- New hashes are **Argon2id** (64 MiB, 3 passes, 4 lanes, 16-byte salt, 32-byte hash) over the
  password mixed with `PASSWORD_PEPPER` (`base64(HMAC-SHA256(pepper, password))`). The pepper is
  only in the environment, so a copy of the database or of the settings file alone can't be guessed
  against. Old bcrypt hashes still verify and are replaced at the next correct sign-in.
- One check takes about 0.3 s and 64 MiB. At most two run at once; a third waits up to
  `OSMOSIS_AUTH_HASH_WAIT` and then gets "Busy for a moment" (503). Two at once need the heap to
  hold about 150 MB, so run the service with **`-Xmx256m`** or more (with 160 MB it survives only
  by collecting garbage non-stop, a few MB from running out).
- A name with no account costs a full Argon2id check too, so the answer can't tell which names exist.

### Break-glass: back into the owner account

The owner's password is forgotten, or the pepper was lost or changed (which breaks every Argon2id
hash, the owner's included). As root on the server, make a fresh bcrypt hash and put it in the
owner's settings file:

```bash
htpasswd -nBC 12 "" | tr -d ':\n'     # prompts for the new password; nothing lands in shell history
```

Write the output as `ADMIN_PASSWORD_HASH='...'` in the file the service starts from, then restart
it. bcrypt doesn't use the pepper, so this works whatever happened to it; the first correct sign-in
then moves it to Argon2id with the current pepper by itself (when `OSMOSIS_AUTH_PASSWORD_HASH_FILE`
points at that file). Other accounts with Argon2id hashes made under a lost pepper can't sign in
again; remove them on the dashboard and let them sign up again.

## Password guessing

- **Per address:** 10 wrong passwords in 5 minutes from one visitor's IP pause that IP for the rest
  of the 5 minutes.
- **Per account:** 30 wrong passwords in an hour at one account, from devices that have never signed
  in to it, pause *new* devices for that account until the hour has passed. Each account counts on
  its own, so guessing at someone else's name never holds the owner. A device that has signed in
  before keeps a signed mark (`osmosis_device` for the owner, `osmosis_device_user` naming the
  account for everyone else; kept up to 400 days, renewed on each login) and is never held by this
  cap, nor are its typos counted, so someone guessing from many addresses cannot lock you out.
- A correct sign-in clears both counts.
- Both live in memory and start over when the service restarts. Neither is ever permanent.

## Running it

The build needs Java 25 and the `version-core` submodule (`git clone --recursive`, or
`git submodule update --init` in an existing checkout).

```bash
./gradlew clean build --parallel
cp .env.example .env        # then fill it in

set -a; . ./.env; set +a
java -jar build/libs/osmosis-auth-1.0.0.jar
```

Put it behind a reverse proxy that serves HTTPS (Caddy, nginx, Traefik). The service believes the
proxy's `X-Forwarded-*` headers about the visitor's address and whether the connection was secure,
so the proxy must set those itself rather than pass on what the visitor sent. Caddy does this out of
the box; with nginx, `proxy_set_header X-Forwarded-For $remote_addr;`. With no proxy at all, also set
`SERVER_FORWARD_HEADERS_STRATEGY=none`.

### Everything on one machine

Run the login and the services on `localhost` on different ports. Set `OSMOSIS_AUTH_DOMAIN=localhost`
here and in every service, point the services at the login with `OSMOSIS_AUTH_URL=http://localhost:8210/` and
`OSMOSIS_AUTH_LOOKUP_URL=http://localhost:8210/api/me`,
and set `OSMOSIS_AUTH_HOME_URL` to the service to land on. Browsers send a localhost cookie to every
port, so one login covers all of them.

## Sites with no app of their own

A site that can't check the cookie itself (a web code editor such as Coder, say) has the proxy ask the login first. `GET /verify`
answers 204 when the visitor's cookie is good **and holds `coder:*`** (in practice: the owner). A
visitor who isn't signed in gets a redirect to the login page that comes back to the page they asked
for; one who is signed in without that privilege gets "No access" (403). With Caddy:

```caddy
coder.example.org {
	forward_auth 127.0.0.1:8210 {
		uri /verify
	}
	reverse_proxy 127.0.0.1:3000
}
```

Caddy lets the request through on the 204 and hands anything else (the redirect or the 403 page) to
the browser.

## The cookie

`osmosis_sso` is the base64url of `user:expiry:signature` and lasts 90 days. The signature comes in
two kinds, and each counts for one kind of account only:

- **The owner's (v1):** `hex(HMAC-SHA256(SSO_SIGNING_KEY, "user:expiry"))`. Never accepted for any
  other name, so a service that only knows this kind stays owner-only by itself.
- **Everyone else's (v2):** the same, signed with `HMAC-SHA256(SSO_SIGNING_KEY, "osmosis-sso-users-v2")`
  as the key. Never accepted for the owner's name.

A cookie also stops counting when the account is removed or signed out everywhere (its issue time,
expiry minus 90 days, is then too old). auth-core checks exactly this, and any other service can too;
`SsoCookieTest` pins test vectors that every implementation must reproduce byte for byte.

## Licence

MIT, see LICENSE.
