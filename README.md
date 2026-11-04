# osmosis-auth

The single login in front of every service. It shows a login form, checks the password of the one
account, and sets a signed cookie, `osmosis_sso`, that every service under the same domain accepts.
The services check that cookie with the auth-core library, which also sends a visitor here when
they have none.

## How it fits together

- The login runs at `auth.<your domain>` (say `auth.example.org`), the services at other hosts under
  the same domain (`app.example.org`, ...).
- Every one of them gets the **same `SSO_SIGNING_KEY`**. The cookie is signed with it, so a service
  with a different key turns every login away.
- Every one of them gets the **same domain**: `OSMOSIS_AUTH_DOMAIN` here and in each service.

## Settings

Everything comes from environment variables; nothing secret or personal lives in this repository.
See [`.env.example`](.env.example).

| Variable | | What it does |
|---|---|---|
| `SSO_SIGNING_KEY` | required | Signs the cookie. Any long random string (`openssl rand -hex 32`). The service refuses to start without it. |
| `ADMIN_PASSWORD_HASH` | required | BCrypt hash of the password. Without it every login is refused. |
| `ADMIN_USERNAME` | | The account name. Default `admin`. |
| `OSMOSIS_AUTH_DOMAIN` | | The domain the services live under. Default `example.test`. `localhost` (or an IP address) for everything on one machine: plain http is then allowed and the cookie is kept to that one host. |
| `OSMOSIS_AUTH_HOME_URL` | | Where a login with nowhere else to go lands. Default `https://<domain>/`. |
| `OSMOSIS_AUTH_CLIENT_IP_HEADER` | | A header the proxy in front always overwrites with the visitor's real IP (`CF-Connecting-IP` behind Cloudflare). Used to throttle password guessing per visitor. Unset, the first `X-Forwarded-For` address is used. |
| `OSMOSIS_AUTH_PASSWORD_HASH_FILE` | | The settings file that holds `ADMIN_PASSWORD_HASH`. When set, a correct sign-in with a hash weaker than `OSMOSIS_AUTH_BCRYPT_STRENGTH` saves a stronger one there (same password; the old file is kept as `.bak-<time>`). Unset, the hash is never changed. |
| `OSMOSIS_AUTH_BCRYPT_STRENGTH` | | The bcrypt strength the hash is moved up to. Default 12 (each step doubles the work per check). |
| `OSMOSIS_AUTH_LOGIN_URL` | | This login page's own address, where `/verify` sends a visitor without a valid cookie. Default `https://auth.<domain>/`. |
| `SERVER_ADDRESS`, `SERVER_PORT` | | Where it listens. Default `127.0.0.1:8210`; the Docker image listens on every interface. |

## Password guessing

- **Per address:** 10 wrong passwords in 5 minutes from one visitor's IP pause that IP for the rest
  of the 5 minutes.
- **Per account:** 30 wrong passwords in an hour from devices that have never signed in pause *new*
  devices until the hour has passed. A device that has signed in before keeps an `osmosis_device`
  cookie (signed, kept up to 400 days, renewed on each login) and is never held by this cap, nor
  are its typos counted, so someone guessing from many addresses cannot lock you out.
- Both live in memory and start over when the service restarts. Neither is ever permanent.

## Running it

The build needs Java 25 and the `version-core` submodule (`git clone --recursive`, or
`git submodule update --init` in an existing checkout).

```bash
./gradlew clean build --parallel
cp .env.example .env        # then fill it in

# with Docker
docker build -t osmosis-auth .
docker run -d --name osmosis-auth --env-file .env -p 8210:8210 osmosis-auth

# or straight from the jar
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
here and in every service, point the services at the login with `OSMOSIS_AUTH_URL=http://localhost:8210/`,
and set `OSMOSIS_AUTH_HOME_URL` to the service to land on. Browsers send a localhost cookie to every
port, so one login covers all of them.

## Sites with no app of their own

A plain static site can't check the cookie itself, so the proxy asks the login first. `GET /verify`
answers 204 when the visitor's cookie is good, and otherwise a redirect to the login page that comes
back to the page they asked for. With Caddy:

```caddy
static.example.org {
	forward_auth 127.0.0.1:8210 {
		uri /verify
	}
	root * /var/www/static
	file_server
}
```

Caddy lets the request through on the 204 and hands anything else (the redirect) to the browser.

## The cookie

`osmosis_sso` is the base64url of `user:expiry:hex(HMAC-SHA256(SSO_SIGNING_KEY, "user:expiry"))` and
lasts 90 days. auth-core checks exactly this, and any other service can too; `SsoCookieTest` pins a
test vector that every implementation must reproduce byte for byte.
