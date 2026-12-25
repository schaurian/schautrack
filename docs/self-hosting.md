# Self-hosting Schautrack with Docker Compose

This guide continues from the [Quickstart](../README.md#quickstart-docker) in the
README. That gets you a running instance on `http://localhost:8080`. This page
covers what comes next: an admin account, HTTPS behind a reverse proxy, email,
single sign-on, passkeys, backups, upgrades, and what the common errors mean.

The Compose commands, the Caddy, nginx and Traefik setups (over plain HTTP, and
Caddy also with a local certificate), the backup, restore and upgrade steps and
the troubleshooting cases were run against the published `compose.yml` and
image. The TLS parts of the nginx and Traefik examples, the cron line, and the
OIDC and passkey sections are written from the code and not tested end to end.
The commands assume you are in the directory that holds `compose.yml` and
`.env`.

For Kubernetes, see the [Helm chart documentation](../helm/schautrack/README.md).

## Contents

- [Prerequisites](#prerequisites)
- [Changing the configuration](#changing-the-configuration)
- [The first admin account](#the-first-admin-account)
- [HTTPS and a reverse proxy](#https-and-a-reverse-proxy)
- [Email (SMTP)](#email-smtp)
- [AI estimation](#ai-estimation)
- [Single sign-on (OIDC)](#single-sign-on-oidc)
- [Passkeys](#passkeys)
- [Backups](#backups)
- [Upgrading](#upgrading)
- [Troubleshooting](#troubleshooting)

## Prerequisites

- Docker with the Compose v2 plugin (`docker compose version`).
- `curl`, and `openssl` for the random secrets in the quickstart. Without
  `openssl`, any source of random hex works, for example
  `od -An -tx1 -N32 /dev/urandom | tr -d ' \n'` (32 bytes, 64 hex characters).
- For anything beyond a test on your own machine: a domain name pointing at the
  host. Passkeys, secure cookies and most SSO providers need HTTPS.

## Changing the configuration

All settings live in `.env` (see [Environment Variables](../README.md#environment-variables)
for the full table). After editing it, apply the change with:

```bash
docker compose up -d
```

`up -d` recreates the containers whose configuration changed. **`docker compose
restart` does not.** It restarts the existing container with the environment it
was created with, so your edit is silently ignored.

Many settings can also be changed in the admin panel (`/admin`). A variable set
in `.env` wins over the panel, and the panel shows it locked.

If a value is clearly invalid, the app refuses to start and says which one, for
example:

```
{"level":"ERROR","msg":"config load failed","error":"FATAL: invalid configuration: AI_DAILY_LIMIT=\"ten\" is not a whole number (0 or more)\nSMTP_FROM=\"Schautrack <noreply@example.com>\" must be a bare email address such as noreply@example.com (no display name or angle brackets)"}
```

Read it with `docker compose logs web`.

## The first admin account

Schautrack has no built-in admin user. The account whose email matches
`ADMIN_EMAIL` gets the admin panel at `/admin`.

1. Open the app and register an account with the email you want to use.
   Registration asks for a captcha. Without SMTP configured, the account is
   active immediately. With SMTP, it first asks for the code it emails you.
2. Set that address in `.env`:
   ```env
   ADMIN_EMAIL=you@example.com
   ```
3. Run `docker compose up -d`. Your existing session stays signed in, and the
   **Admin** entry appears.

Registration is open to anyone who can reach the instance. Once your own
account exists, consider `ENABLE_REGISTRATION=invite` (sign-up needs an invite
code from `/admin`) or `closed`.

## HTTPS and a reverse proxy

The shipped `compose.yml` publishes the app on `127.0.0.1:8080` only, and the
app trusts the `X-Forwarded-For` header (`TRUST_PROXY=true`). Put a reverse
proxy in front of it that terminates HTTPS. Then set the public URL in `.env`:

```env
BASE_URL=https://schautrack.example.com
```

`BASE_URL` is used for SEO tags and the API docs' server entry, and it is
**required for OIDC** (it builds the callback URL).

What the proxy has to do:

- **Forward to the app** on port 3000 inside the Compose network (`web:3000`),
  or on `127.0.0.1:8080` from the host.
- **Set `X-Forwarded-For` and `X-Forwarded-Proto`.** The app uses the rightmost
  `X-Forwarded-For` entry as the client IP for rate limiting, and
  `X-Forwarded-Proto: https` to mark the session cookie `Secure` (checked
  through Caddy with HTTPS: the cookie came back `Secure`). Caddy,
  Traefik and nginx with the snippets below all handle this correctly. A
  client-supplied `X-Forwarded-For` was tested through each of them and did not
  reach the rate limiter.
- **Not buffer server-sent events** (`/events/entries` for the web app,
  `/api/v1/events` for the API). They keep every open tab up to date. The app
  sends a keepalive every 25 seconds, so any proxy read timeout above that
  works. In testing, Caddy, Traefik and nginx with its defaults all delivered
  an event within about 20 ms; the nginx settings below are a precaution
  against buffering that other nginx configuration (`gzip`, caching) can add.

If you chain two proxies (for example a CDN in front of nginx), the rightmost
entry is the CDN's address, and every visitor shares one rate-limit bucket.
Configure the inner proxy to replace `X-Forwarded-For` with the real client IP
(nginx `real_ip_header`, Traefik `forwardedHeaders.trustedIPs`, Caddy
`trusted_proxies`).

If you expose the app directly without a proxy, publish `8080:3000` instead of
`127.0.0.1:8080:3000` and set `TRUST_PROXY=false`. Otherwise any client can
choose its own rate-limit key.

### Caddy (in the same Compose project)

Caddy gets and renews a Let's Encrypt certificate by itself. Ports 80 and 443
must be reachable from the internet, and DNS must already point at the host.

`compose.override.yml`, next to `compose.yml` (Compose loads it automatically):

```yaml
services:
  caddy:
    image: caddy:2-alpine
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy-data:/data
    networks:
      - app-network
    depends_on:
      - web
    restart: unless-stopped

volumes:
  caddy-data:
```

`Caddyfile`:

```
schautrack.example.com {
	reverse_proxy web:3000
}
```

Caddy streams `text/event-stream` responses without extra configuration.

### nginx

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name schautrack.example.com;
    ssl_certificate     /etc/letsencrypt/live/schautrack.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/schautrack.example.com/privkey.pem;

    # nginx's default of 1m rejects AI photo uploads (up to 15 MB) and data
    # imports (up to 21 MB) with 413.
    client_max_body_size 25m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        # Server-sent events: stream, don't buffer, keep connections open.
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 1h;
    }
}
```

If nginx runs in the same Compose project instead of on the host, use
`proxy_pass http://web:3000;` and add `depends_on: [web]`. nginx resolves
`web` when it starts and exits if the app container is not there yet.

### Traefik (Docker labels)

Add the labels to the `web` service in `compose.override.yml`, and put Traefik
on the same network (`app-network`):

```yaml
services:
  web:
    labels:
      - traefik.enable=true
      - traefik.http.routers.schautrack.rule=Host(`schautrack.example.com`)
      - traefik.http.routers.schautrack.entrypoints=websecure
      - traefik.http.routers.schautrack.tls.certresolver=letsencrypt
      - traefik.http.services.schautrack.loadbalancer.server.port=3000
```

The entrypoint and resolver names are whatever your Traefik's static
configuration defines. Traefik streams events without extra configuration.

## Email (SMTP)

Email powers registration verification, password reset, email change and 2FA
reset. Without it, accounts are created without verification and a forgotten
password can only be reset by hand in the database.

```env
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USER=apikey
SMTP_PASS=...
SMTP_FROM=noreply@example.com
```

- **`SMTP_FROM` must be a bare address**, not `Schautrack <noreply@example.com>`.
  The display-name form is rejected at startup. Before this check it started
  fine and then failed every send with `501 ... invalid FROM parameter`.
- Port 587 uses STARTTLS (`SMTP_SECURE=false`, the default). For port 465, set
  `SMTP_SECURE=true`. With a username set, the app refuses to send credentials
  over a connection that does not offer STARTTLS.
- To try it without a real mail server, run [Mailpit](https://mailpit.axllent.org/)
  next to the app and set `SMTP_HOST=mailpit`, `SMTP_PORT=1025`, no user or
  password. Messages show up in Mailpit's web UI on port 8025.

## AI estimation

Set `AI_PROVIDER`, `AI_KEY` and `AI_MODEL` to give every user photo estimation
on your key. `AI_DAILY_LIMIT` caps requests per user per day, and is unlimited
when unset. Without a global key, users can enter their own in Settings, which
needs `AI_KEY_ENCRYPTION_SECRET` (the quickstart sets it). See
[AI Features](../README.md#ai-features) for providers and models, and the
commented-out `ollama` service in `compose.yml` for a local model.

## Single sign-on (OIDC)

```env
BASE_URL=https://schautrack.example.com
OIDC_ISSUER=https://auth.example.com/application/o/schautrack/
OIDC_CLIENT_ID=...
OIDC_CLIENT_SECRET=...
```

- Register `https://schautrack.example.com/auth/oidc/callback` as the redirect
  URI at your provider.
- Set **`BASE_URL`** (or `OIDC_REDIRECT_URL` with the full callback URL). If
  neither is set, the app sends the provider no redirect URI and the provider
  rejects the sign-in.
- The app fetches the issuer's discovery document once, at startup. If that
  fails (wrong URL, or the provider unreachable from the container), the log
  says `OIDC init failed`. The SSO button still shows on the login page, but
  sign-in through it does not work until the app is restarted with the issuer
  reachable.
- New SSO users skip invite-only mode unless `OIDC_REQUIRE_INVITE=true`.

## Passkeys

```env
PASSKEYS_RP_ID=schautrack.example.com
```

- The RP ID is the **domain only**: no `https://`, no port, no path. A value
  with any of those is rejected at startup.
- Passkeys need HTTPS (browsers allow plain HTTP only for `localhost`). Behind
  a proxy, the RP ID and origin are the public ones the browser sees, not the
  container's.
- The allowed origin defaults to `https://<RP_ID>`. If the app is also served
  from another URL (`www.` and the apex, or a non-standard port), list every
  origin in `PASSKEYS_RP_ORIGINS`, comma-separated, with scheme.
- Every passkey is bound to the RP ID. Changing it later invalidates all
  registered passkeys.

## Backups

Everything is in the PostgreSQL database: accounts, entries, settings and
sessions. Back up the database, plus your `.env` (it holds
`AI_KEY_ENCRYPTION_SECRET`, without which saved personal AI keys cannot be
decrypted).

### Taking a backup

```bash
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom' \
  > schautrack-$(date +%F).dump
```

The single quotes matter: `$POSTGRES_USER` and `$POSTGRES_DB` are expanded
inside the container, where they are set, not in your shell, where they are
not. The app keeps running during the dump.

To run it nightly, put the same command in a cron job, using the full path to
the Compose directory:

```cron
0 3 * * * cd /srv/schautrack && docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom' > backups/schautrack-$(date +\%F).dump
```

Copy the dumps off the host. A backup on the same disk does not survive the
disk.

### Restoring

Stop the app, replace the database, start the app again:

```bash
docker compose stop web
docker compose exec -T db sh -c 'dropdb -U "$POSTGRES_USER" --force "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --exit-on-error' \
  < schautrack-2026-12-25.dump
docker compose up -d
```

On a new host, set up `compose.yml` and the same `.env` first, then start only
the database and wait for it:

```bash
docker compose up -d --wait db
```

and continue with the `dropdb`/`createdb` and `pg_restore` lines above.

Sessions are in the database too, so users signed in at backup time are signed
in again after a restore.

## Upgrading

```bash
# 1. Back up first (see above). There is no downgrade: a newer version can
#    migrate the schema, and the way back is restoring the backup.
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom' \
  > schautrack-pre-upgrade.dump

# 2. Fetch the new image. `up -d` alone keeps using the image already on disk.
docker compose pull

# 3. Recreate the containers.
docker compose up -d

# 4. Check the version and the log.
curl -s http://127.0.0.1:8080/api/health
docker compose logs web --tail 20
```

Schema migrations run on startup. The log shows `schema initialization
successful` and then `server started` with the new version.

`compose.yml` uses the `latest` tag, which is the newest release. To control
when you upgrade, pin a version in `compose.yml`, for example
`image: ghcr.io/schaurian/schautrack:2.11.4` (see
[Releases](https://github.com/schaurian/schautrack/releases)), and change it
when you want to move.

Read the release notes before a major version. If a release changes
`compose.yml` itself, download the new one and keep your `.env`.

## Troubleshooting

Start with the logs: `docker compose logs web` and `docker compose ps`.

**`FATAL: invalid configuration: ...` and the `web` container keeps restarting.**
A value in `.env` is clearly wrong; the message names it. Fix it and run
`docker compose up -d`.

**`password authentication failed for user "schautrack"`.**
`POSTGRES_PASSWORD` only takes effect when the database volume is created. If
you changed it in `.env` afterwards, the database still has the old password.
Put the old password back in both `POSTGRES_PASSWORD` and `DATABASE_URL`, or
change it in the database to match:
`docker compose exec db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "ALTER USER $POSTGRES_USER PASSWORD '"'"'new-password'"'"'"'`.
The two values in `.env` must always match each other.

**`tls error: server refused TLS connection` next to another error.**
Harmless. The database driver tries TLS first and falls back to plain TCP
inside the Compose network. The line after it is the real error. Add
`?sslmode=disable` to `DATABASE_URL` to stop the TLS attempt.

**`role "root" does not exist` when running `pg_dump` or `psql`.**
The `-U "$POSTGRES_USER"` was expanded by your shell, where the variable is
empty. Wrap the command in `sh -c '...'` as in [Backups](#backups).

**`Could not send verification email` during sign-up.**
The log has `SMTP send failed` with the server's reason. Common ones: a
display-name `SMTP_FROM` (`invalid FROM parameter`), the wrong port or
`SMTP_SECURE` for that port, or a provider that wants a verified sender
address.

**A setting in `.env` has no effect.**
The container was restarted, not recreated. Run `docker compose up -d`. Also
check `/admin`: a value set there applies only when the variable is not set in
`.env`.

**`docker compose up -d` did not upgrade.**
It reuses the image already on disk. Run `docker compose pull` first.

**SSO sign-in fails, or the provider says the redirect URI is invalid or
missing.**
See [Single sign-on](#single-sign-on-oidc): the log line `OIDC init failed`,
`BASE_URL` unset, or a callback URL at the provider that does not match
`<BASE_URL>/auth/oidc/callback` exactly.

**Passkey registration fails with a browser security error.**
The page is not on HTTPS, or the browser's origin is not
`https://<PASSKEYS_RP_ID>` and not listed in `PASSKEYS_RP_ORIGINS`.

**Other tabs or linked accounts stop updating live.**
Something between the browser and the app buffers or cuts `/events/entries`.
Check the proxy configuration in [HTTPS and a reverse proxy](#https-and-a-reverse-proxy),
and any CDN in front of it.

**Everyone hits "Too many requests" at once.**
All clients share one rate-limit key: either a second proxy in front of the
first (see the note on chained proxies above), or `TRUST_PROXY=true` with a
proxy that does not set `X-Forwarded-For`.
