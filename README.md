# vulnwatch

Self-hosted CVE alerting with a web dashboard. It polls the official CVE List every 10 minutes, matches new and updated CVEs against your watchlist, and sends alerts to a WhatsApp group and to webhooks (Zoho Cliq, Slack, Discord, Microsoft Teams, generic JSON). It can also prepare advisory mails for your clients.

The code is plain Python. The only dependency is the PostgreSQL driver, which the Docker image installs.

## Screenshots

Dashboard

![vulnwatch dashboard](docs/dashboard.png)

Login

![vulnwatch login page](docs/login.png)

## What you get

- Dashboard: CVE counts by severity, charts, time ranges from 1 hour to 90 days plus a custom date range
- Vulnerabilities list with filters (vendor, rule, score, EPSS, KEV, text) and CSV export
- Vendors and Products, Weaknesses (CWE) and Exploited (KEV) pages
- Watchlist rules edited from the dashboard
- Alert channels with a minimum tier for each channel
- WhatsApp group alerts through WAHA (self-hosted, free)
- Client advisory mails: a draft per client for 9+ and KEV alerts, sent only when you press Send
- Login with your own email and a one-time code. No passwords are stored.

## Data sources (public, no API key)

| Source | What it gives | How often |
|---|---|---|
| CVEProject/cvelistV5 `deltaLog.json` (official CVE List on GitHub) | every new or updated CVE record | refreshed about every 7 min, keeps 30 days |
| CVE Services API `cveawg.mitre.org` | same records, used when GitHub rate limits | per record |
| CISA KEV catalog | CVEs exploited in the wild | checked every 6 h |
| NVD | CVSS score for CVEs whose own record has none (often weeks later) | daily |
| FIRST EPSS | chance of exploitation in the next 30 days | per alert |

## Alert tiers (CVSS base score)

| Score | Tier |
|---|---|
| 9.0 to 10.0 | HIGH |
| 8.0 to 8.9 | AVERAGE |
| 7.0 to 7.9 | WARNING |
| below 7.0 | no alert |
| no score yet | no alert until it gets a score (`"alert_unscored": true` in `config.json` alerts at once) |
| added to CISA KEV | EXPLOITED IN THE WILD, always alerted, any score |

Each CVE alerts once. A CVE that is updated later (for example it gets a score) alerts at that point if it now matches. A watched CVE that lands in KEV alerts again.

## Requirements

- A Linux server with Docker and the Docker Compose plugin
- About 2 GB of free disk (the WAHA image is the largest part)
- An SMTP account for the login codes. Without it the dashboard does not start.
- Optional: a spare phone number for WhatsApp alerts
- Optional: a domain name and nginx for HTTPS access

## Setup

### 1. Get the code

    git clone https://github.com/chaman-67/vulnwatch.git /opt/vulnwatch
    cd /opt/vulnwatch

### 2. Create your `.env`

    cp .env.example .env
    chmod 600 .env

Every secret lives in this file. It is in `.gitignore`, so it never goes to git. Fill in your own values:

| Variable | What to put |
|---|---|
| `WAHA_API_KEY` | long random string: `openssl rand -hex 24` |
| `WAHA_DASHBOARD_PASSWORD` | another random string |
| `VULNWATCH_PG_PASSWORD` | another random string, the database password |
| `VULNWATCH_ADMIN_EMAILS` | your email. Several admins: separate with commas. |
| `VULNWATCH_SMTP_HOST` | your SMTP server, for example `smtp.gmail.com` |
| `VULNWATCH_SMTP_PORT` | `465` (SSL) or `587` (STARTTLS) |
| `VULNWATCH_SMTP_USER` | SMTP login |
| `VULNWATCH_SMTP_PASSWORD` | SMTP password or app password |
| `VULNWATCH_SMTP_FROM` | the address the login codes come from |
| `VULNWATCH_BRAND` | optional: your organisation name, shown on the login page and in the code mail |
| `VULNWATCH_URL` | optional: the dashboard address, for example `https://cve.example.com`, shown in the code mail |

The `VULNWATCH_CLIENTMAIL_*` lines are only for client advisory mails. Leave them empty if you do not use that feature (see step 9).

### 3. Review the watchlist

`config.json` holds the starting watchlist (Magento, PHP, nginx, OpenSSL and so on). It is read only on the first start. After that the rules live in the database and you edit them from the Watchlist page.

Keep the `notify` block empty. Channels and WhatsApp are set from the dashboard.

### 4. Start

    docker compose up -d
    docker compose ps

Four containers start:

| Service | Job | Port on the host |
|---|---|---|
| `vulnwatch` | poller, runs every 10 minutes | none |
| `web` | dashboard | 127.0.0.1:8095 |
| `db` | PostgreSQL 18 | none |
| `waha` | WhatsApp gateway | 127.0.0.1:3011 |

Nothing listens on a public interface.

### 5. Load history (optional)

    docker compose exec vulnwatch python3 /app/vulnwatch.py import --days 30

This fills the dashboard with the last 30 days of CVEs. It sends no alerts.

### 6. Open the dashboard

The login cookie is marked `Secure`, so use HTTPS or a tunnel to localhost.

Quick way, an SSH tunnel from your computer:

    ssh -L 8095:127.0.0.1:8095 user@your-server

Then open `http://127.0.0.1:8095`.

Proper way, nginx with HTTPS in front:

    server {
        listen 443 ssl;
        server_name cve.example.com;
        ssl_certificate     /etc/letsencrypt/live/cve.example.com/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/cve.example.com/privkey.pem;

        # keep it private: allow only your office or VPN address
        allow 203.0.113.10;
        deny all;

        location / {
            proxy_pass http://127.0.0.1:8095;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-Proto https;
        }
    }

Do not put the dashboard on the open internet. Anyone who can reach it can register as a read-only member.

### 7. First login

1. Open the dashboard and enter an email from `VULNWATCH_ADMIN_EMAILS`.
2. A 5 digit code arrives by mail. It is valid for 10 minutes.
3. Enter the code. You are logged in as admin.

Other people register with their own email and become read-only members. An admin can change roles on the Users page.

### 8. Alert channels

**Webhooks** (Channels page): choose the type, paste the incoming webhook URL from Cliq, Slack, Discord or Teams, pick the minimum tier and save.

**WhatsApp** (Status & WhatsApp page):

1. Use a spare number, not a personal one. WAHA is an unofficial WhatsApp Web gateway and a number that looks like spam can be banned.
2. Add that number to your alert group in WhatsApp.
3. Press **Start WhatsApp session**. A QR code appears.
4. On the phone: WhatsApp, Linked devices, Link a device, scan the code. It expires in 2 to 3 minutes, so keep the phone ready before you press Start.
5. When the session shows WORKING, the groups of that number are listed. Press **Send alerts here** on your group.
6. Pick the minimum tier for WhatsApp, then press **Send test alert**.

The phone must stay online, as with WhatsApp Web.

### 9. Client advisory mails (optional)

Fill the `VULNWATCH_CLIENTMAIL_*` lines in `.env` with the mailbox the advisories go out from (host, port, user, app password, from address, sender name, signature), then:

    docker compose up -d web vulnwatch

On the Clients page add a client with To and CC addresses, then add its servers and websites and tick the software on each. When a 9+ or KEV alert matches that software, a draft appears on the Client mails page. Nothing is sent until you press Send.

## Watchlist rules

Each rule has:

- `match`: list of `{vendor, product}` globs, compared case-insensitive against the CVE's affected vendor and product and its CPEs (spaces become `_`). Example: `{"vendor": "adobe", "product": "*commerce*"}`.
- `keywords` (optional): regexes on title and description, for CVEs that come without product data.
- `exclude` (optional): regexes that drop a match.
- `min_cvss` (optional): a higher floor for a noisy product. The Linux kernel rule uses 9.0.

Check a rule against a real CVE:

    docker compose exec vulnwatch python3 /app/vulnwatch.py check CVE-2024-4577

## Commands

Run them as `docker compose exec vulnwatch python3 /app/vulnwatch.py <command>`:

| Command | What it does |
|---|---|
| `poll` | one check for new CVEs and KEV entries |
| `loop --interval 600` | poll forever (the container runs this) |
| `import --days 30` | load history into the dashboard, no alerts |
| `nvd` | look up every stored CVE without a score in NVD, no alerts |
| `backfill --days 3` | show what would have alerted, sends nothing |
| `backfill --days 3 --send` | send those alerts |
| `check CVE-XXXX-YYYY` | show which rule matches one CVE |
| `test-alert` | send a test message to every channel |
| `wa-groups` | list the WhatsApp groups of the linked number |

The first `poll` only stores the current position and alerts from the next poll on, so a new install does not flood the group.

## Settings in `config.json`

| Key | Default | Meaning |
|---|---|---|
| `min_cvss` | 7.0 | lowest score that alerts |
| `alert_unscored` | false | alert on CVEs that have no score yet |
| `alert_max_age_days` | 30 | skip alerts for CVEs published longer ago (vendors bulk-edit old records) |
| `max_alerts_per_run` | 25 | cap for one poll |

Dashboard times are shown in IST by default. To change that, add `VULNWATCH_TZ_OFFSET` (for example `+00:00`) and `VULNWATCH_TZ_NAME` (for example `UTC`) to the `environment` of the `web` service in `docker-compose.yml`.

## Update

    cd /opt/vulnwatch
    git pull
    docker compose build vulnwatch
    docker compose up -d vulnwatch web

The `web` service uses the image that the `vulnwatch` service builds, so always build `vulnwatch`.

## Backup

    docker compose exec db pg_dump -U vulnwatch vulnwatch | gzip > vulnwatch-$(date +%F).sql.gz

Also keep a copy of `.env` and `config.json`. The WhatsApp link is in the `waha-sessions` volume. If it is lost, scan the QR code again.

## Troubleshooting

| Problem | Check |
|---|---|
| `web` container keeps restarting | `docker compose logs web`. It exits when `VULNWATCH_ADMIN_EMAILS` or any `VULNWATCH_SMTP_*` value is missing. |
| No login code arrives | SMTP values in `.env`, the spam folder, `docker compose logs web` |
| Logged in but sent back to the login page | you opened it over plain HTTP on a hostname. Use HTTPS or the SSH tunnel. |
| WhatsApp session FAILED | the QR code was not scanned in time. Press Start again with the phone ready. |
| Port 3011 or 8095 already in use | change the host side of the port in `docker-compose.yml` |
| No alerts | Alerts sent and Status pages, then `backfill --days 3` to see what matches |

## Without Docker (poller only)

    useradd -r -d /opt/vulnwatch vulnwatch
    cp -r . /opt/vulnwatch && chown -R vulnwatch /opt/vulnwatch
    cp systemd/vulnwatch.* /etc/systemd/system/
    systemctl daemon-reload && systemctl enable --now vulnwatch.timer

This runs `poll` every 10 minutes with a local SQLite file and no dashboard. Webhook URLs then go in `config.json`, or in `/opt/vulnwatch/.env` as `VULNWATCH_CLIQ_URL`, `VULNWATCH_SLACK_URL`, `VULNWATCH_WEBHOOK_URL`.
