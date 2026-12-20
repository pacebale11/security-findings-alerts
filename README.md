# security-findings-alerts

Get the security findings people are actually talking about, sent to Slack.

It combines three free sources, merges duplicates, scores each finding, and posts only the important new ones:

| Source | What it tells you |
|---|---|
| [Intruder cvemon](https://cvemon.intruder.io/) RSS | CVEs trending on social media (hype score) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CVEs confirmed exploited in the wild, ransomware use |
| [GitHub Security Advisories](https://github.com/advisories) | New critical/high advisories with affected packages |

You can add any extra RSS feed (for example breach news) in the config.

The alerts need only the Python 3.11+ standard library. The Slack command bot needs `slack_bolt`.

## Quick start (local)

```bash
cp config.example.toml config.toml
python -m secalerts --dry-run          # see what it would send
export SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
python -m secalerts                    # send to Slack
```

Get a webhook URL: Slack → *Apps* → create an app → **Incoming Webhooks** → *Add New Webhook to Workspace* → pick a channel.

## Slack setup (works on a free personal workspace)

You only need to be the owner of the workspace. One Slack app gives you both the alerts and the commands.

1. Go to <https://api.slack.com/apps> → **Create New App** → **From an app manifest** → pick your workspace.
2. Paste the contents of [`slack-app-manifest.yml`](slack-app-manifest.yml) → **Create**.
3. **Basic Information → App-Level Tokens → Generate Token**, add scope `connections:write`. Copy it: this is `SLACK_APP_TOKEN` (`xapp-...`).
4. **Install App → Install to Workspace**, choose the channel for alerts. Copy the **Bot User OAuth Token**: this is `SLACK_BOT_TOKEN` (`xoxb-...`).
5. **Incoming Webhooks** → copy the webhook URL for that channel: this is `SLACK_WEBHOOK_URL`.

The free plan allows 10 apps; this counts as one.

## Slack commands

| Command | What it does |
|---|---|
| `/cve CVE-2025-29927` | Description, CVSS, whether it's exploited (CISA KEV), trending (cvemon) and affected packages (GitHub) |
| `/trending` or `/trending 5` | Top findings right now, scored like the alerts |

The bot uses Socket Mode, so it needs **no public URL**: it only has to be running somewhere.

```bash
pip install -r requirements-bot.txt
export SLACK_BOT_TOKEN=xoxb-... SLACK_APP_TOKEN=xapp-...
python -m secalerts.bot
```

Where to run it: your own computer (commands work while it's on), any small VPS, or with Docker Compose:

```bash
cp .env.example .env            # fill in the three Slack values
cp config.example.toml config.toml
docker compose up -d            # runs the alerts and the bot
```

GitHub Actions can run the alerts but not the bot, because the bot has to stay running.

## Deploy option 1: GitHub Actions (free, no server)

1. Fork or copy this repo.
2. *Settings → Secrets and variables → Actions* → add `SLACK_WEBHOOK_URL`.
3. Optionally commit a `config.toml` (without the webhook URL).
4. The `security alerts` workflow runs every 30 minutes. Run it manually from the *Actions* tab to test.

Sent history is kept in the Actions cache, so you won't get duplicates.

## Deploy option 2: Docker (any server, Render, Fly.io, etc.)

```bash
docker build -t secalerts .
docker run -d --name secalerts \
  -e SLACK_WEBHOOK_URL=https://hooks.slack.com/services/... \
  -v $PWD/config.toml:/app/config.toml:ro \
  -v secalerts-state:/app/state \
  secalerts
```

`INTERVAL_MINUTES` (default 30) sets how often it checks. Set it to `0` to run once, for use with an external cron.

## Only alert on my software

In `config.toml`:

```toml
[filter]
mode = "watchlist"
watchlist = ["django", "nginx", "openssl", "express"]
```

Matching is a case-insensitive substring match against the title, description, vendor, product and package names.

## How scoring works

| Signal | Points |
|---|---|
| On cvemon's trending list | +20 |
| cvemon hype score (0 to 100) | × 0.5 |
| In CISA KEV (exploited) | +30 |
| Used in ransomware | +10 |
| Severity critical / high / medium | +25 / +15 / +5 |
| CVSS ≥ 9 / ≥ 7 | +15 / +5 |
| Seen in more than one source | +5 per extra source |

Findings below `min_score` (default 30, so anything confirmed exploited gets through) are skipped. Tune in `[weights]`.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Roadmap

- Read a `requirements.txt` / `package.json` to build the watchlist automatically
- Small web page listing recent findings
- Optional AI summary of each finding
