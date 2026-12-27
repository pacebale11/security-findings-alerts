# security-findings-alerts

[![tests](https://github.com/pacebale11/security-findings-alerts/actions/workflows/test.yml/badge.svg)](https://github.com/pacebale11/security-findings-alerts/actions/workflows/test.yml)
[![security alerts](https://github.com/pacebale11/security-findings-alerts/actions/workflows/alerts.yml/badge.svg)](https://github.com/pacebale11/security-findings-alerts/actions/workflows/alerts.yml)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![live page](https://img.shields.io/badge/live-findings%20page-orange)](https://pacebale11.github.io/security-findings-alerts/)

**Get the security vulnerabilities people are actually talking about, in Slack, before your coworkers ask.**

**Live:** [pacebale11.github.io/security-findings-alerts](https://pacebale11.github.io/security-findings-alerts/), the
same findings this project sends to Slack, refreshed daily by GitHub Actions
([JSON](https://pacebale11.github.io/security-findings-alerts/findings.json)).

New CVEs are published by the hundreds every day. Most don't matter to you. This tool watches what is
*trending* in the security community, what is *confirmed exploited*, and what is *critical* in open-source
packages, merges them into one ranked feed, and posts only what's new to Slack. You can also ask it
about any CVE from Slack with `/cve` and `/trending`.

## Features

- **Four free sources, merged:** social-media hype (Intruder cvemon), exploited-in-the-wild (CISA KEV), package advisories (GitHub) and new critical CVEs from any vendor (NVD).
- **Scoring** that rewards findings that are both viral and exploited, so the important ones rise to the top.
- **What to upgrade to:** "Fixed in express 4.19.2" for open-source packages (or "No fix yet"), and a vendor advisory link for products like Fortinet or Ivanti, in Slack, `/cve` and on the page.
- **No duplicates:** remembers what it already sent.
- **Optional watchlist** to only hear about the software you use.
- **Slack alerts** via incoming webhook, plus **`/cve` and `/trending` slash commands** (Socket Mode, no public URL needed).
- **Public web page** of recent findings on GitHub Pages, updated by the same run (optional).
- **Runs anywhere:** free on GitHub Actions, or Docker / Docker Compose on any server.
- **Small and dependency-free core:** the alert job uses only the Python standard library.

## How it works

```mermaid
flowchart LR
    A[cvemon RSS<br/>trending on social media] --> M
    B[CISA KEV<br/>exploited in the wild] --> M
    C[GitHub Advisories<br/>critical / high packages] --> M
    N[NVD<br/>new critical CVEs] --> M
    M[Merge by CVE id] --> S[Score and filter]
    S --> D{Already sent?}
    D -- no --> W[Slack webhook alert]
    U[/cve and /trending in Slack/] --> BOT[Slack bot] --> M
```

| Source | What it tells you |
|---|---|
| [Intruder cvemon](https://cvemon.intruder.io/) RSS | CVEs trending on social media (hype score) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CVEs confirmed exploited in the wild, ransomware use, vendor advisory link |
| [GitHub Security Advisories](https://github.com/advisories) | New or newly reviewed critical/high advisories with affected packages and the version that fixes each |
| [NVD](https://nvd.nist.gov/) | Every CVE published in the last 3 days rated critical (about 45 a day) (CVSS 4.0 or 3.x), including vendors that publish on their own sites (for example Grafana). Also used by `/cve` |

NVD works without a key. If you add a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) as the `NVD_API_KEY` repository secret, requests skip the 6-second wait between pages.

You can add any extra RSS feed (for example breach news) in the config.

The alerts need only the Python 3.11+ standard library. The Slack command bot needs `slack_bolt`.

## Project layout

```
secalerts/
  sources.py    fetch and parse each feed
  engine.py     merge, score, filter
  slack.py      Slack message formatting and sending
  state.py      remembers sent alerts
  deps.py       watchlist from go.mod / package.json / requirements.txt
  site.py       static web page of recent findings
  commands.py   /cve and /trending logic
  bot.py        Slack bot (slack_bolt, Socket Mode)
  __main__.py   CLI: python -m secalerts
tests/          offline unit tests with fixtures
```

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
4. The `security alerts` workflow runs once a day, aimed at 01:07 UTC (08:07 in Jakarta). GitHub's scheduler is best effort and sometimes delays or drops runs, so three later backup times (10:17, 13:27 and 17:37 Jakarta) are also scheduled; a backup only does work if no run, scheduled or manual, has finished that day. Run it manually from the *Actions* tab any time. To change the times, edit the `cron` lines in `.github/workflows/alerts.yml`; pick odd minutes, because GitHub delays or skips runs at busy times like :00 and :30.

Sent history is kept in the Actions cache, so you won't get duplicates.

### Public web page (GitHub Pages)

The same workflow can publish a page listing the last 30 days of findings, with score, CVSS,
exploited / ransomware / trending signals and source links, plus a `findings.json` for other tools.
It shows what is **active now** (listed by the latest daily run) and keeps a **90-day archive**: a finding stays searchable for 90 days after
the last source listed it, with when it first appeared and, if CISA later confirmed exploitation, since when
(`Exploited since Dec 18`). Set `[site] keep_days` to change the window.
You can search it (press `/`) and filter by exploited, trending, ransomware and severity; filters are kept in the
URL, so a filtered view can be shared, e.g. `#f=exploited&sev=high` or `#view=all&q=fortinet`.

The archive lives in the Actions cache next to the sent-alert history, so no bot commits land in the repo.
If the cache is ever evicted, the next run rebuilds the archive from the published `findings.json`
(set the `SITE_URL` variable if you use a custom domain).

1. The repository must be public (or on a plan that allows Pages for private repos).
2. *Settings → Pages → Build and deployment → Source:* **GitHub Actions**.
3. *Settings → Secrets and variables → Actions → Variables* → add `PUBLISH_SITE` = `true`.
4. Run the `security alerts` workflow once. The page appears at `https://<user>.github.io/<repo>/`.

Build it locally with `python -m secalerts --dry-run --site _site` and open `_site/index.html`.

The page is static and safe to publish: all feed text is HTML-escaped, only `http(s)` links are kept,
search and filters run in one small same-site script (`app.js`) that never builds HTML from feed data, a strict Content-Security-Policy allows only that script and the page's own stylesheet, and only finding data is written
to the output (never the config, webhook or tokens). The deploy job gets only `pages: write` and
`id-token: write`.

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

### Watch your own dependencies

Point it at your dependency files and every finding that touches one of your packages gets a
:dart: **your stack** highlight in Slack and +25 score. With `mode = "all"` you still get everything
else; with `mode = "watchlist"` you only get these.

```toml
[filter]
watch_files = ["watch/go.mod", "watch/package.json", "watch/requirements.txt"]
```

- Supported: `go.mod`, `package.json` (all dependency sections) and `requirements*.txt`.
- Paths are relative to the repo (commit copies of your files, for example under `watch/`), or `https://` URLs such as a raw GitHub link to a public repo.
- Matching is exact on advisory package names (`go:github.com/gin-gonic/gin`, `npm:express`), plus a whole-word match of the short name in titles and product names. Short or generic names (`gin`, `uuid`, `core`) only match exactly, to avoid false alarms.
- With Docker, mount the files too, for example `-v $PWD/watch:/app/watch:ro`.
- Your dependency list is used only for matching. It is not shown on the public web page.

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
| Touches one of your dependencies | +25 |

Findings below `min_score` (default 30, so anything confirmed exploited gets through) are skipped. Tune in `[weights]`.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Roadmap

- Optional AI summary of each finding

## Security

See [SECURITY.md](SECURITY.md) for how secrets are handled and how to report a vulnerability.

## License

[MIT](LICENSE)
