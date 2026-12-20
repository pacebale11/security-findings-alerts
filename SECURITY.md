# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub:
**Security → Report a vulnerability** on this repository. Please don't open a public issue.

## How secrets are handled

- Slack tokens and the webhook URL are read only from environment variables or GitHub Actions secrets. They are never committed, logged or stored in state files.
- `.env` and `state/` are git-ignored.
- Workflows run with read-only `GITHUB_TOKEN` permissions, pin third-party actions to commit SHAs, and don't persist git credentials.
- Pull requests from forks run tests only, without access to secrets.
- Text and links from external feeds are escaped before being posted to Slack, so a feed can't inject `@channel` mentions or non-HTTP links.
- The public web page escapes all feed text, keeps only `http(s)` links, loads only its own same-site search script (which never builds HTML from feed data), sets a strict Content-Security-Policy, and contains only finding data. Its deploy job has only `pages: write` and `id-token: write`.
