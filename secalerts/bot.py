"""Slack bot for /cve and /trending.

Socket Mode (default): needs SLACK_BOT_TOKEN (xoxb-...) and SLACK_APP_TOKEN (xapp-...). No public URL needed.
HTTP mode: set SLACK_SIGNING_SECRET and PORT, and point the slash commands at https://<host>/slack/events.

Run: python -m secalerts.bot
"""
from __future__ import annotations

import copy
import logging
import os

from . import commands
from .__main__ import load_config


def _fresh(f):
    # merge() mutates findings; give each command its own copy of cached data
    return lambda: copy.deepcopy(f())


def build_app():
    from slack_bolt import App  # imported here so the alerts job does not need slack_bolt

    cfg = load_config(os.environ.get("SECALERTS_CONFIG", "config.toml"))
    app = App(
        token=os.environ["SLACK_BOT_TOKEN"],
        signing_secret=os.environ.get("SLACK_SIGNING_SECRET"),
    )

    @app.command("/cve")
    def cve_cmd(ack, command, respond):
        ack(response_type="ephemeral", text=f"Looking up {command.get('text', '').strip() or 'CVE'}...")
        respond(**commands.handle_cve(command.get("text", "")))

    @app.command("/trending")
    def trending_cmd(ack, command, respond):
        ack(response_type="ephemeral", text="Checking the latest findings...")
        collect = _fresh(lambda: commands.cached("collect", 600, lambda: commands.sources.collect(cfg)))
        respond(**commands.handle_trending(command.get("text", ""), collect=collect, cfg=cfg))

    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    app = build_app()
    if os.environ.get("SLACK_APP_TOKEN"):
        from slack_bolt.adapter.socket_mode import SocketModeHandler

        SocketModeHandler(app, os.environ["SLACK_APP_TOKEN"]).start()
    else:
        app.start(port=int(os.environ.get("PORT", "3000")))


if __name__ == "__main__":
    main()
