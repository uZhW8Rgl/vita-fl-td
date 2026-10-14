"""Invoke an opt-in probe on the authenticated deployed agent, no local seeds."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx

from .cloud_agent_bridge import _credentials, _Requests, origin
from .process import run_json_command


def execute(payload):
    config = payload["configuration"]
    url = origin(config["agent_url"])
    auth = _credentials(url)
    case = payload["case"]
    session = config["agent_session_id"]
    if not isinstance(session, str) or len(session) != 12:
        raise ValueError("existing prepared chat session required")
    timeout = config.get("timeout_seconds", 600)
    requests = _Requests(timeout)
    prepared = False
    if config.get("prepare_command") and not config.get("restore_command"):
        raise ValueError("preparation requires a restoration command")
    try:
        if config.get("prepare_command"):
            reply = run_json_command(
                config["prepare_command"],
                payload,
                Path(config["work_directory"]) / "prepare.private.json",
                timeout,
            )
            if reply != {"schema_version": 1, "ready": True, "case": case, "challenge": payload["challenge"]}:
                raise ValueError("fault preparation unconfirmed")
            prepared = True
        with httpx.Client(verify=True, trust_env=False, follow_redirects=False) as client:
            reply = requests.read(
                client,
                "POST",
                url + f"/api/sessions/{session}/evaluation/transport/{case}",
                case,
                auth=auth,
                payload={"challenge": payload["challenge"]},
            )
        if reply.get("case") != case or reply.get("challenge") != payload["challenge"]:
            raise ValueError("remote probe response is not bound to this attempt")
        return reply
    finally:
        if config.get("restore_command"):
            reply = run_json_command(
                config["restore_command"],
                payload,
                Path(config["work_directory"]) / "restore.private.json",
                timeout,
            )
            if reply != {
                "schema_version": 1,
                "restored": True,
                "case": case,
                "challenge": payload["challenge"],
            }:
                raise RuntimeError("fault restoration unconfirmed")
        elif prepared:
            raise RuntimeError("prepared fault has no restoration command")


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    print(json.dumps(execute(json.load(sys.stdin))))


if __name__ == "__main__":
    main()
