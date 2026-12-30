#!/usr/bin/env python3
"""Minimal Mailbucket example using Python standard library only.

Usage:
  MAILBUCKET_URL=http://127.0.0.1:8090 MAILBUCKET_API_KEY=your-key python3 examples/python_otp.py
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = os.environ.get("MAILBUCKET_URL", "http://127.0.0.1:8090").rstrip("/")
API_KEY = os.environ.get("MAILBUCKET_API_KEY", "")
PLATFORM = os.environ.get("MAILBUCKET_PLATFORM", "")


def api_request(method: str, path: str, payload: dict | None = None, bearer: str = "") -> dict:
    headers = {"Accept": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    elif API_KEY:
        headers["X-API-Key"] = API_KEY
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(BASE_URL + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=35) as resp:
        raw = resp.read()
        return json.loads(raw.decode("utf-8")) if raw else {}


def wait_via_sse(address: str, token: str) -> str | None:
    url = f"{BASE_URL}/v1/events?address={urllib.parse.quote(address)}"
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "Accept": "text/event-stream"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        event_type = ""
        for raw_line in resp:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line or line.startswith(":"):
                continue
            if line.startswith("event:"):
                event_type = line.split(":", 1)[1].strip()
            elif line.startswith("data:") and event_type == "message.received":
                ev = json.loads(line.split(":", 1)[1].strip())
                print(f"[SSE] New mail: {ev.get('subject', '')} (id={ev.get('message_id', '')})")
                if ev.get("code"):
                    return ev["code"]
    return None


def wait_via_poll(address: str, token: str) -> str | None:
    path = f"/v1/messages/next?address={urllib.parse.quote(address)}&wait=25"
    req = urllib.request.Request(
        BASE_URL + path,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=35) as resp:
        if resp.status == 204:
            return None
        doc = json.loads(resp.read().decode("utf-8"))
        msg = doc.get("data", {}).get("message", {})
        print(f"[Poll] New mail: {msg.get('subject', '')}")
        return msg.get("verificationCode")


def main() -> int:
    if not API_KEY:
        print("Set MAILBUCKET_API_KEY first.", file=sys.stderr)
        return 1

    body = {"strategy": "least_used", "scopes": ["read", "seen"], "expires_in": 3600}
    if PLATFORM:
        body["platform"] = PLATFORM

    created = api_request("POST", "/v1/accounts", body)
    data = created["data"]
    address = data["address"]
    token = data["token"]
    print(f"Created mailbox: {address} (domain={data['domain']}, selection={data.get('selection')})")
    print("Waiting for verification code via SSE (falls back to long-poll)...")

    try:
        code = wait_via_sse(address, token)
    except (urllib.error.URLError, TimeoutError) as exc:
        print(f"SSE ended ({exc}), trying long-poll fallback...")
        code = wait_via_poll(address, token)

    if code:
        print(f"Verification code: {code}")
        return 0
    print("No verification code received yet.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
