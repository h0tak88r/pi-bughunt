"""Helper for exploit scripts: the only way out of the sandbox.

    import hunt
    r = hunt.http("https://app.example.com/api/me", account="A")
    print(r.status, r.json())

Every call goes through the same checks as the http tool: scope, object ids, changes, one request at
a time per host, two seconds apart, and the request cap of this check. A refused call raises Refused.
"""
import json as _json
import os as _os
import sys as _sys

_out = _os.fdopen(3, "w", encoding="utf-8", buffering=1)
_in = _os.fdopen(4, "r", encoding="utf-8")


class Refused(Exception):
    """The request was not sent. Do not look for a way around it."""


class Response:
    def __init__(self, d):
        self.status = d["status"]
        self.headers = d["headers"]
        self.text = d["body"]
        self.evidence = d["evidence"]
        self.used = d["used"]
        self.cap = d["cap"]

    def json(self):
        return _json.loads(self.text)

    def __repr__(self):
        return f"<Response {self.status}, {len(self.text)} characters, {self.evidence}>"


def _ask(message):
    _out.write(_json.dumps(message) + "\n")
    _out.flush()
    line = _in.readline()
    if not line:
        _sys.exit("the check has ended")
    return _json.loads(line)


def http(url, method="GET", headers=None, body=None, json=None, account=None, timeout=20):
    """Send one request. body is text; json is encoded for you; account is a name such as "A"."""
    headers = {str(k): str(v) for k, v in (headers or {}).items()}
    if json is not None:
        body = _json.dumps(json)
        headers.setdefault("Content-Type", "application/json")
    if isinstance(body, bytes):
        body = body.decode("utf-8")
    d = _ask({"url": str(url), "method": method, "headers": headers, "body": body, "account": account, "timeout_ms": int(timeout * 1000)})
    if d.get("blocked"):
        raise Refused(d["error"])
    if d.get("error"):
        raise ConnectionError(d["error"])
    return Response(d)
