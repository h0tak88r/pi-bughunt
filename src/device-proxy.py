"""mitmproxy addon of pi-bughunt: what an app on a test device sends and gets, as evidence files of the check.

Hosts in scope: the program's header is added and the exchange is saved like every other request.
Hosts the program rules out: refused. Every other host (the app's vendors): passed on, only its name is noted.
"""
import hashlib, json, os, re, time
from mitmproxy import ctx, http

CFG = json.load(open(os.environ["PI_BUGHUNT_DEVICE"]))
MAX = 200_000


def match(host, rule):
    rule = re.sub(r"^[a-z]+://", "", rule.lower()).split("/")[0].split(":")[0]
    return host == rule[2:] or host.endswith(rule[1:]) if rule.startswith("*.") else host == rule


class Record:
    def __init__(self):
        self.n = 500
        self.others = {}

    def kind(self, host):
        host = host.lower()
        if any(match(host, r) for r in CFG["out_of_scope"]):
            return "out"
        if any(match(host, r) for r in CFG["in_scope"]):
            return "in"
        return "other"

    def request(self, flow: http.HTTPFlow):
        k = self.kind(flow.request.pretty_host)
        if k == "out":
            flow.response = http.Response.make(403, b"refused by pi-bughunt: this host is ruled out by the program")
        elif k == "in":
            flow.request.headers[CFG["header"]["name"]] = CFG["header"]["value"]
            path = flow.request.path.split("?")[0].rstrip("/").split("/")[-1].lower()
            # The same red line as in src/safety.ts: no real order and no payment.
            if flow.request.method not in ("GET", "HEAD", "OPTIONS") and re.search(r"^(?:orders?|checkouts?|pay|payments?|purchase|subscribe|place-?order|complete)$", path):
                flow.response = http.Response.make(403, b"refused by pi-bughunt: this could place a real order or payment")

    def response(self, flow: http.HTTPFlow):
        host = flow.request.pretty_host
        if self.kind(host) != "in":
            self.others[host] = self.others.get(host, 0) + 1
            with open(os.path.join(CFG["evidence_dir"], "device-other-hosts.json"), "w") as f:
                json.dump(self.others, f, indent=1)
            return
        self.n += 1
        raw = flow.response.content or b""
        body = raw.decode("utf-8", "replace")
        sent = (flow.request.content or b"").decode("utf-8", "replace")
        at = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000Z"
        record = {
            "at": at,
            "check": CFG["check"],
            "request": {"method": flow.request.method, "url": flow.request.pretty_url, "account": None, "through": "the app on a test device", "headers": dict(flow.request.headers), "body": sent[:MAX] or None},
            "response": {"status": flow.response.status_code, "statusText": flow.response.reason or "", "headers": dict(flow.response.headers), "bytes": len(raw), "truncated": len(body) > MAX, "sha256": hashlib.sha256(raw).hexdigest(), "body": body[:MAX]},
            "error": None,
        }
        file = os.path.join(CFG["evidence_dir"], f"http-{self.n}-{flow.request.method}-{at.replace(':', '-').replace('.', '-')}.json")
        with open(os.open(file, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
            json.dump(record, f, indent=2)


addons = [Record()]
