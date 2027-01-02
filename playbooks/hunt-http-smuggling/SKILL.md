---
name: hunt-http-smuggling
description: Short built-in playbook for Request smuggling. A skill of the same name in your own skill folder replaces it.
---

# Request smuggling

Two servers behind one address read the length of the same request differently. What one of them leaves over becomes the start of the next request on that line.

The tool is `rawhttp`. You have it only when the planner gave it to this check. Without it, collect signs and end with `NEED: allowance: rawhttp`, and why.

## Where to look
- A proxy, CDN or load balancer in front: `Via`, `X-Cache`, `CF-Ray`, `X-Served-By`, or error pages of two different servers for two broken requests.
- HTTP/2 in front of HTTP/1.1: the front writes the lengths again. Current nginx, Caddy and Envoy refuse the classic pairs or read them safely, so downgrades from HTTP/2 are what is left there.
- Old or home-made proxies, appliances, several proxies in a row. Hosts behind the same front share the answer: one of them is enough.
- Not testable here: HTTP/3, a host that only the operator's own Chrome reaches, signed-in raw requests.

## Order
A probe costs 4 to 10 requests, a confirm up to 22. With fewer than 32 left, skip variants and keep enough for the confirm.

1. One normal GET with `http`: is the page steady, quick and not from a cache?
2. `probe` with `url` on a page that only shows something (`/`). It brings its own controls and repeats.
3. `probe` with two or three variants: `space`, `tab`, `x`. The others are `fold`, `twice`, `upper` and `crlf`.
4. `probe` with `over: h2`, plain, then with variant `crlf`. Over HTTP/2 only `x`, `upper` and `crlf` change anything, and only for H2.TE.
5. `confirm` with the technique and variant of the sign. Without a sign only for CL.0, which has no timing question, and for H2.CL and H2.TE. Four tests with hidden requests per check are all you get.
6. Where hidden requests are not allowed, a sign ends with PARTIAL and `NEED: operator: scope --raw full`.

Choose for `confirm`:
- `url`: for CL.0 a path that expects no body, such as a static file or a redirect.
- `follow`: a page that is the same each time and never comes from a cache. Look at `Age`, `X-Cache` and `CF-Cache-Status`. A cached page is answered by the front, so you see no sign although the hidden request ran, and it may be a visitor who gets that answer.
- `hidden`: a page that looks different from `follow`. An application that gives the same page for every path shows nothing; take `/robots.txt` or an API path. Best is a page that the front refuses (403 on an admin, status or metrics page), because that is worth something by itself.

`send` is for bytes that the other two do not know. Use `dry` first and read how each kind of server takes them. It proves nothing: show the same with `confirm`.

## Reading the results
| Result | Meaning | Next |
| --- | --- | --- |
| `cross` | another connection of ours got the hidden answer, twice | proven |
| `bypass` | a page that is refused directly came back when hidden, twice | proven, for that page; visitors were not shown |
| `own` | only our own connection changed | no proof; try a hidden page that the front refuses, else PARTIAL |
| `timing` | the server waited twice and answered the control twice | a sign; `confirm` |
| `unclear` | the page changes by itself, or the site began to block us | another `follow`; stop when it blocks |
| `none` | no difference, or the server refused the outer request | another variant, then the next host |

## Proof
`check_proof` with kind `desync`: the file of the confirm run (`http-NN-RAW-….json`) as attack and control, the hidden path as marker. When the hidden page holds sensitive fields, kind `fields` with that file as attack and a direct `http` GET of the same page as control shows more.

## Not a bug
- A timeout alone, also when it repeats.
- Two answers on one connection, or a changed answer on our own connection only: that is pipelining, and nobody else is touched.
- 400 for both lengths together, a closed connection, a refused HTTP/2 stream: the server does it right.
- A block page after the attack. It is the filter's answer to us.

## Worth more, without touching strangers
- Open one page behind the front's rule (admin, status, internal API) and say what it holds. One is enough.
- Show `cross` between two connections of ours and say that any visitor is in the same place. Do not wait for a real one.
- Never store or change what a visitor sends or sees: no hidden POST, no length that takes in the next request, no redirect or script for others, nothing that lands in a cache.
- Never send a complete hidden request: from then on every visitor gets the answer of the one before. The tool refuses it; do not look for a way around.
