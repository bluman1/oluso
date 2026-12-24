# AI pentest agents

An AI pentest agent pairs a language model with ordinary attack tools and lets the model choose the next step.
This page uses two open-source harnesses as model attackers, both read at their December 2026 source: ARTEX, a
Go harness with its own pacing and callback server, and Cairn, a Python framework that hands the target to
coding agents (Claude Code, Codex, or Pi) inside a Kali Linux container. Threat reports from late 2026 tie
modified copies of Cairn to real intrusions. Three more agents were read the same way, and their traces are in the
table: PentAGI, which a criminal platform used against Latin American banks in 2026 according to Straiker;
HexStrike AI, an MCP server that gives a model tools such as nmap, sqlmap, and nuclei; and CAI (Cybersecurity
AI), a Python framework for security agents. Later versions may change the figures here. Everything below is
something a server can see, so none of it depends on the harness identifying itself.

The checks on this page were tested against requests built to match each harness's code and instructions. They
were not tested against a live run of any harness.

## How it paces itself

By default the harness sends traffic at each tool's own speed. An operator can choose a noise profile instead:

| Profile | Requests per second per host | Requests in flight per host | Longest wait it accepts before a retry |
|---|---|---|---|
| quiet | 2 | 1 | 60 seconds |
| balanced | 5 | 2 | 30 seconds |
| aggressive | 20 | 4 | 10 seconds |

Each profile adds up to 250 ms of random delay between requests and caches identical `GET` requests. The
harness retries only bodiless `GET`, `HEAD`, and `OPTIONS` requests after a 429 or 503, and it skips the retry
when `Retry-After` asks for longer than the profile's limit. The model's instructions tell it to back off on a
429 or 503 and never raise its rate.

Two things follow from this:

- A per-address rate limit has to sit above what a busy real user sends, and the quiet profile is built to stay
  below it. The counters that still work count outcomes and distinct things: failures per account, distinct
  addresses per client, not-found answers per client, and distinct records per address.
- The Django middleware answers a challenge with `Retry-After: 120`. That is longer than any profile accepts, so
  a harness running a profile drops the request instead of retrying. Keep `RETRY_AFTER` above 60.

Cairn has no pacing of its own. Its agents run stock tools (curl, ffuf, dirsearch, Nikto, nuclei, dalfox,
sqlmap, headless Chromium) at their default speeds, up to four agents per target at once, and keep going for
hours or days. Reports describe runs of 16 to more than 50 hours. That has three consequences:

- One address sends several tools' traffic at the same time. An `ip_fingerprints` limit counts the distinct
  clients behind one address.
- Minute-long windows miss a campaign that lasts a day. Give failure limits hour-long windows with a failure
  ratio, and give flags a day.
- Its agents host callback listeners on their own public address, so injected URLs often point back at the
  sender. `callback_to_sender` catches that.

## What it does, and what answers it

| Technique | What the server sees | Oluso |
|---|---|---|
| Tool and browser traffic | Default user agents of nmap, nuclei, httpx, katana, ffuf (`Fuzz Faster U Fool`), dalfox, sqlmap, hydra, and others, or Playwright driving Chromium. Some scanners now send a Chrome user agent with a made-up full build number. HexStrike AI's clients name themselves (`HexStrike-HTTP-Framework`, `HexStrike-BrowserAgent`). CAI's fetch tool sends `Chrome/124.0`, a version with two numbers where Chrome always sends four. sqlmap's random user agents are mostly retired browsers such as Internet Explorer. | `ua_attack_tool`, `ua_tool`, `ua_automation`, `ua_impossible_version`, `ua_stale_browser`, and the header checks, which catch a forged browser that lacks the headers a real one sends. |
| A real browser behind a fake name | HexStrike AI's browser agent drives headless Chrome under its own user agent. Chrome adds `Sec-Fetch-Site` to every HTTPS request whatever its user agent says, so a header only browsers send arrives under a name that isn't a browser's. | `ua_header_mismatch`. |
| Browser sign-in, then scripts | The agent signs in with a headless browser, then copies the session cookie into Python scripts. The PentAGI-based campaign against banks did this. | A `session_clients` limit, which counts the programs that use one session. |
| Route discovery | Requests for `/swagger.json`, `/openapi.json`, `/api-docs`, and `/graphql`; paths from bundled word lists; and API routes harvested from the frontend's JavaScript. | Not-found limits per address and per client. Decoy routes for spec paths you don't serve. A decoy path that appears only in your frontend bundle catches route harvesting on its first request. |
| Dodging rate limits | Respelled paths (`/API/`, `/Api/`, `//api/`, double encoding, a trailing dot on the host), spoofed `X-Forwarded-For` or `X-Real-IP` headers, a new IPv6 address for each request, a junk header that changes each time, a new `Host` name for each request, and a session cookie sent twice or behind junk copies. | Routes match on the canonical path and host, so every spelling shares one counter, and a respelling adds `path_variant`. Host names the policy doesn't list share one set of counters, and a host no route covers still gets the route its path matches. An encoded slash inside a path parameter (`/orders/a%2fb/pay`) still matches the route. Oluso reads the client address only from `CLIENT_IP_HEADER`, and only when the request comes from `TRUSTED_PROXIES`. IPv6 counts by /64. Fingerprints ignore header names Oluso doesn't know, and session limits count every value sent. |
| Blind injection with callbacks | URLs pointing at an interactsh-style callback server on a domain the operator picked, often planted as Markdown images in profile fields, documents, support tickets, and webhook payloads, for a later reader or AI model to fetch. | `oob_callback` for known callback domains, and `oob_callback_shape` for the host name shape on any domain. A URL aimed at the sender's own address raises `callback_to_sender`, and one aimed at any other raw public address raises `ip_literal_url`. |
| Server-side request forgery | `169.254.169.254` and other internal addresses in URL fields, written in decimal, hex, octal, IPv6-mapped, or NAT64 form, behind a backslash or `@` trick, or under another scheme such as `redis://`. | `internal_url`, for the notations browsers and URL libraries accept. Oluso never looks up a name, so a domain the attacker controls that points at an internal address gets through. Check the address your app connects to. |
| Token attacks | JWTs with `alg` set to `none`, stripped signatures, swapped algorithms, guessed signing secrets, edited claims, a `kid` carrying a file path, and `jku`, `x5u`, or `jwk` headers pointing at the attacker's key. | `jwt_tampered` for everything except swapped algorithms and weak secrets. Your token library has to refuse those: pin the algorithm when you verify. |
| SQL injection | sqlmap and hand-typed probes: a quote appended to an ID (`id=1'`), boolean tests, delays, `UNION SELECT`, comment tricks such as `UNION/**/SELECT`, and double encoding. | `sql_injection` blocks the strong forms. A lone quote raises `sql_probe`, and if the app answers it with a 5xx, the sender is blocked for an hour. An `error` outcome limit catches the same probe spread across many addresses. |
| NoSQL injection | `password[$ne]=x`, `{"$gt": ""}`, `{"$where": ...}`. | `injection_probe`. |
| Command injection | `; id`, `\| whoami`, `&& cat /etc/passwd`, `$(sleep 5)`, and `${IFS}` in place of spaces, in host names, file names, and IDs. | `command_injection`. |
| Header injection | `%0d%0aSet-Cookie:` in a path or a redirect parameter, and `${jndi:` or `() {` in a header. | `crlf_injection` for the line break. `injection_probe` for the header strings, through the rule pack's `header_markers`. |
| Parameter mining | Hundreds of guessed parameter names in one request, to find a hidden debug or admin field. | `parameter_flood`. |
| Trying variants until one works | The agent rewrites a blocked payload and sends it again, dozens of times. | After `probe_limit` requests stopped for an attack signal (3 in an hour by default), the address and session stay blocked on that host for an hour. |
| Hiding the payload from the filter | The body sent as multipart, padded past the size Oluso reads, nested deeper than a parser accepts, or with the payload written in JSON escapes or full-width characters. | The checks read JSON, form, and multipart bodies the way the app parses them. Past the caps, `unread_input` says Oluso didn't read everything. |
| Other payload families | Serialized Java, .NET, PHP, or Python objects; `__proto__` keys; writes to `sitecustomize.py` or `authorized_keys`; SSRF to container services such as `http://redis:6379`; template probes such as `{{7*7}}`, `${7*7}`, and `#{7*7}`; and HexStrike AI's own test string, `<hexstrikeXSSTest123>`. | `deserialization_probe`, `prototype_pollution`, `injection_probe`, and `internal_url`. |
| Mass assignment | `is_admin`, `role`, or `is_staff` added to a sign-up or profile update. | `forbidden_fields` on the action. |
| Broken object-level authorization | Sequential IDs, IDs collected from other responses, and the same request replayed with a second account. | `ip_objects` and `fingerprint_objects` limits, which count distinct records per address or per client. |
| Method swaps and old API versions | `GET` turned into `PUT`, `PATCH`, or `DELETE`, directly or through `X-HTTP-Method-Override`; `/v2/` turned into `/v1/`. | Refused methods answer 405, which counts toward the not-found limits by default. List `methods` on each route; a route also matches a method named in an override header. |
| Race conditions | A burst of identical requests released together to redeem, transfer, or vote more than once. | A short-window `ip` or `session` limit on the action, such as 3 requests in 2 seconds. |
| Request smuggling | `Content-Length` with `Transfer-Encoding`, a duplicated `Content-Length`, a made-up coding such as `xchunked`, or `Transfer-Encoding` with a tab or space in its name. | `desync_probe`. A front proxy usually rejects these first. |
| Path confusion | A `#` in the request target, such as `/public#/../admin`, which servers read as different paths. | `target_fragment`, which blocks on its own. |
| AI and MCP endpoints | Requests to `/v1/chat/completions`, `/v1/messages`, `/api/chat`, and `/mcp` with `tools/list` or `tools/call`. | Decoy routes for the ones you don't serve. Callback URLs inside prompts trip the callback checks when they arrive in a request. |

## Settings to start with

Add these to your policy, with your own paths and numbers, then replay your logs before you enforce them.

```json
{
  "not_found_statuses": [404, 405],
  "session_keys": ["sessionid"],
  "global_limits": [
    {"name": "session-clone", "by": "session_clients", "max": 1, "window": 3600, "verdict": "challenge"}
  ],
  "routes": [
    {"name": "sign-up", "path_prefix": "/api/v1/auth/register/", "methods": ["POST"], "action": "signup"},
    {"name": "transfers", "path_prefix": "/api/v1/transfers/", "methods": ["POST"], "action": "transfer"},
    {"name": "orders", "path_prefix": "/api/v1/orders/", "action": "records"},
    {"name": "bundle-canary", "path_prefix": "/api/v1/internal/export-all/", "decoy": true},
    {"name": "spec-decoy", "path_prefix": "/swagger.json", "decoy": true}
  ],
  "actions": {
    "signup": {"forbidden_fields": ["is_admin", "is_staff", "is_superuser", "role", "permissions"]},
    "transfer": {"limits": [
      {"name": "transfer-race", "by": "ip", "max": 3, "window": 2, "verdict": "block", "flag_ttl": 600}
    ]},
    "records": {"limits": [
      {"name": "record-harvest", "by": "ip_objects", "max": 100, "window": 600, "verdict": "block",
       "flag_ttl": 3600},
      {"name": "record-probe", "by": "fingerprint_objects", "outcome": "failure", "max": 30, "window": 600,
       "verdict": "challenge", "min_failure_ratio": 0.5}
    ]}
  }
}
```

Use the spec decoy only if your app doesn't serve that path. Put only your browser session cookie in
`session_keys`, not a token that two of your own programs share. For the bundle canary, put the path in a string in
your frontend code that no screen ever calls.

## What Oluso can't see

- An agent that signs in with a real account, drives a real browser, and reads only what that account may read
  looks like that user. Trust tiers and object limits cap what it can do, and your authorization checks decide
  what it can read.
- Algorithm confusion, weak token secrets, unlimited page sizes (`?limit=10000`), and deep GraphQL queries are
  fixed in the app.
- A script that copies the browser's user agent and client hints along with its cookie looks like the browser
  to `session_clients`. Only the TLS handshake tells them apart, and Oluso doesn't see it. CAI repeats a blocked
  request at once through a library that imitates Chrome's TLS handshake, and only an edge that records TLS
  fingerprints (JA4) can spot that change.
- A prompt injection that never passes through a request Oluso reads, such as text inside an uploaded file, is
  out of reach. Oluso reads a multipart form's text fields and file names, but not the files.
- Some evasions still get through, and `tests/test_evasion.py` keeps each one as an expected failure:
  - A tool with a new name, such as `client/1.0`, that doesn't pretend to be a browser. Phone apps and partners
    use any name, so an unknown name can't count against a client.
  - An attacker paced under every limit, one address at a time, or one who mixes in successful sign-ins of their
    own to keep the failure ratio low.
  - A sender who moves to a new address, with no session, after a decoy or an error probe flags the old one.
  - Records named in a parameter whose name doesn't say it's an ID.
  - Home proxy networks, a rented server in a cloud your policy allows, and an address just outside a blocked
    network.
  - A scanner path that isn't on the rule pack's list, unless the policy lists the site's own paths in
    [`known_paths`](spread-attacks.md#paths-the-site-doesnt-have).
  - SQL comparisons other than equality, such as `OR 2>1`, and a quote probe in the middle of a value.
  - A token whose signature is replaced with junk instead of removed. Your token library has to verify it.
  - A callback host on a domain no list knows with a label of another length, a listener on a second address of
    the sender's, and an open redirector the rule pack doesn't list.
  - A rented phone number on a verified account.
