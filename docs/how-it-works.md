# How it works

Oluso reads two files and keeps a set of counters. The rule pack says what attacks look like everywhere. The
policy says what one business protects and how strictly. The counters remember what each address, client,
account, and endpoint has done recently. A decision combines the three and nothing else.

## The request

`Request.build(method, host, path, headers, ip=..., country=..., asn=..., body=..., query=..., scheme=...)` takes
headers as a dict or a list of pairs. Names are lowercased. The host loses its port and any trailing dot, so
`api.example.com.` is `api.example.com`. An IPv4 address that a dual-stack server reports as `::ffff:203.0.113.5`
becomes `203.0.113.5`. Set `headers_complete=False` when the source kept only some headers (an nginx combined log
keeps the user agent and the referer), so checks that look for a missing header don't fire on a log format. Set
`scheme` to `http` or `https` when you know it; browsers send `Sec-Fetch-*` and client hints only over HTTPS, so
the checks for those skip a request known to be plain HTTP. Set `body_complete=False` when the adapter didn't
read the whole body.

Routes match on the canonical form of the path: percent-decoded until it stops changing (up to three rounds),
lowercase, with `\` read as `/`, `;parameters` dropped, repeated slashes and dot segments collapsed, and no
trailing slash. `/API/Auth/Login/`, `//api/auth/login`, `/api/auth/%6cogin`, and `/api/auth/%256cogin` all reach
the route for `/api/auth/login`, so an attacker can't dodge a sign-in limit by respelling the path. A request that
reaches a route only through such a respelling also gets the `path_variant` signal. A route also matches when
`X-HTTP-Method-Override`, `X-HTTP-Method`, or `X-Method-Override` names one of its methods, since some frameworks
obey those headers.

The checks judge the body the way the app will parse it. JSON, URL-encoded forms, and the text fields of
multipart forms are parsed, along with JSON inside a string value, one level down. A file part counts by its
file name, not its contents. Parsing stops at 1 MB of body, 2,000 names and values, 32 levels of nesting, or 200
multipart parts; past any of these, the `unread_input` signal says so. A multipart boundary ends a part only at the
start of a line, as RFC 2046 says. These bodies also get `unread_input`, since the app's parser may read them another
way:

- A multipart body that breaks those rules: the boundary in the middle of a line, line breaks other than CRLF, two
  boundaries or an unusual one in the header, text before the first boundary, part headers other than the ones
  browsers write, a part with no name, no closing boundary, or parts after it.
- A multipart part with an empty file name and some content. Django reads it as a field and other parsers read it
  as a file, so its text is judged as well.
- A body whose Content-Type, or a multipart `_charset_` field, names a character set other than UTF-8, ASCII, or
  Latin-1, such as UTF-16 or IBM037. Django and Spring decode the body in that set, so its bytes are other text to
  the app.
- A body labeled JSON that doesn't parse.

A byte order mark before JSON is skipped, as Python's and Express's parsers skip it. A repeated query parameter counts
each value on its own and all of them joined with commas, as some frameworks join them.

## Request checks

Each check adds a signal with a weight. The score is the sum, capped at 100. A hard signal blocks on its own.

A crawler the rule pack lists in `verified_crawlers` (Googlebot, Bingbot, Applebot, GPTBot, OAI-SearchBot, and
DuckDuckBot in the default pack), whose user agent names it and whose address is inside the networks its operator
publishes, skips the user agent and header checks and `datacenter`, because crawlers send none of the headers
browsers send and their Chrome lags behind. Everything it sends is still checked, and its limits still count. The
decision notes `verified crawler <name>`.

| Signal | Weight | Fires when |
|---|---|---|
| `ua_missing` | 40 | There is no user agent. |
| `ua_attack_tool` | 80 | The user agent matches a rule pack entry for a scanner or a known campaign. |
| `ua_forged` | 60 | The user agent starts with `Mozilla/5.0` but lacks the engine token (`Gecko`) every browser sends, and isn't a `compatible;` crawler. |
| `ua_automation` | 50 | The user agent or client hints name an automation framework, such as `HeadlessChrome`. |
| `ua_tool` | 25 | The user agent is a command-line tool or HTTP library, such as `curl/` or `python-requests/`. |
| `ua_header_mismatch` | 50 | The user agent isn't a browser's, but the request carries `Sec-Fetch-Site` or `Sec-CH-UA`, which only browsers send. A real browser running under a user-agent override does this. Node's built-in `fetch` sends `Sec-Fetch-Mode` alone, which doesn't count. An app that gives its own web view a custom user agent can trip it, which is why it doesn't challenge alone. |
| `ua_impossible_version` | 40 | A plain desktop Chrome user agent carries a full build number such as `142.0.6280.45`. Real desktop Chrome has sent `<major>.0.0.0` since version 101, so the string was copied or made up. Some scanners send these. It also fires on any Chrome version that isn't four numbers, such as `Chrome/124.0`, which no Chrome has ever sent. |
| `ua_stale_browser` | 20 | Desktop Chrome or Firefox older than the rule pack's minimum. Auto-update keeps real desktops current. Chrome 109 on Windows 7 and 8 is exempt, since it's the last version those systems can run. Internet Explorer and Opera on its old Presto engine count too: random user-agent lists, such as sqlmap's, are full of them. Opera Mini, which still sends a Presto-era string on feature phones, is exempt. Edge sends an Internet Explorer string for intranet sites in IE mode, so this signal alone never challenges. |
| `no_accept_language` | 30 | A browser user agent arrives without `Accept-Language`. |
| `no_fetch_metadata` | 25 | Chrome 80+, Firefox 90+, or Safari 16.4+ arrives without `Sec-Fetch-Site`. Node's built-in `fetch` sends `Sec-Fetch-Mode` alone, so that header by itself doesn't count. Android in-app web views are exempt, and a request known to be plain HTTP is skipped, because browsers send these headers only over HTTPS. |
| `origin_without_fetch_metadata` | 40 | The same, on a request that sets `Origin` like a browser would. It replaces `no_fetch_metadata`. |
| `fetch_metadata_mismatch` | 40 | `Sec-Fetch-Site` says `same-origin`, but `Origin` names a host other than the request's own or one in `X-Forwarded-Host`. A browser can't send that pair; a script forging a partner's origin can. |
| `client_hints_mismatch` | 40 | `Sec-CH-UA-Platform`, `Sec-CH-UA-Mobile`, or the Chromium version in `Sec-CH-UA` contradicts the user agent: a Windows hint on a Mac user agent, `?0` on an Android phone, or `?1` on a desktop. Android tablets send `?0` and don't count. |
| `client_hints_missing` | 30 | Desktop Chrome 90 or later arrives over HTTPS without `Sec-CH-UA`, which it sends on every request there except a CORS preflight. Phones, Android web views, and requests whose scheme isn't known are skipped. |
| `scanner_path` | 70 | The path contains an entry from a scanner word list, such as `/.env` or `/wp-admin`, as sent or in canonical form, so `/%2eenv` and `/.git;x/config` count. An entry inside the matched route's own `path_prefix` doesn't count, so a WordPress site that names `/wp-login.php` and `/wp-admin/` as routes isn't flagged on its own pages, while `/.env` still is. |
| `injection_probe` | 50 | The path, query, or body contains an injection test string from the rule pack, a template injection test (`{{7*7}}`, `${7*7}`), an HTML tag with an event handler (`<svg onload=...>`), or a MongoDB operator such as `$ne` or `$where` used as a field name. It also covers writes to files that run code, such as `sitecustomize.py` or `authorized_keys`. Text is read after JSON escapes, percent-encoding, and Unicode compatibility forms are undone, so `\u003c` and a full-width `＜` both read as `<`. A header that carries one of the rule pack's `header_markers`, such as `${jndi:`, counts too. |
| `sql_injection` | 100 | A path segment, query value, field name, or JSON, form, or multipart value carries SQL injection: a boolean test (`OR 1=1`, `AND 2786=2786`), a delay (`SLEEP(5)`, `SLEEP(2+3)`, `WAITFOR DELAY`), `UNION SELECT` (or `UNION(SELECT`), error-based extraction, a system catalog, a stacked statement, or a quote followed by a comment (`admin'--`). Each value is decoded up to three times, put in Unicode compatibility form, and stripped of SQL comments first, so `UNION/**/SELECT` and double encoding don't hide it. A repeated parameter is judged on its own and joined with commas. Header values and each cookie value get the same test. A long value is judged at its start and its end. |
| `sql_probe` | 30 | A value ends or starts with a stray quote (`1'`, `'1`), or carries the random characters sqlmap appends to test for errors. Too weak to stop alone; see the probe flag under Limits. |
| `deserialization_probe` | 80 | A parameter or cookie value is, or starts with, a serialized Java, .NET, PHP, or Python object, including a base64 pickle of protocol 2 to 5. |
| `prototype_pollution` | 100 | The query or body sets `__proto__` or `constructor.prototype`. |
| `command_injection` | 80 | A parameter of 256 characters or fewer carries a shell command after a separator: `; id`, `\| whoami`, `&& cat /etc/passwd`, `$(sleep 5)`, a backquoted command, or a newline. `${IFS}` counts as a space. Long text is skipped, since prose has semicolons and pipes. |
| `crlf_injection` | 80 | The path or query, decoded up to three times, carries a line break followed by something shaped like a header (`%0d%0aSet-Cookie:`). This splits a response or a redirect. |
| `parameter_flood` | 30 | More than 100 distinct parameter names arrive in one request, counting the query and the top-level body fields. Parameter-mining tools send hundreds at once to find hidden ones. |
| `oob_callback` | hard | The request names an out-of-band callback service, such as `dnslog.cn` or `oast.pro`, which attackers use to confirm blind injection. A soft hyphen or zero-width space inside the name, or ideographic full stops in place of dots, doesn't hide it in the body or a header, since a fetcher drops or maps those. |
| `callback_to_sender` | 100 | A URL in the request points at the sender's own address. Agents that host their own callback listener do this. |
| `single_label_url` | 40 | A URL uses a bare host name with no dot, such as `http://mysite`. With a port (`http://redis:6379`) it names a service inside a container network and counts as `internal_url`. The port is read from the host's own authority, so padding the name (`http://redis.:6379`, a soft hyphen, or `%2e`) doesn't hide it. |
| `ip_literal_url` | 30 | A URL points at a raw public IP address that isn't the sender's, often where a test server's listener runs. Too weak to stop alone. |
| `oob_callback_shape` | 100 | The request contains a host name shaped like an interactsh callback on any domain: one 33-character label made of a 20-character id in base32hex and a 13-character nonce in z-base-32. Attackers can run a callback server on a domain no list knows, but the label keeps its shape. |
| `jwt_tampered` | hard | A JSON Web Token in any header, a cookie, the query, or the body has `alg` set to `none`, a stripped signature, a key id (`kid`) carrying a file path or injection string, or a `jku`, `x5u`, or `jwk` header that tells the server to trust a key the sender chose. A token header nested more than 512 levels deep counts too, since some parsers refuse it and others read it, so it can hide `alg: none`. A token header with a space after its first brace, which encodes as `ew` instead of `ey`, still counts. |
| `forbidden_field` | 100 | The query or body sets a field the action lists in `forbidden_fields`, at any depth, in JSON or form encoding (`user[role]` counts as `role`). |
| `desync_probe` | 100 | The request sends both `Content-Length` and `Transfer-Encoding`, sends `Content-Length` twice, names a transfer coding no server defines (such as `xchunked`), or has a header name with whitespace or a control character. These are request smuggling probes. |
| `target_fragment` | hard | The request target as sent holds a `#`. No browser sends one, and servers disagree on what follows it: most end the path there, so `/api/login#/../../x` is `/api/login`, while some keep it and resolve the `..`. Oluso can't tell which reading the app uses, so it blocks. Only an adapter that has the raw target can see this: gunicorn's `RAW_URI`, `REQUEST_URI`, the ASGI `raw_path`, the sidecar, and access logs. An encoded `%23` is part of the path and doesn't count. |
| `path_variant` | 30 | The request reached a route only after its path was put in canonical form. |
| `internal_url` | hard | A URL in the request points inside the network: a private, loopback, or link-local address in the notations browsers and URL libraries accept (`2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`, `[::ffff:169.254.169.254]`, NAT64 and 6to4 forms), an internal host name, a wildcard DNS name such as `nip.io`, or a `gopher://`, `file://`, `dict://`, `ldap://`, or `tftp://` URL. Any scheme counts when the host is internal, so `redis://10.0.0.5:6379` does. A URL is read both the way browsers read it and the way Python's `urlsplit` does, since the two disagree on `\` and `@`. URLs nested inside another URL's parameters count. A field that holds a URL whole is cleaned as a fetcher cleans it and then searched in full for where its authority ends, so a space or quote in the user name, or a user name or padding of any length, doesn't hide the host after the last `@`. It's judged as sent and decoded once more, since `http://example.com%2f@10.0.0.5/` reaches 10.0.0.5 undecoded, and in compatibility form, for an app that normalizes a value before it fetches it. Each host also counts the way browsers and Node read it once split off: percent-decoded, without the invisible characters URL parsers delete (soft hyphens, zero-width spaces, and joiners among them), in compatibility form, with ideographic full stops as dots, so `http://127.0.0.%31/` and `http://127。0。0。1/` reach 127.0.0.1. A leading run of slashes counts as `//` however long it is. A whole value with no scheme that starts with two or more slashes or backslashes (`//`, `///`, `\\`) counts as `http://`, since browsers and Node resolve it against the page. Oluso never looks up a name, so a domain the sender controls that points at an internal address gets through; the app has to check the address it connects to. A URL that sits in a sentence, after a word and a space ("my app at http://localhost:3000 is blank"), is `internal_url_mention` instead when it names a loopback or private address, `localhost`, a service name with a port, or a local `file:///` path, unless the action sets `fetches_urls`. |
| `internal_url_mention` | 40 | A URL in a sentence points inside the network, on an action that doesn't fetch URLs. A fetcher reads a value that starts with the URL, so a support message or forum post that mentions `localhost` or a router's `192.168.1.1` isn't an attack on its own. Only loopback and private addresses written as addresses, `localhost`, service names with a port, and local `file:///` paths soften. Wildcard DNS names (which can point at a metadata service), internal names such as `*.svc.cluster.local`, `file://` URLs with a host (a Windows network share), link-local addresses, cloud metadata services (`169.254.0.0/16`, `fd00:ec2::254`, `100.100.100.200`, `metadata.google.internal`), and `gopher://`, `dict://`, `ldap://`, `tftp://`, and `netdoc://` URLs stay `internal_url` wherever they appear. |
| `open_redirector` | 30 | A URL goes through a known open redirector, such as `httpbin.org/redirect-to`. |
| `tor` | 40 | The CDN marks the country as `T1`, or the address is on the rule pack's exit list. |
| `datacenter` | 20 | The ASN belongs to a hosting provider. Human routes only. |
| `crawler_unverified` | 40 | The user agent names a crawler in the rule pack's `verified_crawlers`, such as Googlebot, but the address is outside the networks that crawler's operator publishes. When the list has no address of the request's kind (Bing publishes IPv4 only), this doesn't fire. |
| `blocked_network` | hard | The address is in a rule pack block. |
| `decoy` | hard | The route is a decoy that no real user visits. The client and its address stay flagged on that site for `decoy_flag_ttl` seconds (one day by default); see `address_flag_verdict` below. |
| `source_not_allowed` | hard | A machine route received a call from outside its listed networks or ASNs. |
| `flagged_actor` | 60 | An earlier limit flagged this address, its network block, or the client. The flag's verdict applies too. |
| `caught_elsewhere` | 0 | The policy sets `caught_elsewhere`, and another site on the same store caught this address. The option's verdict applies. See [Attacks spread over many addresses](spread-attacks.md#caught-on-another-site). |
| `unknown_path` | 60 | The policy lists the site's paths in `known_paths`, and this isn't one of them. Human routes only, and not for verified crawlers. See [Paths the site doesn't have](spread-attacks.md#paths-the-site-doesnt-have). |
| `unread_input` | 20 | Oluso didn't read the whole request: the body is over the adapter's size limit, JSON is nested more than 512 levels deep, the most PHP's `json_decode` reads by default (Oluso still reads the fields above that depth, so padding a body can't hide the account it names), there are more fields or nesting than Oluso parses, there is more parameter text than it judges, a multipart body breaks RFC 2046's rules or has a part with an empty file name and content, a body is in a character set other than UTF-8, a body labeled JSON doesn't parse, or there are more than 2,000 different URLs, or one whose host and user name run past 4,096 characters. A field that holds a URL whole is judged however many URLs come before it, read as a fetcher reads it, without tabs and line breaks. On an action with `fetches_urls`, a request Oluso couldn't read in full also gets `internal_url`. An attacker who pads a request past the caps hides the payload but trips this. A multipart form padded with a large file is the usual case, since the app still reads its text fields. On actions that never take a large body, such as sign-in, reset, and sign-up, set this signal's weight to the action's `block_at`, as the example policy does. |
| `check_error` | 40 | One check raised an error on this request. The other checks still ran, and the error is logged. |

A policy action can set any weight to a whole number from 0 to 100 (`"weights": {"datacenter": 0}`) or switch a
signal off (`"disabled": ["tor"]`).

An action can also list fields a client must never send, such as
`"forbidden_fields": ["is_admin", "is_staff", "role"]` on sign-up. Mass-assignment attacks add these to an
ordinary request and hope the app copies every field onto the account.

Set `"fetches_urls": true` on an action whose server fetches URLs it receives anywhere in its content, such as a
link preview, an HTML-to-PDF renderer, or an importer that reads a page and follows its links. There a URL inside
text counts as fully as one in its own field.

## Custom rules

A rule pack can add its own named conditions in `rules`. Each one that fires adds a signal with the rule's id and
weight, after the built-in checks, and an action's `weights` and `disabled` take its id like any signal's name. A rule
in shadow adds its signal at weight 0. [Customizing](customizing.md) covers how to write them.

## Limits

A limit counts events in a sliding window and trips when the count reaches its maximum.

Counters and flags belong to a site. Each host name the policy lists, in its top-level `hosts` or in a route's
`hosts`, is a site of its own, so one policy can protect several services without a block on one spilling onto
another. Every host name the policy doesn't list shares a single site, and a policy that lists none treats the
whole app as one site. A `*.example.com` entry makes every name under `example.com` one site (not `example.com`
itself), so inventing subdomains doesn't reset a counter either.

When no route covers a request's host, the request still gets a route its path matches, ignoring the route's hosts.
This holds for hosts the policy names as well as for ones it doesn't, because one app often answers several names
(Django with `ALLOWED_HOSTS = ["*"]` or `[".example.com"]`, or a proxy that forwards every name), and the sender
chooses the `Host` header. Without it, changing the header would step around a sign-in limit or a machine route's
network list. When several routes on different hosts match the path, the request gets the strictest one: an
enforcing route before a shadow one, then a route with a network allow list, then a person's route before a machine
route, then the action that blocks at the lower score. A route's own `"mode": "shadow"` applies only on the hosts it
names. A decoy route stays on its own hosts when the policy names the request's host, since a path one host doesn't
serve can be real on another. To give a path different settings on another host, add a route for that host.

A `path_prefix` can name path parameters, as in `/api/orders/{id}/pay`. Each `{name}` stands for one path segment.
Many routers split the path into segments before they decode them, so `/api/orders/a%2fb/pay` reaches the pay handler
with the order `a/b`. Oluso matches that request too, and adds `path_variant`, because no real order number carries
an encoded slash. Other frameworks decode first and send the same request to `/api/orders/a/b/pay`. Oluso can't tell
which kind the app is, so when the two readings reach different routes, the request gets the stricter one.

```json
{"name": "login-client-spread", "by": "fingerprint_ips", "outcome": "failure", "max": 10, "window": 3600,
 "verdict": "block", "flag_ttl": 3600, "min_failure_ratio": 0.8}
```

- `by` is what gets counted: `ip`, `ip_network` (the [block of neighboring
  addresses](spread-attacks.md#failures-from-one-network-block)), `fingerprint`, `target` (the account named in the
  request), `session`, the number of distinct addresses per fingerprint (`fingerprint_ips`) or per account
  (`target_ips`), the number of distinct records per address (`ip_objects`) or per fingerprint
  (`fingerprint_objects`), the number of distinct fingerprints per address (`ip_fingerprints`), the number of distinct
  clients per session (`session_clients`), or `all` for the whole endpoint. `by` can also name one of the policy's
  [keys](#outcomes-and-keys), such as `card` or `api_key`. A record is what the request names: the numeric, UUID, long
  hex, or prefixed (`cus_n8f2klm9q`) segments of its path, and the values of `id`, `*_id`, and `*Id` fields in the
  query, a JSON body, or GraphQL `variables`. A list such as `?id=1,2,3` names one record per item, up to 100.
  Requests that name no record don't count. A user who reopens the same three orders all day counts 3; a script
  walking order numbers counts every one.
- An IPv6 address counts by the /64 network it sits in, for every address count and flag. Homes, phones, and
  rented servers get at least a /64, so counting single IPv6 addresses would let one sender rotate through
  billions of them.
- A fingerprint is a hash of the client's user agent, language, encodings, and client hints, the names of the
  known browser and client headers it sends, and whether it sent any header Oluso doesn't know. Which unknown
  headers it sent doesn't count, so a new junk header on each request doesn't make a new client.
- `distinct` counts different values per subject instead of requests: `"by": "ip", "distinct": "card"` counts the
  different cards one address used. It can name `ip`, `ip_network`, `fingerprint`, `client`, `object`, `target`,
  `session`, `path`, or a key. `path` is the page itself, so a store whose product pages have names
  (`/products/blue-shirt`) can count how many different ones an address reads; a query string doesn't make a new page.
  The older names are shorthand for the same thing: `fingerprint_ips` is `"by": "fingerprint", "distinct": "ip"`.
- `min_distinct` goes with `distinct`: `max` counts requests again, and the limit also needs that many different
  values. `"distinct": "ip", "min_distinct": 3` means the requests came from 3 or more addresses.
- `outcome` is `any` (every attempt, counted when it arrives), `failure` (a response in `failure_statuses`, 401,
  403, and 429 by default), `not_found` (a response in `not_found_statuses`, 404 and 405 by default, since a
  probe with a refused method answers 405), `error` (any 5xx), or an outcome the policy declares.
- `ip_fingerprints` catches one machine running several tools at once, such as curl, a fuzzer, and a scanner
  from one address. Offices and mobile carriers put many real users behind one address, so pair it with
  `outcome: not_found` or `failure` rather than counting every request.
- `session_clients` catches a session copied from one program to another, such as a cookie a headless browser
  signed in for and a Python script then reuses. Name the cookies or headers that carry a session in the
  policy's `session_keys`, for example `["sessionid", "authorization"]`. Oluso counts every value of each of
  them, as a cookie or a header, so a cookie sent twice or a junk cookie beside a copied bearer token can't hide
  the real one. It keeps only salted hashes, never the values. A client here is the user agent and client hints,
  without version numbers, because a browser's other headers change between page loads and API calls and its
  version changes when it updates. Leave out tokens your own software shares between two programs, such as a
  mobile app's native code and its web view, or an API key a customer runs from several servers. A log that
  redacts the cookie or `Authorization` header (Caddy writes `REDACTED`) can't replay this limit.
- `min_failure_ratio` makes a failure limit compare failures with all answered attempts. Most customers run the
  same current browser, so they share a fingerprint; without a ratio, a handful of honest typos from different
  addresses would look like a spray. A proxy campaign fails close to every time, and real users fail a fraction
  of the time.
- `flag_ttl` keeps the verdict in force for that many seconds after the limit trips, on that site. An `ip` limit
  flags the address. A fingerprint limit flags the client for that action only: with the limit's verdict on each
  network it was caught on, and with at most a challenge on every other network, because the limit counts one
  client across addresses and many real people share a browser setup. Account limits flag nothing, so the victim
  of a spray isn't punished for it. A session limit flags the session, so the copied cookie stops working and the
  real user signs in again.
- A flag only ever gets stronger or lasts longer. A milder flag, or the same verdict for less time, leaves the
  existing flag as it is, so a sender can't lift its own block by tripping a milder limit on purpose. A challenge
  that a solved puzzle can lift ranks below one it can't, so a firm challenge is never swapped for a passable one.
- `"passable": true` lets a solved challenge (see [Challenges](#challenges)) through this limit's challenge, and
  through the flag it sets. It is off by default, because most limits count one sender, and spending CPU doesn't
  change what that sender is doing. Turn it on for limits that also catch people who share an address, such as a
  per-address rate on a site whose customers arrive through mobile carriers. Only a `challenge` limit can be
  passable.
- `all` limits belong to one action. They are the answer to an attacker who gives every proxy address its own
  browser setup: nothing repeats across requests except the target endpoint. A policy that puts an `all` limit
  in `global_limits` is refused, unless the limit has `spare`.
- `spare` names the clients an `all` limit leaves alone: an address with a recent success on the site, or a trusted
  account. See [A site under attack](spread-attacks.md#a-site-under-attack).

Global limits apply to every human route. An action's limits apply to its routes; an action without its own
`limits` inherits the default action's, so give machine actions `"limits": []` unless you mean otherwise.

A response Oluso produced itself (an enforced block, hold, or challenge) is never counted. The counters measure
the application's answers, not Oluso's.

When the app answers an injection probe (`sql_injection`, `sql_probe`, `injection_probe`, `command_injection`,
or `crlf_injection`) with a 5xx, the probe found something, so Oluso blocks the sender's address and sessions on
that site for `probe_flag_ttl` seconds (one hour by default; `0` turns it off). This is what stops the classic
first step of SQL injection, appending a quote to see whether the app breaks, without blocking every name that
contains an apostrophe.

A sender stopped for what its requests carry keeps trying variants until one gets through. When `probe_limit`
requests (3 by default) from one address or session on a human route, within `probe_window` seconds (one hour),
each score a challenge or worse and each carry an attack signal such as `sql_injection`, `internal_url`,
`jwt_tampered`, or `scanner_path`, Oluso blocks that address and session on the site for `probe_flag_ttl`
seconds. The decision lists the `probe-limit` limit, and the variant that finally slips past the checks is
blocked too. A request stopped only for how the client looks, such as `ua_forged`, doesn't count toward it. Set
`"probe_limit": 0` to turn it off.

A decoy flags the sender's sessions as well as its address, so moving to a new address with the same cookie
doesn't help.

A decoy hit, a probe limit, and a probe that breaks the app each flag two things: the client on that address (its
fingerprint and network together), which is always blocked, and the address itself, which gets the policy's
`address_flag_verdict`. That is `block` by default. A site whose customers mostly arrive through mobile carriers or
office networks, where one address carries many people, can set `"address_flag_verdict": "challenge"` (or `hold`)
so the neighbors of a caught device meet a challenge instead, which they can pass. A second client caught on the
same address within the flag's time blocks the address anyway, because that is one sender that changed its user
agent, or one machine running several tools.

## Outcomes and keys

A status code can't say that a card was declined, a coupon didn't exist, or a code was entered wrong: an app
answers all of those with 200, 400, or 402. So a policy can declare the outcomes its app reports, and the keys its
limits count.

```json
"outcomes": {"card_declined": "failure", "invalid_code": "failure", "purchased": "success"},
"keys": {"card": {}, "code": {}, "phone": {}, "phone_prefix": {"prefix_of": "phone", "digits": 4}}
```

- Each outcome says what it also counts as: `failure`, `success`, or `not_found`. A limit on `card_declined` counts
  declines only, and a limit on `failure` counts them along with every other failure. The app reports an outcome
  with `record_outcome(req, decision, status, "card_declined")`, or through its adapter (see
  [Adapters](adapters.md#telling-oluso-how-a-request-went)). An outcome the policy doesn't declare raises an error,
  and an adapter logs and ignores it.
- A key is something the app names that isn't an address, a client, an account, or a session: a card's fingerprint
  from the payment processor, a phone number, an API key, a coupon code, a recipient. The app passes keys to
  `decide(req, keys={"card": fingerprint})`, or, when it learns one only while answering, to
  `record_outcome(..., keys={...})`. Oluso compares values without case or surrounding space and keeps only salted
  hashes of them. A name the policy doesn't declare is ignored.
- A key with `"normalize": "digits"` compares only its digits, so `+44 7700 900123`, `447700900123`, and
  `0044 7700 900123` are one number, and someone flooding a phone can't get past its limit by writing the number
  another way. Use it for phone numbers and other numbers people type with spaces or dashes.
- A prefix key is the first digits of another key: `phone_prefix` above is a number's country code and, for a +1
  number, its area code. Oluso reads digits in any script, takes them in order, and drops leading zeros, so pass
  phone numbers in international format.
- A limit on a key with `flag_ttl` flags that value, so the next request that names it is stopped from any address.
  That suits values an attacker supplies, such as stolen cards and API keys. A phone number or an account can belong
  to the attacker's victim, so leave `flag_ttl` off limits on those.
- A limit on an outcome checks what its subject has already piled up, whether or not this request names anything to
  count. A session that has had three different cards declined is over its limit on the next request, before it
  names a fourth.

An action's `key_values` lists the only values a key may take on it. A request that names another value gets
`key_not_listed` (weight 100, so it blocks unless the action lowers the weight). For a prefix key, each listed value
is a start: `{"phone_prefix": ["44", "1212"]}` accepts every UK number and every number in area code 212, and
refuses texts to anywhere else, the first defense against SMS pumping. `1` alone covers every country that shares
the +1 code, the Caribbean ones included. A value Oluso can't read, such as a list or a number too short for its
prefix, gets `key_not_listed` too, because the app might still read it and send a text to it. A request that names
no value for the key passes, so name every body field your app reads the value from in `KEY_FIELDS`.

### Attempts never confirmed

Some abuse is an attempt that never finishes: a code sent and never entered, a seat held and never bought. A limit
with `confirmed_by` counts attempts as they arrive, takes away each confirmation of the same subject, and trips when
more than `max` are left over:

```json
{"name": "code-unverified-prefix", "by": "phone_prefix", "max": 10, "window": 3600, "verdict": "challenge",
 "passable": true, "confirmed_by": "code_verified", "min_unconfirmed_ratio": 0.8}
```

`confirmed_by` names a declared outcome. When the app reports that outcome on any action (here, the request that
checks the code), it confirms one attempt for the same subject: the same address, session, or key value, within the
window. `min_unconfirmed_ratio` also requires that share of attempts to be unconfirmed, so a busy range whose texts
are mostly entered isn't stopped for its volume alone. A confirmed_by limit counts every attempt, so its `outcome` is
`any`.

An attempt Oluso stops isn't counted, because it never reached the app. Counting it would let a block feed itself:
everyone it stopped would keep the subject looking unconfirmed. In shadow mode every attempt reaches the app, so
every attempt counts.

A limit on a key many people share, such as a number range, should be a challenge with `passable` set, as above.
Anyone can send attempts to a range and never confirm them, so a block there would let an attacker shut out
everyone else in it. A person passes the challenge and gets their code. `oluso check` warns about a prefix limit that
isn't a passable challenge.

## Challenges

A challenge stops a request until the client shows it did some work, or until a [challenge
provider](#challenge-providers) you choose, such as Cloudflare Turnstile, vouches for it. The puzzle is the default.
Give the engine a secret of 16 bytes or more (`Engine(..., challenge_secret=...)`), and a challenge verdict can be
passed: the client solves a small proof of work, a SHA-256 search for a hash with enough leading zero bits, and earns a pass cookie. The page Oluso serves
solves it in the browser; an API client gets the same puzzle as JSON. At the default of 16 bits that is about
65,000 hashes, which took the page about 0.02 seconds in Chrome on a 2023 laptop. Without a secret, a challenge
stops the request with a 429.

```json
"challenge": {"difficulty": 16, "token_ttl": 300, "pass_ttl": 1800, "max_uses": 30}
```

- A puzzle and its pass belong to one client: its network (IPv6 by /64) and its program, without version numbers.
  A pass copied to another address or another program opens nothing.
- A pass lets `max_uses` challenged requests through within `pass_ttl` seconds. Limits keep counting requests made
  with a pass.
- A client that solves again and again, each time sending the pass it earned before, is on one run of passes.
  Every five passes in a run in the last hour add a bit to that client's puzzles, up to 8 extra bits. Each bit
  doubles the work.
- Every 50 passes earned on one address in the last hour, in a run or not, add a bit to every puzzle there, up to
  5 extra bits. A carrier or office address can carry thousands of people, and nothing tells them from one client
  posing as many. Anyone there can push the address to its top by solving, so the top is what everyone on a busy
  address meets. It stops at 32 times the work: 21 bits at the default, which took the page about 0.7 seconds in
  Chrome on a 2023 laptop. A client that throws its passes away gets only this rise, and the limits still count
  everything it sends.
- An answer has to meet the difficulty at the time it arrives, so puzzles saved from a quiet hour can't skip a
  rise. A refused answer comes back with a fresh puzzle, and the page solves that one.
- A puzzle takes 5 wrong answers, then it is spent. Wrong answers count against the puzzle, not the address, so
  junk sent from a shared address doesn't stop the people behind it.

A pass lifts only a challenge that could be a person's bad luck: a score past `challenge_at`, the address flag from
`address_flag_verdict`, the flag on a network block, the challenge from `caught_elsewhere`, the at-most-a-challenge
flag a fingerprint limit sets on other networks, and limits marked `passable`. A block, a hold, any other limit or its
flag, and a trust shortfall never accept one. `decision.passable` says whether solving would help, so an adapter shows
the puzzle only then and answers with a plain 429 otherwise, instead of sending a person round in a loop.

Proof of work makes every pass cost CPU time, which slows a flood and makes passes expensive to farm at scale. An
attacker who writes a solver passes it as a browser does, so a pass buys time, not trust. A solver in C on one core
of the same laptop tried about 13 million answers a second, which earns a pass at 21 bits in about 0.16 seconds,
and a graphics card is faster still. The puzzle slows scripts that run the page or hash in a scripting language.
The limits stop the rest.

### Challenge providers

If you already use Cloudflare Turnstile, hCaptcha, or Google reCAPTCHA, Oluso can use it in place of the puzzle. Name it
and its site key in the policy:

```json
"challenge": {"provider": {"name": "turnstile", "site_key": "your-site-key", "hosts": ["www.example.com"]}}
```

Put its secret in an environment variable, never in the policy. [Challenge providers](adapters.md#challenge-providers)
in Adapters has the settings for each one.

- The page shows the provider's widget. The JSON 429 describes the widget for an API client.
- The browser sends the widget's token to Oluso with Oluso's own challenge token. Oluso asks the provider about it from
  the server, and a verified token earns the same pass as a solved puzzle, with the same `pass_ttl` and `max_uses`.
- A pass still lifts only the challenges listed above. A block, a hold, or a firm limit never accepts one.
- The puzzle is off. A pass opens every passable challenge for its client, so a puzzle offered anywhere would be a way
  around the provider. `"allow_puzzle": true` brings the puzzle back in the JSON 429. The whole site is then only as
  strong as the puzzle, because anyone can ask for the JSON.
- Oluso fails closed. If the provider can't be reached, times out, or says no, or a cap is reached, there is no pass,
  and the page offers another try. While the provider is down, nobody can pass a challenge.
- Oluso refuses a provider token it has seen before. It stores a keyed hash of the token, never the token.
- Oluso calls the provider only when a client sends a widget's token, never while it decides about a request. The calls
  are capped, by default at 10 a minute for one client, 60 a minute for one network, and 8 at once in one process.
- The visitor's browser loads the provider's script, so the provider sees that visit. Oluso itself doesn't send the
  provider the visitor's address unless you set `"send_ip": true`.

A pass earned from the puzzle before you add a provider keeps working until its `pass_ttl` runs out.

## Trust tiers

| Tier | The account has |
|---|---|
| 0 | No account. |
| 1 | An account, or any account on a disposable inbox domain. |
| 2 | One verified contact (email or phone). |
| 3 | Two verified contacts. |
| 4 | A verified identity, a verified payment method, or an operator's approval. Approval also lifts the disposable-inbox cap. |
| 5 | Tier 4, and at least 30 days old. |

An action with `"min_trust": 3` gets the `below_trust` verdict (`hold` by default) for any account below tier 3.
Your app supplies the account through `TRUST_PROVIDER` in Django or `account=` in `decide()`.

## Verdicts

`allow < challenge < hold < block`. The final verdict is the strictest of the score against the action's
`challenge_at` and `block_at`, any hard signal, any limit that tripped, any flag, and any trust shortfall.
`decision.enforced` is true when the policy (or the route's own `mode`) is `enforce`, and `decision.blocked` is
true when the caller should stop the request.

Requests from `trusted_networks` (your own servers) are allowed without checks and never counted.

## Events

Every verdict other than `allow` goes to the sink as a JSON event: the reference, host, method, path (first 200
characters), address, country, ASN, route, action, verdict, score, signal names, limit names, trust tier,
fingerprint, and the policy and rule pack versions. It never includes the body, the query string, or the account
name. Accounts are stored only as salted hashes. A request that a custom rule in shadow fires on gets an event even when
it's allowed, with the rule's id in `shadow_rules`.

## Storage

`MemoryStore` serves one process and caps itself at 200,000 keys. `SQLiteStore` keeps counters in one file that
every process on a host can open, such as the workers of one app, without running Redis. Writes take the file's
lock in turn, which suits up to a few hundred requests a second, and rows past their window are swept now and then.
The file is created readable by its owner only, because it holds network keys and fingerprints. `RedisStore`
shares counters across processes and hosts with sorted sets, and every key expires on its own. It writes and sets
flags with short Lua scripts, so the server must allow `EVAL`. A key's life only grows, so a key counted in a short
window and a long one keeps what the long one counts, and counts read without changing anything, as in
`MemoryStore`. The adapters pick
one from the `STORE` setting; see [Adapters](adapters.md).

## When Oluso itself fails

Each check runs on its own. If one raises on a crafted request, Oluso logs it, adds `check_error`, and keeps the
signals from the other checks, so a header built to crash one parser doesn't switch the rest off. If the engine
itself raises, the adapter logs the error and lets that request through. When the store fails three times within
ten seconds, the adapter skips Oluso for five seconds, so a dead store doesn't add its timeout to every request; a
request that breaks a check never starts that rest. Set `"FAIL_OPEN": False` to fail closed instead.

The checks cost about 0.2 ms on a typical sign-in. The slowest body Oluso reads in full, 1 MB of JSON with 2,000
values, takes about 120 ms on a laptop; past the caps, Oluso stops reading and adds `unread_input`. Every check takes
time in proportion to the length of what it reads, so a crafted body can't make one slower: 200 KB of repeated SQL
comments, nested URLs, line breaks, brackets, or text shaped like tokens takes under 0.4 s, and 1 MB of a character
whose compatibility form is eighteen characters takes under 0.5 s.
