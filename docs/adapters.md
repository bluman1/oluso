# Adapters

Oluso ships five ways to put it in front of an app. All of them share one set of settings and behave the same way
on a verdict.

| Adapter | For | Sees the body | Sees the app's response |
|---|---|---|---|
| `oluso.contrib.django.OlusoMiddleware` | Django | Yes | Yes |
| `oluso.contrib.wsgi.OlusoWSGI` | Flask, Bottle, Pyramid, Falcon, any WSGI app | Yes | Yes |
| `oluso.contrib.asgi.OlusoASGI` | FastAPI, Starlette, Litestar, Quart, any ASGI app | Yes | Yes |
| `oluso.contrib.forward_auth`, [API](#check-and-record-api) | An app in any language that calls the sidecar | Yes, when the app sends it | Yes, when the app records it |
| `oluso.contrib.forward_auth`, [reverse proxy](#reverse-proxy) | An app in any language behind nginx, Caddy, Traefik, or Envoy | With Envoy | No |

An adapter that sees the body runs the body checks (internal URLs, injection, forbidden fields). One that sees the
app's response counts failed sign-ins and not-found responses for the limits that use `outcome`. A reverse
proxy never shows Oluso the response, and only Envoy shows it the body, so where those matter, run an app adapter
or call the API from the app.

## Settings

Every adapter takes the same dictionary. Only `POLICY` is required.

| Setting | Default | What it does |
|---|---|---|
| `POLICY` | | Path to the policy file. |
| `RULEPACK` | the shipped pack | Path to a rule pack. |
| `STORE` | `memory` | `memory`, `sqlite:///var/lib/oluso/state.db`, or `redis://host:6379/0`. |
| `REDIS_TIMEOUT` | `0.5` | Seconds to wait for Redis. |
| `TRUSTED_PROXIES` | none | Networks of the proxies in front of the app. Only they can name the client. |
| `TRUST_SOCKET_PEER` | `False` | Let a peer with no address, such as a proxy on a Unix socket, name the client too. |
| `CLIENT_IP_HEADER` | `X-Forwarded-For` | The header those proxies put the client's address in, such as `CF-Connecting-IP`. |
| `COUNTRY_HEADER` | none | The header holding the client's country, such as `CF-IPCountry`. |
| `ASN_HEADER` | none | The header holding the client network's AS number. |
| `TARGET_FIELDS` | `username`, `email`, `phone`, `phone_number` | Body fields that name the account a sign-in or reset is for. |
| `TRUST_PROVIDER` | none | A function, or its dotted path, that returns an `oluso.Account` for the request, or `None`. |
| `KEY_FIELDS` | none | Body fields for each of the policy's `keys`, as in `{"code": ["coupon", "promo_code"]}`. |
| `KEY_HEADERS` | none | A request header for each key, as in `{"api_key": "X-API-Key"}`. |
| `KEY_PROVIDER` | none | A function, or its dotted path, called with the framework's request. It returns more keys as a dict. |
| `MAX_BODY` | 1 MB | Bytes of body Oluso reads. A bigger body reaches the app whole and adds `unread_input`. |
| `TARGET_SALT` | none | Salt for account and session hashes. Set it, and keep it, in production. |
| `CHALLENGE_SECRET` | none | 16 bytes or more. Lets a person pass a challenge. Also read from `OLUSO_CHALLENGE_SECRET`. |
| `CHALLENGE_PATH` | `/.oluso/challenge` | Where a client fetches the puzzle and sends its answer. |
| `PROVIDER_SECRETS` | none | The secret of the policy's [challenge provider](#challenge-providers), as in `{"turnstile": "..."}`. Also read from the environment. |
| `CHALLENGE_PROVIDERS` | none | A list of challenge providers of your own: classes, or their dotted paths. |
| `OUTCOME_HEADER` | `X-Oluso-Outcome` | A response header the app sets to `failure`, `success`, `not_found`, or an outcome the policy declares. |
| `RETRY_AFTER` | `120` | Seconds a client is told to wait after a challenge it can't pass. |
| `CHECK_EVERY` | `30` | Seconds between checks for a changed policy or rule pack. |
| `LOG_EVENTS` | `True` | Log every verdict other than `allow` as one line of JSON. |
| `ALERTS` | none | Hooks that get an alert per attack: an object, its JSON text, or a JSON file's path. See [Alerts from the app](alerts-and-blocklists.md#alerts-from-the-app). |
| `FAIL_OPEN` | `True` | Let requests through when Oluso itself fails, unless what they carry earns a block. |

A misspelled setting name stops the app at startup, so a typo can't switch a setting off. Header names can be
written as HTTP headers (`CF-Connecting-IP`) or the way Django and WSGI write them (`HTTP_CF_CONNECTING_IP`).

### The client's address

Oluso reads `CLIENT_IP_HEADER`, `COUNTRY_HEADER`, `ASN_HEADER`, and `X-Forwarded-Proto` only when the peer that
connected is in `TRUSTED_PROXIES`. From `X-Forwarded-For` it takes the rightmost address that isn't one of the
trusted proxies, because a client can write anything at the left end. Anything else that connects is the client.

An app server listening on a Unix socket, such as gunicorn behind nginx on the same host, reports no peer address.
Oluso then can't tell who sent a request and skips its per-address limits, and it logs a warning the first time.
If only your proxy connects to that socket, set `TRUST_SOCKET_PEER` to `True` so the proxy can name the client.

### Choosing a store

`memory` keeps counters in the process. That suits one process; with several workers, each counts on its own and
a sender gets several times the limit, so Oluso logs a warning when `STORE` is unset. `sqlite:///path` shares
counters between the processes of one host through a file, which suits up to a few hundred requests a second.
`redis://` shares them across hosts. When the store fails, Oluso logs it and judges that request on what it
carries alone: a request that earns a block on its headers, path, and body is blocked, and any other request goes
through. Nothing a store holds can lift a block, so this blocks nothing a working store would let through, and
slowing the store down never opens what a request's own content closes. After three failed checks within ten seconds
Oluso judges requests that way for five seconds before it tries the store again, so a dead store doesn't add its
timeout to every request. A failure while recording an outcome is logged and doesn't
count toward the three. A request that breaks a check passes on its own and never starts that rest, so a crafted
request can't switch Oluso off for everyone. Set `FAIL_OPEN` to `False` to stop requests instead; every request then
tries the store, and none is let through.

### Telling Oluso how a request went

Limits with `"outcome": "failure"` count responses with a status in `failure_statuses` (401, 403, and 429 by
default). A sign-in form that re-renders with 200 on a wrong password can say so with the `X-Oluso-Outcome: failure`
response header. Oluso reads it and removes it before the response leaves. The app can name any outcome the policy
declares in `outcomes` the same way, such as `card_declined` or `invalid_code`. An outcome the policy doesn't declare
is logged and ignored.

Instead of the header, the app can set the outcome where its adapter looks for it, and add keys it learned while
answering, such as the fingerprint of the card the payment processor declined:

| Adapter | Outcome | Keys |
|---|---|---|
| Django | `request.oluso_outcome = "card_declined"` | `request.oluso_keys = {"card": fingerprint}` |
| WSGI | `environ["oluso.outcome"]` | `environ["oluso.keys"]` |
| ASGI | `scope["state"]["oluso_outcome"]`, which is `request.state.oluso_outcome` in Starlette and FastAPI | `scope["state"]["oluso_keys"]` |

### Keys

A policy's `keys` name the things its limits count besides addresses, clients, accounts, and sessions: a card, a
phone number, an API key, a coupon code. The adapter fills them in before Oluso decides, from the body fields in
`KEY_FIELDS`, from the headers in `KEY_HEADERS`, and from what `KEY_PROVIDER` returns. A key the policy doesn't
declare is ignored, and when the policy declares none, nothing is read. Oluso keeps only salted hashes of keys.

In Django, a view that learns a key before it acts, such as a card it looks up before charging, can ask Oluso
itself:

```python
from oluso.contrib.django import oluso_check, oluso_record, response_for

def pay(request):
    card = processor.card_fingerprint(request.POST["payment_method"])
    decision, req = oluso_check(request, action="checkout", keys={"card": card})
    if decision.blocked:
        return response_for(decision, req, request)
    result = processor.charge(request.POST["payment_method"])
    oluso_record(req, decision, 200, "purchased" if result.ok else "card_declined")
    ...
```

Leave that URL out of the policy's routes, or give its route an action with no limits, so the middleware doesn't
count the same request a second time.

Behind nginx, Caddy, or Traefik, the sidecar sees no body, so it reads keys from `KEY_HEADERS` only. With Envoy it
reads `KEY_FIELDS` too. An app that calls the API can also send keys in the call.

### Responses

| Verdict | Response |
|---|---|
| `block` | 403, `{"error": "Blocked", "reference": "ol_..."}` |
| `hold` | 403, `{"error": "On hold", "reference": "ol_..."}` |
| `challenge` that solving lifts | 429, with the puzzle page for a browser loading a page, or `{"error": "Challenge", "reference": ..., "challenge": {...}}` |
| any other `challenge` | 429, `{"error": "Too many attempts", "reference": ...}`, with `Retry-After` |

The puzzle page sets a `Content-Security-Policy` that allows only its own nonced script and style and a request to
its own origin. A [challenge provider](#challenge-providers) adds its own origins. The [challenge section](how-it-works.md#challenges) of How it works describes what a pass lifts.
Without `CHALLENGE_SECRET` (or Django's `SECRET_KEY`, which the Django adapter uses), every challenge gets the
plain 429.

An API client that gets the JSON challenge solves it and posts `{"token": ..., "answer": ...}` as JSON to
`challenge.submit`. A right answer returns 200 with the pass in a `Set-Cookie` header. A wrong one returns 403 with
a fresh puzzle in `challenge`. The answer is a whole number `n`, up to 20 digits, for which the SHA-256 of
`token + ":" + n` starts with `difficulty` zero bits. `oluso.challenge.solve` finds one in Python. A puzzle takes
five wrong answers, then the client needs a new one.

### Challenge providers

A policy can name an outside service in place of the puzzle. The
[Challenge providers section](how-it-works.md#challenge-providers) of How it works says what changes. Register your site
with the service, put its site key in the policy, and set its secret in the environment of the process that runs Oluso:

| Service | `name` | Environment variable |
|---|---|---|
| Cloudflare Turnstile | `turnstile` | `OLUSO_TURNSTILE_SECRET` |
| hCaptcha | `hcaptcha` | `OLUSO_HCAPTCHA_SECRET` |
| Google reCAPTCHA v2, checkbox or invisible | `recaptcha_v2` | `OLUSO_RECAPTCHA_V2_SECRET` |
| Google reCAPTCHA v3 | `recaptcha_v3` | `OLUSO_RECAPTCHA_V3_SECRET` |

The settings go in `challenge.provider`:

| Field | Default | What it does |
|---|---|---|
| `name` | | Required. One of the names above, or your own provider's. |
| `site_key` | | Required. The public key the service gave you. |
| `hosts` | | Required. A list of the hosts whose pages show the widget, at least one. `*.example.com` covers every name under `example.com`. |
| `size` | `normal` | `normal` or `compact`. Turnstile also takes `flexible`, and reCAPTCHA v2 takes `invisible`. |
| `min_score` | `0.5` | reCAPTCHA v3 only. The lowest score that earns a pass, from 0 to 1. |
| `send_ip` | `false` | Send the visitor's address to the service. All three make it optional, and hCaptcha recommends it. |
| `timeout` | `5` | Seconds to wait at each step of the call to the service, such as connecting or reading, from 1 to 10. |
| `max_checks_per_client_minute` | `10` | Answers from one client that Oluso asks the service about in a minute, up to 10,000. |
| `max_checks_per_minute` | `60` | The same for one network, whatever clients it claims to be, up to 10,000. |
| `max_concurrent_checks` | `8` | Calls to the service open at once in one process, up to 64. |
| `test_keys` | `false` | Accept the service's published test secret, which lets anyone through. |
| `allow_puzzle` | `false` | Also hand out the puzzle in the JSON 429, which makes the whole site only as strong as the puzzle. |

One example for each:

```json
{"name": "turnstile", "site_key": "your-site-key", "hosts": ["www.example.com"]}
{"name": "hcaptcha", "site_key": "your-site-key", "hosts": ["www.example.com"]}
{"name": "recaptcha_v2", "site_key": "your-site-key", "hosts": ["www.example.com"], "size": "invisible"}
{"name": "recaptcha_v3", "site_key": "your-site-key", "hosts": ["www.example.com"], "min_score": 0.5}
```

- `hosts` names your pages' hosts, since the service's answer says where the widget was shown. If your pages and your
  API have different hosts, list the pages'. Oluso never takes the host from the request, because the client writes it.
- Oluso's own tokens are free to ask for, so three caps keep them from turning into endless calls to the service. One
  client gets `max_checks_per_client_minute`. One network, an IPv4 address or an IPv6 /64, gets `max_checks_per_minute`,
  for a sender that keeps changing its client. Both are counted in the store for each site. One process has
  `max_concurrent_checks` calls open at most, and one network can hold half of them.
- Past a cap, Oluso refuses the answer at once without calling the service, and the page offers another try. A replayed
  token, or one Oluso can refuse by itself, counts toward none of them. A client whose address Oluso can't tell is held
  only to the last cap.
- These caps leave two ways for one sender to hold up others on its address. A client is its address and its browser,
  without version numbers, so people with the same browser behind one office or carrier address share a client's cap,
  and ten answers a minute, good or bad, use it up. A flood that keeps changing its browser name can reach the network's
  cap, and then nobody on that address can pass a challenge for up to a minute at a time, as long as it goes on. If many
  of your visitors share an address, raise both caps.
- Under WSGI and Django, an open call holds the worker or thread that serves the request. If you run fewer of those than
  `max_concurrent_checks`, set the cap lower, so a slow service can't take them all. The ASGI adapter makes the calls in
  threads of their own, so they don't hold up the event loop or other requests.
- `CHALLENGE_SECRET` is still needed, because it signs the pass.
- If the policy names a provider whose secret is missing, Oluso doesn't start. If a policy reload brings that in, Oluso
  logs an error and keeps the running policy.
- Turnstile, hCaptcha, and reCAPTCHA v2 publish test keys, and a test secret lets anyone through. With one, Oluso won't
  start unless the policy says `"test_keys": true`, so whoever reads the policy sees it. Oluso then skips the host,
  binding, and reuse checks, which test answers can't meet, and logs a warning.

What Oluso checks in the service's answer differs, because the services return different fields:

| Service | Host | Tied to one Oluso challenge | Other checks |
|---|---|---|---|
| Turnstile | Yes | Yes, through `cdata` | `action` |
| hCaptcha | Yes, unless it answers `not-provided`, which it can do when a site gets unusually many challenges | No | The site key |
| reCAPTCHA v2 | Yes | No | Refuses an answer with a score, which means the keys are for v3 |
| reCAPTCHA v3 | Yes | No. Google says an `action` must not be user-specific | `action` and the score |

Where a token isn't tied to one challenge, someone can collect it in one browser and use it once in another client,
until it expires. hCaptcha's tokens last 120 seconds by default, and reCAPTCHA's last two minutes.

An API client gets the widget's details in the JSON 429:

```json
{
  "error": "Challenge",
  "reference": "ol_3f9c0a1b2d4e",
  "challenge": {
    "token": "v1...",
    "algorithm": "provider",
    "expires_in": 300,
    "submit": "/.oluso/challenge",
    "provider": {
      "name": "turnstile",
      "site_key": "your-site-key",
      "script": "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit",
      "action": "oluso",
      "cdata": "0f3a...",
      "size": "normal"
    }
  }
}
```

The client loads the service's script from an address in its own code, never the one in a response, which could come
from another server. It shows the widget with that `action` and `cdata`, then posts
`{"token": ..., "provider_token": ...}` as JSON to `challenge.submit`. A verified token returns 200 with the pass, and a refused one returns 403 with a fresh challenge. The
[browser client](../clients/browser/README.md#challenge-providers) does this with a widget function you give it. A client
that only solves puzzles gets the 429 and stops there. With `allow_puzzle`, `challenge` also holds `difficulty`, and
`algorithm` names the puzzle.

#### Add your own provider

A provider is a class. This one is for a service that works the way the others do, with a script, a widget, and an
address that verifies tokens:

```python
from oluso.providers import Provider, Result


class Acme(Provider):
    name = "acme"
    script = "https://widget.acme.example/api.js"
    csp = {"script-src": ("https://widget.acme.example",), "frame-src": ("https://widget.acme.example",)}
    widget = """function (box, options, pass, fail) {
      acme.show(box, {key: options.site_key, data: options.data, done: pass, failed: fail});
    }"""
    siteverify = "https://api.acme.example/verify"

    def options(self, config, binding):
        return {"data": binding}

    def verify(self, token, request, expected):
        answer, reason = self.ask(token, request, expected)
        if answer is None:
            return Result(False, reason)
        if not self.host_allowed(answer, expected) or answer.get("data") != expected.binding:
            return Result(False, "answered on another host, or for another challenge")
        return Result(True)
```

| Part | What it is |
|---|---|
| `script` | The address of the widget's script. `{site_key}` in it stands for the site key. |
| `calls_ready` | `True` when the script takes an `onload=` parameter that names a function to call. Oluso adds the parameter. When it's `False`, the page starts the widget once the script has loaded. |
| `csp` | The origins to add to the page's `Content-Security-Policy`, by directive. |
| `widget` | JavaScript that shows the widget in the element `box` and calls `pass(token)` or `fail()`. It may return a function that removes the widget. |
| `options` | What the widget needs besides the site key. It's sent to every visitor. `binding` stands for this one challenge, so send it if the service gives it back. |
| `verify` | Returns `Result(True)` when the token earns a pass, or `Result(False, reason)`. The reason goes in the log, so leave out the token and the secret. An exception counts as a refusal. |
| `ask` | Posts `secret` and `response` to `siteverify` as a form and returns the JSON when `success` is `true`. Write your own call for a service that works another way. |

List the class in `CHALLENGE_PROVIDERS`, as in `["myapp.oluso.Acme"]`, name it in the policy, and set
`OLUSO_ACME_SECRET`. `oluso check` can't see that setting, so it reminds you about it.

## Django

```python
MIDDLEWARE = [
    # ...
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "oluso.contrib.django.OlusoMiddleware",
]

OLUSO = {
    "POLICY": "/etc/oluso/policy.json",
    "STORE": "sqlite:///var/lib/oluso/state.db",
    "TRUSTED_PROXIES": ["172.16.0.0/12"],
    "CLIENT_IP_HEADER": "X-Forwarded-For",
    "TRUST_PROVIDER": "myapp.security.account_for",  # request -> oluso.Account, or None
}
```

The challenge secret and the hash salt come from `SECRET_KEY` unless `CHALLENGE_SECRET` and `TARGET_SALT` are set.
The decision is on `request.oluso`. For an action the URL alone doesn't identify, call
`oluso.contrib.django.oluso_check(request, action="transfer")` inside the view and pass its result to
`oluso_record` once the outcome is known.

## WSGI

```python
import os

from oluso.contrib.wsgi import OlusoWSGI

app.wsgi_app = OlusoWSGI(app.wsgi_app, {          # Flask; for other frameworks, wrap the WSGI callable
    "POLICY": "/etc/oluso/policy.json",
    "STORE": "sqlite:///var/lib/oluso/state.db",
    "TRUSTED_PROXIES": ["127.0.0.1/32"],
    "CHALLENGE_SECRET": os.environ["OLUSO_CHALLENGE_SECRET"],
})
```

`TRUST_PROVIDER` gets the WSGI environ. The decision is in `environ["oluso.decision"]`. Oluso reads the path the
client sent from gunicorn's `RAW_URI` or uWSGI's and mod_wsgi's `REQUEST_URI` where the server provides one,
because a decoded path hides an encoded slash. Routes match the path the client sent, mount point included.

## ASGI

```python
from oluso.contrib.asgi import OlusoASGI

app = OlusoASGI(app, {"POLICY": "/etc/oluso/policy.json", "STORE": "redis://redis:6379/3"})
```

`TRUST_PROVIDER` gets the ASGI scope, and can be a coroutine. The decision is in `scope["state"]["oluso"]`. With
SQLite or Redis, store calls run in a worker thread, so the event loop never waits on them. Websocket and lifespan
messages pass straight through.

## Check-and-record API

An app in any language can ask the sidecar about a request and tell it how the request went. That gives the app what
the Python adapters have: body checks, keys, accounts, and limits on failures. Start the sidecar next to the app:

```sh
python -m oluso.contrib.forward_auth --settings /etc/oluso/sidecar.json --port 9180
```

`sidecar.json` holds the [settings](#settings) and these:

| Setting | Default | What it does |
|---|---|---|
| `PROXY` | | `nginx`, `caddy`, `traefik`, or `envoy`. Required. The API works the same with any of them, and auth checks from that proxy work on the same port. |
| `API_TOKEN` | none | The token API calls must send. Also read from `OLUSO_API_TOKEN`. |
| `API_TRUST_EDGE_HEADERS` | `False` | Read `COUNTRY_HEADER`, `ASN_HEADER`, and `X-Forwarded-Proto` from the headers in API calls. |
| `RECORD_TTL` | `300` | Seconds a checked request waits for its record call. |
| `RECORD_MAX` | `50000` | Checked requests kept at once. Past it, the oldest goes. |

When `API_TOKEN` is set, every API call sends `Authorization: Bearer <token>`, and a call without it gets a 401.
The sidecar listens on 127.0.0.1. On any other address it doesn't start without `API_TOKEN`, including when only a
proxy uses it. Don't route `/.oluso/api` from a public proxy to the sidecar.

Send each call's body as JSON, with a `Content-Length`. An error answer is JSON with an `error` field.

### Check a request

Before the app handles a request, it sends `POST /.oluso/api/check`:

```json
{
  "method": "POST",
  "url": "/login?next=%2Fhome",
  "host": "shop.example.com",
  "client_ip": "203.0.113.7",
  "headers": [["User-Agent", "Mozilla/5.0 ..."], ["Content-Type", "application/json"], ["Cookie", "sid=1"]],
  "body": "{\"email\": \"ada@example.com\"}"
}
```

| Field | Value |
|---|---|
| `method` | Required. |
| `url` | Required. The path and query as received, not decoded. |
| `client_ip` | Required. The client's address, without a port. |
| `host` | The host the client asked for. The `Host` header when unset. |
| `headers` | A list of name and value pairs, as received. A name can repeat. |
| `body` | The body, as text. |
| `body_base64` | The body in base64, for bytes that aren't UTF-8. Send this or `body`, not both. |
| `body_complete` | `false` when the app sends less than the whole body, such as the start of a chunked one or a form without its files. Oluso checks the part it gets, and the request counts as unread. Defaults to `true`. |
| `action` | An action in the policy, when the URL alone doesn't identify it. One the policy lacks counts as `default`. |
| `prefer_action` | An action to use in place of `action`, if the policy has it. An app that is newer than some of its policies sends the new name here and an older one in `action`. |
| `not_actions` | A list of actions that a route mustn't give this request, because the app knows something about the sender that the route can't see. If the request's route has one of them, the request gets the next route that fits, or the default one, with that route's action, mode, and kind. An action named in `action` or `prefer_action` still counts. |
| `target` | The account a sign-in or reset is for. Read from `TARGET_FIELDS` in the body when unset. |
| `keys` | An object of the policy's [keys](#keys). These replace the ones read through `KEY_FIELDS` and `KEY_HEADERS`. |
| `country` | The client's country, as your edge reports it. Oluso keeps the first 8 characters. |
| `asn` | The AS number of the client's network, as a whole number. |
| `scheme` | `http` or `https`: what the client used to reach your edge. `https` makes the pass cookie `Secure`. |
| `account` | What the account has proven: `email`, `email_verified`, `phone_verified`, `identity_verified`, `payment_verified`, `age_days`, and `approved`. |

Oluso takes `client_ip` as the client's address and reads no address from the headers, so `TRUSTED_PROXIES` and
`CLIENT_IP_HEADER` don't apply. Behind a proxy, work out the client's address from the header your proxy sets.

The headers in a call are the client's own, and a client can write any country in them. So Oluso doesn't read the
country, the AS number, or the scheme from them. When the app knows these from its own edge, such as a CDN or a load
balancer, send them in `country`, `asn`, and `scheme`. If the site runs on plain HTTP, send `scheme` as `http`, because
browsers leave out some headers there that Oluso otherwise expects.

If every app that calls the sidecar sits behind an edge that always sets or removes those headers, you can set
`API_TRUST_EDGE_HEADERS` to `true` instead. Oluso then reads `COUNTRY_HEADER`, `ASN_HEADER`, and `X-Forwarded-Proto`
from the headers in each call. A field in the call wins over its header. If clients can reach an app without going
through the edge, leave the setting off. It changes nothing for auth checks from a proxy.

`TRUST_PROVIDER` and `KEY_PROVIDER` don't run for API calls. Send `account` and `keys` instead.

The answer is a 200:

```json
{
  "reference": "ol_3f9c0a1b2d4e",
  "verdict": "challenge",
  "enforced": true,
  "stop": true,
  "record": false,
  "answer": {"status": 429, "headers": [["Content-Type", "application/json"]], "body": "{...}"}
}
```

When `stop` is true, send `answer` to the client and don't handle the request. `answer` is present only then. It's
the [response](#responses) the Python adapters send: the puzzle page for a browser loading a page, JSON for anything
else. When `record` is true, call record after the app answers.

Send requests for the challenge path (`/.oluso/challenge`) to check like any other. With `CHALLENGE_SECRET` set, check
answers them itself with `stop` true, `record` false, and a null `reference`. `answer` then holds the puzzle, or the
pass cookie for a right answer, so the app needs no route of its own for challenges. With a [challenge
provider](#challenge-providers), a `POST` to that path waits for the provider, and the provider's `timeout` applies to each
step of that wait, so give this one call a longer limit than other checks. The clients in the `clients` folder wait at least 15 seconds
for it.

As in the Python adapters, a body over `MAX_BODY` isn't read: the other checks run and the request gets the
`unread_input` signal. The app doesn't have to send such a body whole. It can cut `body` short and pass the request's
own `Content-Length` header, and Oluso checks the part it gets and treats the request as unread. For a request without a
`Content-Length`, such as a chunked one, send `body_complete: false` with whatever part you cut. When neither `body`
nor `body_base64` is present and `body_complete` isn't `false`, the body checks don't run and there's no signal. A call over six times `MAX_BODY` plus 256 KB gets a 413, so cut large bodies
rather than letting the call fail.

| Status | Meaning |
|---|---|
| 200 | A verdict. |
| 400 | The call is malformed. `error` says how. |
| 401 | The token is missing or wrong. |
| 405 | The method isn't `POST`. |
| 413 | The call is too large. |
| 503 | Oluso failed and `FAIL_OPEN` is `False`. |

When Oluso fails and `FAIL_OPEN` is on, check answers 200 with `verdict` `allow`, `stop` false, `record` false, and a
null `reference`. When the app can't reach the sidecar at all, the app decides, so set a short timeout and choose
whether to handle the request or refuse it.

### Record how it went

After the app answers a request whose check said `record`, it sends `POST /.oluso/api/record`:

```json
{"reference": "ol_3f9c0a1b2d4e", "status": 200, "outcome": "failure", "keys": {"card": "fp_1"}}
```

`reference` and `status` are required. `outcome` is `failure`, `success`, `not_found`, or an outcome the policy
declares, for when [the status can't tell](#telling-oluso-how-a-request-went). An outcome the policy doesn't declare is
logged and ignored. `prefer_outcome` is an outcome to use in place of `outcome`, if the policy declares it. `keys` adds
keys the app learned while answering.

The answer is a 204. A malformed call gets a 400. An unknown reference gets a 404 with
`{"error": "unknown reference"}`: it expired, was already recorded, or belongs to a check that said not to record it.
Each reference is recorded once.

The sidecar keeps checked requests in its own memory, without their bodies, for `RECORD_TTL` seconds. They don't go
to the store, so a restart forgets them, and with several sidecars the app must record on the one it checked. Running
one sidecar next to each copy of the app takes care of that. Set `STORE` to share the counters between them.

## Reverse proxy

For an app in another language, or one you'd rather not change, run Oluso beside the proxy and have the proxy ask
it about each request:

```sh
python -m oluso.contrib.forward_auth --settings /etc/oluso/sidecar.json --port 9180
```

`sidecar.json` holds the settings above, plus `"PROXY"`: `"nginx"`, `"caddy"`, `"traefik"`, or `"envoy"`. The
sidecar reads the request's method, path, and host only from where that proxy puts them, because Caddy, Traefik, and
Envoy pass the client's own headers along as well, and a client could otherwise name a harmless request while the real
one goes to the app. The sidecar listens on 127.0.0.1 and trusts loopback to name the client, so run it on the
proxy's host. To run it elsewhere, list the proxy's address in `TRUSTED_PROXIES` and set `API_TOKEN`, without which
the sidecar won't listen on another address. The proxy itself doesn't send the token.

The sidecar answers 200 to let a request through, 403 for a block or a hold, and 429 for a challenge (401 with
nginx), with the puzzle or the error in the body. Every proxy below sends the client's address in `X-Forwarded-For`
as the rightmost entry, whatever the client sent, and routes the challenge path straight to the sidecar so a browser
can send its answer. Route that exact path and nothing else under `/.oluso`. In a check, only the challenge path
exactly as written skips the checks. Another spelling, such as `/.oluso/Challenge` or `/x/../.oluso/challenge`, is
judged like any other request, because the proxy forwards whatever a check lets through and the app may read that
spelling as another path. A request target that holds a `#` is blocked (`target_fragment`), since nginx passes it on
raw and servers disagree on the path it names.
`scripts/proxy-check/run.sh` runs these four configurations against real nginx, Caddy, Traefik, and Envoy in Docker
and checks each one end to end, including a client that forges the proxy's own headers.

### Caddy

```caddyfile
app.example.com {
	handle /.oluso/challenge {
		reverse_proxy 127.0.0.1:9180
	}
	handle {
		forward_auth 127.0.0.1:9180 {
			uri /auth
		}
		reverse_proxy 127.0.0.1:8000
	}
}
```

Caddy sends the sidecar's answer to the client when it isn't a 2xx, so the puzzle page and the JSON reach the
client as they are.

### Traefik

```yaml
http:
  routers:
    oluso:
      rule: "Host(`app.example.com`) && Path(`/.oluso/challenge`)"
      service: oluso
      priority: 100
    app:
      rule: "Host(`app.example.com`)"
      service: app
      middlewares: [oluso-check]
      priority: 1
  middlewares:
    oluso-check:
      forwardAuth:
        address: "http://127.0.0.1:9180/auth"
  services:
    oluso:
      loadBalancer:
        servers: [{url: "http://127.0.0.1:9180"}]
    app:
      loadBalancer:
        servers: [{url: "http://127.0.0.1:8000"}]
```

Traefik also sends a refusal to the client as the sidecar wrote it.

### Envoy

Envoy asks the sidecar through its `ext_authz` HTTP filter, with `"PROXY": "envoy"`. This configuration follows the
documentation for Envoy 1.40:

```yaml
static_resources:
  listeners:
  - name: app
    address:
      socket_address: {address: 0.0.0.0, port_value: 80}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: app
          use_remote_address: true
          http_filters:
          - name: envoy.filters.http.ext_authz
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
              http_service:
                server_uri:
                  uri: http://127.0.0.1:9180
                  cluster: oluso
                  timeout: 1s
                path_prefix: /.oluso/envoy
              allowed_headers:
                patterns:
                - safe_regex: {regex: ".*"}
              disallowed_headers:
                patterns:
                - {exact: connection, ignore_case: true}
                - {exact: transfer-encoding, ignore_case: true}
                - {exact: upgrade, ignore_case: true}
              with_request_body:
                max_request_bytes: 1048576
                allow_partial_message: true
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
          route_config:
            name: app
            virtual_hosts:
            - name: app
              domains: ["*"]
              routes:
              - match: {path: /.oluso/challenge}
                route: {cluster: oluso}
                typed_per_filter_config:
                  envoy.filters.http.ext_authz:
                    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                    disabled: true
              - match: {prefix: /}
                route: {cluster: app}
  clusters:
  - name: oluso
    type: STATIC
    load_assignment:
      cluster_name: oluso
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: {address: 127.0.0.1, port_value: 9180}
  - name: app
    type: STATIC
    load_assignment:
      cluster_name: app
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: {address: 127.0.0.1, port_value: 8000}
```

What each part does:

- `path_prefix` puts `/.oluso/envoy` in front of the path of each check. The sidecar tells a check from a browser's
  call to the challenge path by it, so keep that exact value. A check without it gets a 400, which refuses the request.
- `allowed_headers` sends the client's headers. Without it, Envoy sends only the host, method, path, length, and
  `Authorization`, so the checks on browsers and sessions have nothing to read. `disallowed_headers` keeps back the
  headers that describe the client's connection to Envoy.
- `use_remote_address` makes Envoy add the client's address to `X-Forwarded-For` and overwrite `X-Forwarded-Proto`.
  When another proxy sits in front of Envoy, set `xff_num_trusted_hops` as well, and list that proxy's networks in
  `TRUSTED_PROXIES`.
- `with_request_body` sends the body, so the body checks run and Oluso reads `TARGET_FIELDS` and `KEY_FIELDS`. Set
  `max_request_bytes` to the value of `MAX_BODY`. With `allow_partial_message`, Envoy sends the first part of a bigger
  body and marks it partial, and the request gets the `unread_input` signal. Without it, Envoy answers 413 to a
  bigger body.
- `typed_per_filter_config` turns the check off for the challenge path, which goes straight to the sidecar.

When the sidecar answers anything but 200, Envoy sends its status, headers, and body to the client, so the puzzle page
and the JSON reach the client as they are. Leave `allowed_client_headers` unset, or it holds some of those headers
back. When the sidecar can't be reached, Envoy answers 403. To let requests through instead, set
`failure_mode_allow: true` next to `http_service`.

### nginx

nginx accepts only 2xx, 401, and 403 from an auth check, and sends the client the status alone. So with
`"PROXY": "nginx"` a challenge answers 401, and `error_page` sends it to the sidecar's page path, which answers
with the puzzle for the request named in `X-Original-URI`. In this mode a challenge that solving can't lift answers 403, so
nginx never loops a person through the puzzle. nginx needs `ngx_http_auth_request_module`. The official Docker
image includes it; a build from source needs `--with-http_auth_request_module`.

```nginx
server {
    listen 80;
    server_name app.example.com;

    location = /.oluso/challenge {
        proxy_pass http://127.0.0.1:9180;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location / {
        auth_request /.oluso/auth;
        auth_request_set $oluso_reference $upstream_http_x_oluso_reference;
        error_page 401 = @oluso_puzzle;
        proxy_pass http://127.0.0.1:8000;
    }

    location = /.oluso/auth {
        internal;
        proxy_pass http://127.0.0.1:9180/auth;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host $host;
        proxy_set_header X-Original-URI $request_uri;
        proxy_set_header X-Original-Method $request_method;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location @oluso_puzzle {
        rewrite ^ /.oluso/challenge/page break;
        proxy_method GET;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host $host;
        proxy_set_header X-Original-URI $request_uri;
        proxy_set_header X-Original-Method $request_method;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Oluso-Reference $oluso_reference;
        proxy_pass http://127.0.0.1:9180;
    }
}
```

### What the sidecar can't do

This table covers each way to use the sidecar:

| | nginx, Caddy, Traefik | Envoy | API |
|---|---|---|---|
| Body checks | No | Yes, with `with_request_body` | Yes, when the app sends the body |
| Limits on failures and not-found responses | No | No | Yes, when the app calls record |
| Trust tiers from an account | No | No | Yes, when the app sends `account` |

As an auth check, the sidecar never sees the app's response, so limits on failures and not-found responses don't
count, and the probe flag for an injection that breaks the app doesn't fire. Where those matter, call the
[API](#check-and-record-api) from the app, or run an app adapter in it. Use one or the other for a request: an auth
check and an app adapter or API call together count it twice.
