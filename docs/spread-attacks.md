# Attacks spread over many addresses

Some attacks come from many home and mobile addresses at once, each with a real browser's headers and only a few
requests. A check on one request sees nothing wrong, and a limit per address never fills up. The five rules here look at
what those requests have in common: where else the address was caught, who its neighbors are, what it asks for, and how
the whole site is doing.

All five are off until you add them to your policy. They work with every store. Replay your own logs with each one
before you enforce it, because the numbers in the examples are places to start.

Three of them stop people for what others did, so make them a challenge with `"passable": true`, which a person's
browser solves. That needs a challenge secret; without one, a challenge stops the request with a 429. See
[Challenges](how-it-works.md#challenges).

## Caught on another site

```json
{"hosts": ["shop.example.com", "pay.example.com"],
 "caught_elsewhere": {"verdict": "challenge", "ttl": 86400}}
```

When a request on a human route gets a verdict other than `allow`, Oluso remembers its address. For `ttl` seconds
after that (one day by default, 7 days at most), a human route on every other site that shares the store gives that
address `verdict`, and the decision lists `caught_elsewhere`. The default is a challenge a person can pass. Each site
applies its own `ttl`, so sites that share a store can use different ones.

- A site is a host the policy lists, as for [limits](how-it-works.md#limits). Services with their own policies share
  what they catch when they use the same Redis (with the same prefix), the same SQLite file, or the same
  [Durable Objects](../clients/js/docs/stores.md#share-one-store-between-workers), and each turns this on. Each policy
  has to list its hosts, because two policies with no hosts count as one site and mix their counters.
- A site's own catches never count as elsewhere. An address stopped on a site only because of `caught_elsewhere` isn't
  marked as caught there, so sites can't keep each other's marks alive.
- A catch in shadow mode counts only for other sites in shadow mode. You can try a policy on one site without stopping
  anyone on another.
- Five kinds of stop aren't shared, because they say nothing bad about the address: a limit with `spare` (see [A
  site under attack](#a-site-under-attack)), an account below an action's `min_trust`, a limit by `ip_network` with
  the flag it leaves on the block, a limit that only says the address is busy, and signals about how the client looks,
  such as `ua_tool`, `no_accept_language`, or `datacenter`. Every site checks the client for itself, and a person who
  runs a script on one site still uses a browser on the others. When something else would have stopped the request too,
  it is shared.
- A limit only says the address is busy when it is `passable`, counts every request (no `outcome` and no
  `confirmed_by`), and either sets no flag or counts by `session`. An office trips these by chance. In the starter
  policies they include `login-ip-pace`, `login-session-pace`, and `ip-rate`. A script that goes on guessing passwords
  is still shared, because it trips `login-ip-burst` or `login-ip-failures` next.
- A path missing from a site's [`known_paths`](#paths-the-site-doesnt-have) counts as a catch, even when the app answers
  the request. One customer who uses a new endpoint before the list has it is challenged on every other site for `ttl`
  seconds, so update the list before you ship the endpoint.
- Every other verdict counts, including a firm limit by `all` without `spare`, which also stops people who did nothing.
  With `hold` or `block` those people can't get through on your other sites, and `oluso check` warns about it.
- The signal has weight 0, because `verdict` decides. An action that lists `caught_elsewhere` in `disabled` ignores it.

Before several services share a store, replay their logs together. The script runs each site with its own policy, once
with a store each and once with one store for all. It counts what sharing adds: attacks caught sooner, and good
requests stopped because someone else on their address was caught.

```sh
python scripts/replay_sites.py \
    --site shop.example.com shop-policy.json shop-access.log \
    --site pay.example.com pay-policy.json pay-access.log \
    --labels labels.json --ttl 3600 --ttl 86400
```

Each `--ttl` adds a run with that `ttl`, so you can compare a short one with a long one. `--keep-unlisted` adds a run
that doesn't share a stop for `unknown_path` alone, which shows how many good requests those stops cost, and how many
attacks they catch.

## Failures from one network block

```json
{"network_prefixes": {"ipv4": 24, "ipv6": 48},
 "global_limits": [
   {"name": "block-failures", "by": "ip_network", "outcome": "failure", "max": 10, "window": 3600,
    "distinct": "ip", "min_distinct": 3, "verdict": "challenge", "passable": true, "flag_ttl": 3600}
 ]}
```

`"by": "ip_network"` counts a whole block of neighboring addresses as one sender: an IPv4 /24 or an IPv6 /48, unless
`network_prefixes` sets other sizes (IPv4 from 8 to 32, IPv6 from 16 to 64). `ip_network` works in `distinct` too, to
count the different blocks a client uses.

`min_distinct` keeps one person's typos from counting against the neighbors. `max` still counts requests, and the
limit trips only when they came with at least that many different values of `distinct`. The example needs 10 failures
from 3 or more addresses. Only the addresses that failed count. `min_distinct` works with any `by` and `distinct`, and
with the older names such as `fingerprint_ips`.

`flag_ttl` flags the block on that site. The flag is always a challenge a person can pass, even when the limit's own
verdict is stricter, and it leaves machine routes alone. A carrier puts many customers in one block, so keep the limit's
verdict a passable challenge as well. `oluso check` warns when it isn't.

## Paths the site doesn't have

```json
{"hosts": ["shop.example.com"],
 "known_paths": [
   {"hosts": ["shop.example.com"], "paths": ["/", "/login", "/orders/{id}", "/static/*", "/favicon.ico"]}
 ],
 "actions": {"default": {"weights": {"unknown_path": 60}}}}
```

List every path a site has. A request on a human route for any other path gets the `unknown_path` signal. Its weight is
60, which reaches the default `challenge_at` alone. Change it with `weights`: 100 blocks at the default `block_at`, and
30 stops a request only when something else is wrong too.

- A path matches whole. `{name}` stands for one segment, and `/*` at the end covers the path and everything under it.
  Case, a trailing slash, and percent-encoding don't matter, as for routes. `/files/a%2fb` fits `/files/{name}`, but
  `/files/..%2fadmin` is read as `/admin`.
- `hosts` says which sites a list is for, and a list without it covers every site. Several lists for one site add up.
  A site you name in full in the policy's `hosts` and give no list isn't checked.
- The sender chooses the `Host` header, so a made-up name doesn't avoid the lists. A name that fits only a wildcard,
  such as `*.example.com`, is held to the lists for hosts under that wildcard, or to every list when there are none.
  Any other name is held to every list. If your wildcard covers real sites, add a list for the wildcard itself, or
  name each site that has no list in `hosts`. `oluso check` warns when a wildcard has no list of its own.
- Routes don't add paths. `oluso check` warns about a route that the list leaves out.
- Verified crawlers are skipped, because they come back to links that no longer work. So are machine routes.

People follow old links and mistype addresses, so keep this a challenge unless nobody types your URLs, as with an API
that only your own app calls. Update the list when you ship a new page, before the page goes live.

### Get a list from your logs

```sh
python -m oluso paths learn access.log --host shop.example.com > paths.json
```

The command reads the same logs as the replay. It prints a `known_paths` entry with each path that answered with
anything but a 404. Segments that look like IDs become `{id}`. When more than 20 different names share one place, such
as product names, they become `{name}`; change the number with `--max-names`. It also adds paths that browsers, phones,
and crawlers ask for on their own, such as `/favicon.ico`.

Review the list before you use it. The command prints each path's requests and addresses to standard error, and marks
the ones that never succeeded. Check those first. Some are a scanner's guesses, which get in when a site answers 401
or 403 before it looks at the path, and you should delete them. Others are real, such as a sign-in page that only an
attacker used. Logs don't show pages nobody visited, so add those.

Learn from a week of logs or more, and the command warns when they cover less. In a replay of real logs, a list
learned from the first 2 hours flagged 7% of real visitors' requests over the next days. A list learned from about 5
days flagged none.

Oluso never learns paths while it runs. Whoever sends the requests could teach it theirs.

Don't use `known_paths` on a site that answers 200 for every path, as many single-page apps do. The command can't tell
its real paths from made-up ones there. It warns when the logs hold no 404 for the host.

## The same address missing again and again

```json
{"global_limits": [
   {"name": "repeat-not-found", "by": "ip", "outcome": "not_found", "max": 3, "window": 600,
    "verdict": "challenge", "passable": true}
 ]}
```

This is an ordinary limit. A limit on an outcome trips when the count has reached `max` before the request arrives. So
`"max": 3` means that an address with 3 or more not-found answers in the last 10 minutes is challenged on its next
request, the fourth. One bad link does nothing.

`not_found` is 404 and 405 unless you set `not_found_statuses`. Leave 401 and 403 out of it. Real users collect those
whenever a session runs out.

Three is low. It suits an app where every link is made by your own code. The `wallet` template uses it on the pages that
show one record each. A site with old links, missing images, or an API that answers 404 for a record that was deleted
needs more. The templates' `not-found-spray` limit, at 20, is for those.

## A site under attack

```json
{"global_limits": [
   {"name": "under-attack", "by": "all", "outcome": "failure", "max": 20, "window": 600,
    "verdict": "challenge", "passable": true, "spare": {"within": 86400}}
 ]}
```

A limit by `all` stops every client once the failures pile up, whoever caused them. `spare` leaves out clients who have
been here before. The example challenges every address without a success on the site in the last day, for as long as the
site has had 20 or more failures in the last 10 minutes.

In one action's `limits`, a limit by `all` counts that action alone. In `global_limits` it counts every human route on
the site, and there it needs `spare`. `spare` works only with `"by": "all"`, and takes:

| Field | Whom it spares |
|---|---|
| `within` | An address with a success on this site in this many seconds. A success is any 2xx or 3xx response from the app on a human route. |
| `outcome` | With `within`: count this outcome instead of any success. It has to be one the policy declares as a `success`, such as `signed_in`, which your app reports. |
| `min_trust` | An account at this [trust tier](how-it-works.md#trust-tiers) or above, on any address. Your adapter then looks up the account on every route the limit covers. |

**`within` alone is easy to earn.** An attacker who fetches your home page from each address first is spared like
a customer, because that page answers 200. A redirect to the sign-in page counts too. This slows an attack that doesn't
expect it, and no more.

To make the pass harder to earn, use an outcome that a visitor can't cause:

```json
{"outcomes": {"signed_in": "success"},
 "global_limits": [
   {"name": "under-attack", "by": "all", "outcome": "failure", "max": 20, "window": 600,
    "verdict": "challenge", "passable": true,
    "spare": {"within": 2592000, "outcome": "signed_in", "min_trust": 3}}
 ]}
```

Only a real sign-in earns this one, or an account that has proven who it is. An attacker with one working account can
still sign in from each address. A session cookie isn't offered as a mark, because a site gives one to any visitor.

New customers look the same as attackers here, so the verdict should be a passable challenge, and `oluso check` warns
when it isn't. The challenge is then all that stands between an attack and your site, so its strength matters. Read what
[a proof of work can and can't do](how-it-works.md#challenges).

An answer Oluso produced isn't counted as a failure. In enforce mode the count falls while the challenge holds, the
limit lets go when it drops below `max`, and an attack that continues trips it again after `max` more failures. A
replay runs in shadow mode, where every failure counts, so it shows the limit holding for longer than it will in
enforce mode.

The store keeps one entry per address that succeeded, for as long as `within`. `MemoryStore` drops its oldest entries
when full, so a busy site should use Redis or SQLite.

## What these rules can and can't catch

They can catch:

- One address working through several of your sites.
- A group of neighboring addresses that fail together.
- Requests for paths that aren't yours, on the first request.
- An address that keeps guessing at pages.
- New addresses that arrive while a site is failing far more than it should.

They can't catch:

- An attacker who uses each address once, on real paths, while the site is quiet.
- Addresses from unrelated networks. A block limit sees only neighbors.
- Attacks on real paths that answer with success, such as a sign-in with a stolen password that works.
- A path under a template. `/orders/{id}` covers `/orders/anything`.
- An attacker who earns a success first, unless `spare` names an outcome or a trust tier they can't get.
- A client that solves the challenge.

They also stop some real people: someone who shares an address or a block with an attacker, follows a dead link, or
visits for the first time during an attack. A passable challenge is what lets them through.
