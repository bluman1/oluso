# Effectiveness

This page reports what Oluso would have done during a real attack, measured by replaying the attacked services'
access logs through the engine. Nothing here comes from synthetic traffic except the disguised runs, which take
the real attack requests and change only their headers.

## The data

Five services were attacked over nine days in December 2026. Their access logs hold 28,362 requests with full
request headers. The logs record only traffic that reached the servers, so requests blocked at the edge are missing.
Bodies aren't logged, so limits keyed to the account named in a sign-in (`target`, `target_ips`) had nothing to
count, and the results below don't include them.

Attack labels come from the incident record, matched on host, time window, and user agent:

| Attack | What it did |
|---|---|
| Brute force from one address | 13,228 sign-in tries in two hours from one address, with the bare user agent `Mozilla/5.0`. |
| Forged Chrome/120 over proxies | 2,284 requests from up to 283 addresses an hour, a Chrome/120 user agent with the engine token missing, against sign-in, password reset, and sign-up. |
| Chrome/121 password spray | 812 requests with a complete Chrome/121 Windows user agent but no `Accept-Language` and no `Sec-Fetch-*` headers. |
| Forged Chrome/131 sign-in spray | 199 sign-in tries from 40 addresses in at least six countries in one hour. |
| Rotating-address data scraper | 1,721 requests, one to five per address, a truncated user agent and a forged `Origin`, walking API routes harvested from a frontend. |

Good labels mark traffic known to be real, such as provider callbacks and people who later signed in successfully.

The policy covers the five services' sign-in, reset, and sign-up routes, with provider callbacks as machine routes
limited to their callers' addresses. Its limits are those in
[the example policy](../examples/policy.example.json), apart from the per-account limits, which need request
bodies. The endpoint-wide surge limits were added after the first disguised run showed the gap they close: without
them, the run with a different setup per address caught between 0% and 20% of each distributed attack.

## Results

Each cell is the share of that attack's requests that got a verdict other than `allow`.

| Attack | As logged | Full browser headers, one setup | A different setup per address |
|---|---|---|---|
| Brute force from one address | 100% | 99.9% | 99.9% |
| Forged Chrome/120 over proxies | 100% | 75.3% | 74.0% |
| Chrome/121 password spray | 100% | 64.4% | 54.7% |
| Forged Chrome/131 sign-in spray | 100% | 95.0% | 84.9% |
| Rotating-address data scraper | 100% | 85.7% | 57.6% |

No request from known good traffic was flagged in any of the three runs.

### As logged

Every attack request was caught on its first request by the request checks alone, because none of these clients
sent the headers a real browser sends. The run gave the same results with the rule pack stripped of every entry
learned from this incident (its user agent list, its campaign markers, and its blocked networks). Those entries
help with recognition and reporting. The structural checks did the catching. The stripped pack is now the default
(`oluso/rulepacks/default.json`), and the incident entries live in `oluso/rulepacks/incidents/2026-12.json`.

### Full browser headers, one setup

The disguised runs used the stripped rule pack. They give every attack request the complete header set of a current
desktop Chrome and keep everything else as logged: address, country, timing, path, and the application's response.
This is what a careful attacker with one automation tool would send. The request checks now find nothing, so
everything caught here was caught by counters. The first catch came at request 11 of the brute force (3.6 seconds
in), request 11 of the sign-in spray (5.4 seconds), request 11 of the scraper (89 seconds), request 30 of the
Chrome/121 spray (132 seconds), and request 159 of the Chrome/120 campaign (40 minutes).

### A different setup per address

Here each proxy address gets its own browser version, platform, and language, as a farm of real browser profiles
would. Fingerprints stop repeating, so the per-client limits find nothing. What remains are the per-address
limits and the endpoint-wide surge limits, which count failures on one endpoint regardless of who sends them.
During a surge, every attempt on that endpoint gets a challenge until the failure rate drops, so real users who
sign in during an attack see the challenge too. In this data, no request from known good traffic was challenged
by a surge.

### With the spread-attack rules

A later run added the five rules in [Attacks spread over many addresses](spread-attacks.md) to the same policy, on a
later copy of the logs with 28,931 requests. The path lists were learned from those same logs, so every page that
real visitors reached is on them. A list learned from the first 4.8 days and checked on the rest flagged none of the
real visitors' requests in the rest.

| Attack | One setup, before | One setup, after | A setup per address, before | A setup per address, after |
|---|---|---|---|---|
| Brute force from one address | 99.9% | 99.9% | 99.9% | 99.9% |
| Forged Chrome/120 over proxies | 75.3% | 92.2% | 74.0% | 91.5% |
| Chrome/121 password spray | 64.4% | 89.7% | 54.7% | 89.3% |
| Forged Chrome/131 sign-in spray | 95.0% | 95.0% | 84.9% | 90.0% |
| Rotating-address data scraper | 85.7% | 95.9% | 57.6% | 90.7% |

With a setup per address, the five attacks together went from 90.5% to 97.4% caught. Of the five rules, the one the
caught requests named most often was the under-attack limit, which challenges new addresses while a site fails far
more than usual. Paths the sites don't have and repeated not-found answers came next.

The rules flagged 13 requests of known good traffic, all from one address that had also sent test attacks. A catch on
one site followed that address to the others. They also challenged 7 unlabeled requests that the apps answered with
success: 3 sent a script's user agent, and 4 came from addresses with several not-found answers that another site had
caught. None of them came from an attack's address.

Listing the testing address in `trusted_networks` took all 13 away, and every catch rate above stayed the same. Test
attacks against your own sites from an address you then trust, or from one you never use otherwise.

### Where the attacks came from

The replay can look each address up in a table of networks (see [Reproducing it](#reproducing-it)). No attack request
came from a network in the rule pack's `datacenter_asns`, so the `datacenter` signal, which a CDN's network data feeds
on a live site, would have caught nothing more here.

- The brute force came from one rented server at a small hosting company that isn't on the list.
- The Chrome/120, Chrome/121, and scraper campaigns came from 11 to 64 networks each. 85% to 93% of their requests
  came through mobile carriers and a satellite internet provider, the same networks real customers used.
- The Chrome/131 spray came from 40 addresses on 35 networks. The busiest were home broadband providers in the UK
  and the US.
- Provider callbacks often come from cloud networks. They use machine routes, where the signal stays off, so none of
  them was flagged.

These attackers used addresses on the same networks as real customers. A rule that judges the network can't tell
them apart, which is why the counters across addresses matter more here than anything about one request.

## What the numbers don't show

- These attackers were careless. The disguised runs estimate a careful attacker, but they keep this attacker's
  pacing. An attacker who sends one sign-in try per address per hour, under the surge threshold, gets past every
  counter; per-account limits and a real challenge are what remain.
- Some attack requests succeeded because the application allowed them. A request filter can slow that kind of
  access down, but only the endpoint's own permission check can stop it.
- Good traffic in these logs is small, and it comes from a few sessions, so no false positives here doesn't prove
  a low rate. A business with steady traffic should replay its own logs.
- The threshold for a stale desktop browser was set with these attackers' versions in view. On its own it adds
  20 points, below every challenge threshold, so it can only tip a request that already looks wrong.

## Reproducing it

```sh
python -m oluso.replay access-*.log --policy policy.json --labels labels.json
python -m oluso.replay access-*.log --policy policy.json --labels labels.json \
    --disguise one-config
python -m oluso.replay access-*.log --policy policy.json --labels labels.json \
    --disguise per-address
```

Access logs behind a CDN rarely record the network an address is on, so the `datacenter` signal never fires in a
replay of them. To measure it, give the replay a table of address ranges and their networks, such as the free
[ip2asn-combined.tsv.gz](https://iptoasn.com/) from iptoasn.com:

```sh
python -m oluso.replay access-*.log --policy policy.json --labels labels.json \
    --asn-table ip2asn-combined.tsv.gz
```

The replay looks each address up on your machine, and the addresses never leave it. The report then says how many
requests of each label came from a network in the rule pack's `datacenter_asns`.

The labels file and the policy for these services stay with their operator, because they contain private routes.
