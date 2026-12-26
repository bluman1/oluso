# Effectiveness

This page reports what Oluso would have done during a real attack, measured by replaying the attacked services'
access logs through the engine. Nothing here comes from synthetic traffic except the disguised runs, which take
the real attack requests and change only their headers, and the public lab datasets near the end, which anyone can
download and replay. [SSH sign-in logs](#ssh-sign-in-logs) replays two servers' SSH sign-in logs the same way.

## The data

Five services were attacked over nine days in December 2026. Their access logs, copied on 26 December, hold 122,907
requests with full request headers, including the scan in [A one-address scan of five
APIs](#a-one-address-scan-of-five-apis). The logs record only traffic that reached the servers, so requests blocked at
the edge are missing. Bodies aren't logged, so limits keyed to the account named in a sign-in (`target`, `target_ips`)
had nothing to count, and the results below don't include them.

Attack labels come from the incident record, matched on host, time window, and user agent:

| Attack | What it did |
|---|---|
| Brute force from one address | 13,228 sign-in tries in two hours from one address, with the bare user agent `Mozilla/5.0`. |
| Forged Chrome/120 over proxies | 2,284 requests from up to 283 addresses an hour, a Chrome/120 user agent with the engine token missing, against sign-in, password reset, and sign-up. |
| Chrome/121 password spray | 812 requests with a complete Chrome/121 Windows user agent but no `Accept-Language` and no `Sec-Fetch-*` headers. |
| Forged Chrome/131 sign-in spray | 199 sign-in tries from 40 addresses in at least six countries in one hour. |
| Rotating-address data scraper | 1,721 requests, one to five per address, a truncated user agent and a forged `Origin`, walking API routes harvested from a frontend. |

Good labels mark traffic known to be real: 12,188 requests from USSD gateway callbacks, signed-in customers, the
operator's own servers, a payroll job, a payment provider's webhooks, and the mobile app.

The policy covers the five services' sign-in, reset, and sign-up routes, with provider callbacks as machine routes
limited to their callers' addresses. Its limits are those in
[the example policy](../examples/policy.example.json), apart from the per-account limits, which need request
bodies. The endpoint-wide surge limits were added after the first disguised run showed the gap they close: without
them, the run with a different setup per address caught between 0% and 20% of each distributed attack.

## Results

Each cell is the share of that attack's requests that got a verdict other than `allow`. These runs leave out the
spread-attack rules, which [With the spread-attack rules](#with-the-spread-attack-rules) adds. Every Oluso number in
the tables on this page, the lab tables included, comes from the engine as of commit `a5c858f`.

| Attack | As logged | Full browser headers, one setup | A different setup per address |
|---|---|---|---|
| Brute force from one address | 100% | 99.9% | 99.9% |
| Forged Chrome/120 over proxies | 100% | 75.3% | 74.0% |
| Chrome/121 password spray | 100% | 64.4% | 54.7% |
| Forged Chrome/131 sign-in spray | 100% | 95.0% | 84.9% |
| Rotating-address data scraper | 100% | 85.6% | 57.6% |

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

This run added the five rules in [Attacks spread over many addresses](spread-attacks.md) to the same policy, on the
same logs. The path lists were learned from an earlier copy of these logs, so every page that real visitors reached by
then is on them. A list learned from the first 4.8 days and checked on the rest flagged none of the
real visitors' requests in the rest.

| Attack | One setup, before | One setup, after | A setup per address, before | A setup per address, after |
|---|---|---|---|---|
| Brute force from one address | 99.9% | 99.96% | 99.9% | 99.96% |
| Forged Chrome/120 over proxies | 75.3% | 94.8% | 74.0% | 94.8% |
| Chrome/121 password spray | 64.4% | 90.4% | 54.7% | 90.0% |
| Forged Chrome/131 sign-in spray | 95.0% | 97.5% | 84.9% | 97.5% |
| Rotating-address data scraper | 85.6% | 97.6% | 57.6% | 94.8% |

With a setup per address, the five attacks together went from 90.5% to 98.4% caught. The brute force from one address
is 13,228 of those 18,244 requests, so the four attacks spread over many addresses show the rules' effect better:
together they went from 65.7% to 94.1%. Of the five rules, the one the
caught requests named most often was the under-attack limit, which challenges new addresses while a site fails far
more than usual. Paths the sites don't have and repeated not-found answers came next.

In an earlier run on 28,931 requests, the rules flagged 13 requests of known good traffic, all from one address that
had also sent test attacks. A catch on one site followed that address to the others. They also challenged 7 unlabeled
requests that the apps answered with success: 3 sent a script's user agent, and 4 came from addresses with several
not-found answers that another site had caught. None of them came from an attack's address.

Listing the testing address in `trusted_networks` took all 13 away, and every catch rate stayed the same. The policy
in the run above trusts that address, and no request from known good traffic was flagged. Test attacks against your
own sites from an address you then trust, or from one you never use otherwise.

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

## A one-address scan of five APIs

Later the same month, one rented server sent 56,930 requests to five APIs in about six hours, at up to 1,535 a
minute. Every request carried the forged Chrome/131 user agent of the sign-in spray. Most also sent
client hints and about a third sent fetch metadata, so each request looked more like a browser than the earlier
campaigns did. It tried about 27,500 distinct paths, every common method, and the sign-in and password-reset
routes. It also asked the CDN for thousands of subdomains that don't exist. Those never reached a server, so they
aren't in these logs. No route behind a sign-in answered it.

Each API runs Oluso with a store of its own, so each log was replayed alone, as it runs in production. One API's log
rotated during the scan, and its two files were replayed as one stream, as the live store saw them. With one
address, a setup per address is one setup, so the table has one disguised column. The numbers in brackets are from
before `repeat_flags` (below).

| API | Attack requests | Let through, as logged | Let through, full browser headers | First catch |
|---|---|---|---|---|
| 1 | 33,891 | 5 (5) | 5 (5) | request 1 |
| 2 | 16,469 | 26 (36) | 29 (42) | request 5, 166 seconds in |
| 3 | 4,328 | 1 (1) | 1 (1) | request 2 |
| 4 | 1,678 | 3 (9) | 3 (9) | request 2 |
| 5 | 564 | 4 (15) | 17 (28) | request 3 |
| All five | 56,930 | 39 (66) | 55 (85) | |

That is 99.93% caught as logged and 99.90% with full browser headers. No request from known good traffic was flagged
on any API, before or after the change.

Most requests that got through were sign-in tries the app refused, sent a few seconds apart, just after a flag on the
address ran out. The attacker kept going through every expiry, so each new hour began with a few free tries. A flag
that comes back now lasts four times longer each time, up to a day (`repeat_flags` in
[How it works](how-it-works.md#limits)), which took 27 of the 66 away. On APIs 2, 4, and 5 with full browser headers,
flags that lasted a day from the first one would have let 12 of the 79 through instead of 49. They would also keep
real people on a shared address out for a day after one caught device, so a first flag keeps its usual length.

The server's network is a small hosting company that isn't on the rule pack's `datacenter_asns`, like the brute
force's, so the `datacenter` signal didn't fire. Everything was caught by request checks and counters.

## A public lab dataset

The logs above belong to one operator, so nobody else can check these numbers against them.
[CSE-CIC-IDS2018](https://registry.opendata.aws/cse-cic-ids2018/) is a public dataset that anyone can download. The
Canadian Institute for Cybersecurity and the Communications Security Establishment recorded it on a lab network in AWS
in February 2018 (Sharafaldin, Lashkari, and Ghorbani, ICISSP 2018). Scripted attackers went after the lab's web
servers, one of them running DVWA, a PHP app built to be vulnerable, while scripted users browsed the web from the same
network. The dataset ships full packet captures. The extractor in [scripts/public-datasets](../scripts/public-datasets/)
rebuilt every plain-HTTP request and its response code from them, and the replay read the result like an access log.

Three setups of the basic template were scored, all in shadow mode:

| Setup | What changes |
|---|---|
| Untouched | Nothing. The template knows nothing about the app. |
| Adopter | The two edits the template asks for: the sign-in route's path and the session cookie. |
| Outcomes | Adopter, plus failed sign-ins reported to Oluso, as the template asks of a form that doesn't answer a failure with a 401. |

The rule pack is the default with its stale-browser cutoffs moved back to February 2018. Without that change, the lab's
Firefox 58, current at the time, looked years out of date.

### Web attacks

All six attacks came from one address. Each cell is the share of the attack's requests caught.

| Attack | Requests | Untouched | Adopter | Outcomes |
|---|---|---|---|---|
| Brute force on the sign-in form, 22 Feb | 6,900 | 99.0% | 99.3% | 99.3% |
| Brute force on the sign-in form, 23 Feb | 6,244 | 99.4% | 99.8% | 99.8% |
| Cross-site scripting, 22 Feb | 3,861 | 100% | 100% | 100% |
| Cross-site scripting, 23 Feb | 7,313 | 100% | 100% | 100% |
| SQL injection, 22 Feb | 27 | 100% | 100% | 100% |
| SQL injection, 23 Feb | 34 | 100% | 100% | 100% |

The one known good visitor, a browser on the New Brunswick education network where the dataset's authors work, was
flagged on none of its 4 requests.

The untouched template doesn't know where the sign-in form is, and the brute force sent about 100 requests a minute,
under the 120 a minute that the address limit allows. The first run of this replay caught none of it. Templates now
[look for sign-in forms nobody named](templates.md#sign-in-forms-nobody-named), which finds `/DVWA/login.php`. A script
also signs in faster than a person can retype a password, and the sign-in pace limit challenges the sixth sign-in from
one address within ten seconds. That limit caught the brute force from request 53 on 22 February and from request 15
on 23 February. It sets no flag, because a busy office can trip it, so some requests got through between trips. With the
session cookie named, the session pace limit caught it at request 51 and request 13 and flagged the session for ten
minutes. Every request let through came before that first catch: 50 on 22 February and 12 on 23 February. Reporting
failed sign-ins changed no cell.

The cross-site scripting arrived as `<script>` payloads in the query strings of page loads, 95 minutes to two hours
after each day's brute force ended. The brute force had kept the sign-in burst limit tripped for more than an hour, so
the flag that limit put on the address grew from one hour to four after the last try (see
[Limits](how-it-works.md#limits)). Both cross-site scripting runs were stopped from their first request. A script in a
URL is also challenged on its own (`script_injection` in [How it works](how-it-works.md#request-checks)), so without the
flag the first catch would have been the first request that carried a payload: request 13 of the attack, as in an
earlier run of this replay.

The SQL injection on 22 February began almost two hours after the cross-site scripting ended. The address was still
flagged from the attacks earlier in the day, so every request was stopped. Judged without that flag, 16 of the 27 were:
of the other 11, 10 were ordinary page loads in the attack window and one was a lone quote (`id=3 '`), which no check
reads as injection.

The lab ran in AWS, so every attacker address is on a hosting network. With a table of network owners (see [Reproducing
it](#reproducing-it)), the `datacenter` signal fires on every attack request. On its own it stays under the challenge
line, and it changes no cell above. The table leaves the network owners out, because an attacker can rent addresses on
home networks.

### Floods

Floods were scored with the untouched template, because a flood doesn't depend on what the app does. Caught means
challenged or blocked, so the request never reaches the app.

| Flood | Requests | Caught | First catch |
|---|---|---|---|
| GoldenEye, 15 Feb | 27,772 | 98.9% | request 3 |
| Hulk, 16 Feb | 1,803,160 | 99.99% | request 2 |
| HOIC from 10 addresses, 21 Feb | 1,082,293 | 99.89% | request 276, 3 seconds in |

The address limit, 120 requests a minute from one address, caught all three. Hulk sent about 140,000 requests a minute
from one address, and 113 got through. HOIC spread about 24,000 a minute over 10 addresses, and the 1,200 that got
through match 120 for each address before its limit tripped. GoldenEye came in bursts of about 2,000 requests a minute,
and 100 of the 306 it got through were in its first minute. Most requests in all three floods also named a browser older
than the 2018 cutoffs, which on its own adds too little to stop a request.

Slowloris and SlowHTTPTest aren't in the table. They hold connections open with headers or bodies that never finish, so
the app never receives a request, and neither does Oluso. On 15 February, Slowloris left 5,016 unfinished request heads
from one address and not one complete request. The web server's connection timeouts, or a proxy in front that waits for
whole requests, handle these.

### Browsing

Thirty of the lab's user machines, picked at random, browsed the web on 22 February: 39,514 requests. The replay judged
the 22,724 that went to 340 websites as if each site ran the untouched basic template with a store of its own.

| Client | Requests | Flagged |
|---|---|---|
| Browsers, pages and the files they load | 7,699 | 14 (0.18%) |
| Browsers, certificate status checks | 14,819 | 0 |
| Other clients | 206 | 6 |

Two in three browser requests weren't page loads. Firefox asks the authority that issued a site's certificate whether
the certificate is still good, with a small POST in the OCSP format, and those checks go to the authority's servers,
not to the site. They're counted apart because nobody puts a request filter in front of a certificate authority, and
because both detectors in [Other detectors on the same lab data](#other-detectors-on-the-same-lab-data) stop every one
of them.

All 14 browser flags were challenges for `scanner_path`, on six machines that ran the same browsing script on the same
news site. Seven were requests for a WordPress plugin's PHP script on that site, which matches the scanner list's
`/wp-content/`, and seven went to a tracking pixel whose path carries the page's own address. A WordPress site should
name its platform's paths as routes, so its readers' requests to them don't count as scanning (`scanner_path` in
[How it works](how-it-works.md#request-checks)). The [WordPress templates](templates.md#wordpress) do. The 6 flags on
other clients were an internet scanner sending requests to the lab machines' addresses.

Earlier runs of this replay flagged more. The first flagged 764 of the 22,518 browser requests, almost all images,
scripts, stylesheets, and fonts under WordPress folders such as `/wp-content/`, and after the third the probe limit
blocked the machine outright. Page assets under a folder entry of the scanner list no longer count. A later run flagged
59, and 45 of those were requests to the news site's image host, where each machine sent 128 to 130 in its busiest
minute. The starter policies now count [page assets](how-it-works.md#page-assets) at a discount: five requests whose
paths end in an image's file name count as one, so 130 of them in a minute count as 26.

Two destinations are left out of the table because they aren't websites anyone would put Oluso in front of: the cloud's
instance metadata service, which software on the machines polled 15,757 times at a link-local address, and Windows
Update, with 1,033 requests.

### The 2017 dataset

[CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) is the same lab's earlier dataset, recorded in July 2017
on a smaller network. On the morning of Thursday 6 July, an attacker outside the network ran a brute force, cross-site
scripting, and SQL injection against DVWA at `/dv/`. That afternoon a machine inside the network was infected and
scanned its neighbors' web servers. The same extractor rebuilt the requests, and the same three setups were scored,
with `/dv/login.php` as the sign-in path and the rule pack's stale-browser cutoffs moved back to July 2017.

| Attack | Requests | Untouched | Adopter | Outcomes |
|---|---|---|---|---|
| Brute force on the sign-in form | 7,311 | 98.0% | 98.8% | 98.9% |
| Cross-site scripting | 1,815 | 100% | 100% | 100% |
| SQL injection | 21 | 100% | 100% | 100% |
| Web scan from the infected machine | 96 | 95.8% | 95.8% | 95.8% |

This brute force ran faster than the 2018 ones, past the address limit, which caught 7,132 of its requests under every
setup. Its browser, Firefox 45, was more than a year old in July 2017, and that adds to every request it sent. The first
catch came at request 108 untouched and at request 64 with the sign-in path named. The cross-site scripting and SQL
injection followed within minutes from the same address, which the earlier attacks had left flagged, so both were
stopped from their first request. After the attacks, the address sent 65 more requests to the server, and 34 were
stopped.

Of the scan's 96 requests, 80 named the Nmap Scripting Engine in their user agent, and the [catalog of attack
tools](how-it-works.md#attack-tools-and-scanners) stops those. The other 16 sent no user agent. Twelve of those asked
for paths on the scanner list, and the 4 let through were plain requests for `/`.

The same capture holds the lab's ordinary browsing that day, judged the same way as in 2018: 40,578 browser requests and
797 from other clients, to 1,655 sites. Windows Update, the attacker, the attacked server, and the two machines the
attack infected are left out.

| Client | Requests | Flagged |
|---|---|---|
| Browsers, pages and the files they load | 26,597 | 102 (0.38%) |
| Browsers, certificate status checks | 13,981 | 0 |
| Other clients | 797 | 0 |

The 102 came from four machines. Sixty-three were on one site, nearly all of them requests for a PHP script in a site
module that its pages call many times. Two machines sent the site more than 120 requests in a minute, and a script isn't
a page asset, so the address limit counted each one. Twenty-one were on an advertising host whose image requests
carried `<script>` in their query strings, and after a few of those the probe limit blocked the machine there. Fourteen
were requests for a WordPress site's `/wp-admin/admin-ajax.php`, which matches the scanner list's `/wp-admin` until the
site names it as a route, as the WordPress templates do. The last 4 were ad and analytics requests whose query strings
looked like probes, from a machine running Firefox 31 from 2014, which the July 2017 cutoffs count as out of date.

## Other detectors on the same lab data

Two open-source detectors judged the same lab requests, in the same order, in containers with no network.

- [Alderson](https://github.com/divergentlabsxyz/alderson) scores each web request with learned models and a set of
  syntax rules. Its 1.0.0 bundle scored each request in two forms: the full raw request, and the form its docs give for
  an Envoy filter, which is the request line and the first 1,024 bytes of the body with no headers. A request counts as
  flagged when Alderson returns any of its three alert actions (`auto_block`, `incident_page`, or `verify`) at its
  default thresholds. Its shadow warm-up (`--shadow-warmup`), which first watches a set number of a site's requests
  and sets the thresholds from them, was off, as it is by default.
- The [OWASP Core Rule Set](https://coreruleset.org/) is the rule set that ModSecurity and Coraza run. Version 4.32.0,
  in the project's nginx image, ran at its defaults: paranoia level 1, and a block once a request's anomaly score
  reaches 5. Each request was sent to it as recorded, with its body cut at 4,096 bytes, as Alderson's was. A request
  counts as flagged when the rule set answered 403.

Oluso ran as in the sections above. The floods were cut to their first 5,000 requests for all three, so Oluso's flood
numbers here are lower than its full-day ones. The browsing rows use the sets in [Browsing](#browsing) and [The 2017
dataset](#the-2017-dataset).

| Traffic | Requests | Oluso, untouched / adopter | Alderson, full request | Core Rule Set |
|---|---|---|---|---|
| 2018 brute force, 22 Feb | 6,900 | 99.0% / 99.3% | 99.9% | 0% |
| 2018 brute force, 23 Feb | 6,244 | 99.4% / 99.8% | 99.98% | 0% |
| 2018 cross-site scripting, both days | 11,174 | 100% / 100% | 100% | 49.8% |
| 2018 SQL injection, both days | 61 | 100% / 100% | 100% | 65.6% |
| 2017 brute force | 7,311 | 98.0% / 98.8% | 99.9% | 0% |
| 2017 cross-site scripting | 1,815 | 100% / 100% | 100% | 49.1% |
| 2017 SQL injection | 21 | 100% / 100% | 100% | 52.4% |
| 2017 scan from the infected machine | 96 | 95.8% / 95.8% | 96.9% | 83.3% |
| GoldenEye, first 5,000 | 4,994 | 98.0% | 18.8% | 24.3% |
| Hulk, first 5,000 | 4,986 | 97.7% | 0% | 0% |
| HOIC, first 5,000 | 4,995 | 76.0% | 75.1% | 0% |
| 2018 browsing, page requests flagged | 7,699 | 0.18% | 50.7% | 7.7% |
| 2018 browsing, certificate checks flagged | 14,819 | 0% | 100% | 100% |
| 2017 browsing, page requests flagged | 26,597 | 0.38% | 51.9% | 5.4% |
| 2017 browsing, certificate checks flagged | 13,981 | 0% | 100% | 100% |

The attack labels cover every request the attacker's address sent in the attack's window, and about half of the
cross-site scripting requests were page loads that carried no payload. The Core Rule Set judges each request on its
own, so it can't stop those, or a brute force, whose requests are ordinary sign-in forms. Oluso counts what each
address does: a brute force trips its sign-in limits, and the requests without a payload come from an address that is
already flagged.

In the Envoy form, with no headers, Alderson flags 32.3% of the 2018 page requests and 39.4% of 2017's, and less of
the floods: 0% of GoldenEye, 3.3% of Hulk, and 0% of HOIC. Its block action, `auto_block`, comes only from its syntax
rules. In full form those block 49.5% and 49.9% of the 2018 cross-site scripting, 49.1% of 2017's, none of either year's
brute force, 0.04% of the 2018 page requests and 0.02% of 2017's, and every 2018 certificate check.

Alderson's alert thresholds can be raised. To compare the two at the same cost in false alarms, a cutoff was picked
after the fact for each of its two scores, the one that flags no more of the browsers' page requests than Oluso does:
14 of 7,699 in 2018, and 102 of 26,597 in 2017. At that cost its learned scores add nothing to its syntax rules. Those
catch 49.5% and 49.9% of the 2018 cross-site scripting, 59.3% and 64.7% of the 2018 SQL injection, 49.1% of the 2017
cross-site scripting and 52.4% of its SQL injection, 4 of the 96 scan requests, and none of either year's brute force.

Alderson also reports a score on [SOCBench](https://socbench.org/), a benchmark built from network connection records.
Its scored set (`benchmark-v0`, 757,641 records from 8 sources) holds connection summaries from four malware captures
and from ordinary home, university, and website traffic: addresses, ports, byte counts, and timing, with no URL,
header, or body. Oluso judges web requests, so the set holds nothing it can score.

## Other detectors on the real traffic

The two detectors in [Other detectors on the same lab data](#other-detectors-on-the-same-lab-data) also judged the
December requests, set up the same way. The Core Rule Set judged the 122,907 requests above. Alderson judged an earlier
copy of the logs, from 25 December, which holds fewer requests in each group. For good traffic each cell is the share
flagged. For an attack it is the share caught as logged, then with a setup per address. Oluso ran with the
spread-attack rules.

| Traffic | Oluso | Alderson | Core Rule Set |
|---|---|---|---|
| USSD gateway callbacks | 0% | 81.8% | 0% |
| Signed-in customers | 0% | 97.8% | 0% |
| The operator's own servers | 0% | 84.9% | 9.8% |
| A payroll job | 0% | 98.2% | 0% |
| A payment provider's webhooks | 0% | 14.1% | 0% |
| The mobile app | 0% | 94.4% | 0% |
| Brute force from one address | 100% / 99.96% | 100% / 100% | 0% / 0% |
| Forged Chrome/120 over proxies | 100% / 94.8% | 91.9% / 99.3% | 0.2% / 0.2% |
| Chrome/121 password spray | 100% / 90.0% | 97.4% / 100% | 1.1% / 1.1% |
| Forged Chrome/131 sign-in spray | 100% / 97.5% | 93.0% / 100% | 0% / 0% |
| Rotating-address data scraper | 100% / 94.8% | 94.9% / 94.9% | 1.6% / 1.6% |

Alderson flags most attack requests, and it also flags 82.1% of the known good requests, so acting on its flags would
have stopped most real customers along with the attackers. The Core Rule Set flags 65 of the 12,188 good requests, all
from the operator's own servers, and at most 1.6% of any attack. It judges each request on its own and looks for
attack payloads and protocol faults, and these attacks were ordinary sign-in tries and API calls sent too often or
from too many addresses.

Those are Alderson's default thresholds, with its warm-up off. With one threshold picked after the fact, at the level
that flags no more than 1% of the good requests, it caught at most 15.7% of any attack in the 25 December copy as
logged. At the level that flags none of them, it caught at most 0.3%. That test used the best of Alderson's scores.
Its warm-up, which was not tried here, sets a separate threshold for each kind of request.

## SSH sign-in logs

Two production Linux servers, called Server A and Server B here, run OpenSSH 8.9 and accept only keys, with password and
keyboard-interactive sign-in turned off. Their `auth.log` files, copied on 26 December 2026, cover 34.8 days from 22
November. Oluso's `ssh` template from [Server sign-in logs](server-logs.md), with the engine as of commit `a33518e`,
judged every connection in both logs. Fail2ban 1.1.1 and CrowdSec 1.8.3 judged the same copy of each log at their
default settings.

Nobody labeled these addresses by hand, so the labels come from what each address did in the log, as Oluso's reader
reads it. An address that signed in is good. Every other address is unwanted, and clearly unwanted when it sent
something that isn't SSH, tried a username the server doesn't have, or tried 3 times or more. The rest are weakly
unwanted: 1,069 addresses on Server A and 1,060 on Server B, of which 1,002 and 964 never tried to sign in. Most of them
connected once or twice and left.

| | Server A | Server B |
|---|---|---|
| Connections | 6,030 | 7,418 |
| Addresses | 1,448 | 1,247 |
| Good addresses | 213 | 3 |
| Clearly unwanted addresses | 166 | 184 |
| Weakly unwanted addresses | 1,069 | 1,060 |
| Connections from unwanted addresses | 3,445 | 7,329 |

Every tool is held to the same rule. The connection that starts a ban reaches sshd, because each tool reads the line
only after sshd has written it, and every later connection from that address is stopped while the ban lasts. The sshd
jail in Fail2ban bans for 10 minutes after 5 failures in 10 minutes, and CrowdSec's default profile bans for 4 hours.
For Oluso, the first connection it blocks from an address reaches sshd, and each later one it blocks is stopped.

The second column counts only the 127 addresses on each server that are clearly unwanted because they probed or tried 3
times or more. Oluso's `ssh-unknown-user` limit blocks an address that tries usernames the server doesn't have, and an
unknown username is also one of the marks of a clearly unwanted address, so the label and that limit share a test. The
second Oluso row turns the limit off.

### Server A

| Tool | Clearly unwanted addresses banned | The same, without unknown usernames | Good addresses banned | Good sign-ins stopped | Unwanted connections stopped | Connections before the first ban, median |
|---|---|---|---|---|---|---|
| Oluso | 115 of 166 (69.3%) | 112 of 127 | 0 of 213 | 0 | 1,358 of 3,445 (39.4%) | 2 |
| Oluso without `ssh-unknown-user` | 108 (65.1%) | 108 | 0 | 0 | 1,332 (38.7%) | 2 |
| Fail2ban, default mode | 21 (12.7%) | 21 | 0 | 0 | 11 (0.3%) | 82 |
| Fail2ban, aggressive mode | 37 (22.3%) | 35 | 212 | 457 | 1,212 (35.2%) | 5 |
| CrowdSec | 21 (12.7%) | 21 | 0 | 0 | 1,133 (32.9%) | 7 |

### Server B

| Tool | Clearly unwanted addresses banned | The same, without unknown usernames | Good addresses banned | Good sign-ins stopped | Unwanted connections stopped | Connections before the first ban, median |
|---|---|---|---|---|---|---|
| Oluso | 122 of 184 (66.3%) | 119 of 127 | 0 of 3 | 0 | 5,240 of 7,329 (71.5%) | 2 |
| Oluso without `ssh-unknown-user` | 117 (63.6%) | 117 | 0 | 0 | 5,233 (71.4%) | 2 |
| Fail2ban, default mode | 23 (12.5%) | 23 | 0 | 0 | 3,936 (53.7%) | 6 |
| Fail2ban, aggressive mode | 31 (16.8%) | 31 | 2 | 6 | 5,148 (70.2%) | 5 |
| CrowdSec | 26 (14.1%) | 26 | 0 | 0 | 5,025 (68.6%) | 6 |

Oluso banned 4.7 to 5.5 times as many clearly unwanted addresses as Fail2ban's default mode or CrowdSec, the other
setups that banned no good address. It banned them sooner too, at an address's second connection by the median, where
those two took 6 to 82. Turning off `ssh-unknown-user` lowers its count by 7 on Server A and 5 on Server B. The share of
unwanted connections stopped differs less between the tools, because the busiest addresses set off all of them: on
Server B, Oluso stopped 71.5% of those connections, CrowdSec 68.6%, and Fail2ban's default mode 53.7%.

In its default mode, Fail2ban's sshd filter counts neither a refused key nor a connection the client closes before
signing in as a failure. Nearly all of the failures it counted were tries of usernames the server doesn't have, 279 of
296 on Server A and 3,142 of 3,353 on Server B. The unwanted addresses' tries of usernames the server has, 1,265 on
Server A and 2,281 on Server B, went almost entirely uncounted. Aggressive mode also counts connections that time out,
send nothing, or close before sign-in, and it counted 4,776 failures on Server A and 10,476 on Server B. The clients
that sign in leave connections like those too, so aggressive mode banned 212 of Server A's 213 good addresses and would
have stopped 457 of their sign-ins.

CrowdSec's bans came from its scenarios `ssh-bf` and `ssh-slow-bf` and their variants that count distinct usernames, 107
bans on Server A and 356 on Server B. A replay can't include its community blocklist, which bans addresses that other
CrowdSec users have reported, so its numbers here count only what each server's own log set off.

Few weakly unwanted addresses were banned by any tool. Oluso banned none on Server A and 1 on Server B, with or without
`ssh-unknown-user`, Fail2ban's aggressive mode banned 3 and 11, and its default mode and CrowdSec banned none.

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
- The SSH labels come from Oluso's own reader, so an address is clearly unwanted by the same reading of the log
  that Oluso judges. The column without unknown usernames and the row without `ssh-unknown-user` show how much of
  the difference rests on that shared test.
- A replay doesn't run Fail2ban's server, so its bans were worked out from the failures its filter found, with the
  counting in its source. CrowdSec's replay leaves out its community blocklist.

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

The public lab dataset replays from [scripts/public-datasets](../scripts/public-datasets/README.md), which holds the
extractor, the scoring scripts, the labels for both years, and a script that makes the 2018 and 2017 rule packs.
The Core Rule Set ran from the image `owasp/modsecurity-crs:nginx` with digest
`sha256:c24784ea3b4f440b885892b57ed9754775d6094538f32af20e61323ae208e1ab` (rule set 4.32.0), and Alderson from its
1.0.0 bundle.

The SSH comparison runs from [scripts/ssh-compare](../scripts/ssh-compare/README.md), which joins each server's logs,
runs Fail2ban and CrowdSec in Docker with no network, and prints the totals in the tables above. Fail2ban came from its
1.1.1 release archive, SHA-256 `4be0ea0488e32de260058462a44a040f0542cd26a9fb6fa6d2514f9dd8ec1609`, and CrowdSec from the
image `crowdsecurity/crowdsec:v1.8.3` with digest
`sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42`.
