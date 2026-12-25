# People who share an address

Many people can reach your site from one IP address: customers of a mobile carrier, a campus, an office, or a crowd on
event Wi-Fi. A limit that counts by address counts all of them as one sender. This page lists the default limits that
stop real people that way, the volume where each one starts, and how to change your policy.

The numbers come from running the engine with a fake clock, with every [starter policy](templates.md), the policies that
`init` writes for three sample apps, and the default rule pack. `tests/test_shared_addresses.py` pins them. Real traffic
comes in bursts, so expect some limits to trip earlier than these evenly spaced crowds do. Replay your own logs before
you change a limit.

- [What goes wrong first](#what-goes-wrong-first)
- [Where the volumes come from](#where-the-volumes-come-from)
- [Where each limit starts](#where-each-limit-starts)
- [What each kind of network runs into](#what-each-kind-of-network-runs-into)
- [How to fix it](#how-to-fix-it)

## What goes wrong first

Every starter policy begins in shadow mode, where nobody is stopped. Look at these before you enforce:

- Four people with different browsers who each open one missing page within an hour lock their address out of the whole
  site for a day (`many-tools`). No pass lifts it.
- The fourth person in an hour who asks for a one-time code locks the address out of the whole site for an hour
  (`code-numbers-per-ip`).
- The sixth sign-up or password reset in an hour is stopped, whoever asks (`signup-ip`, `reset-ip`).
- After four different cards are declined in an hour, the address is blocked from the whole site for an hour
  (`checkout-cards-per-ip`).
- One script that retries an old API key 20 times in 10 minutes gets its whole office blocked from the whole site for
  an hour (`api-bad-keys`).

## Where the volumes come from

| Number | Source |
|---|---|
| 64 to 128 subscribers on one IPv4 address, when a carrier gives each one 1,024 or 512 ports | Measured, in [a study of carrier-grade NAT](https://arxiv.org/abs/1605.05606) |
| "Hundreds or even thousands" of people on one address | Reported by [a large network that sees many carriers](https://blog.cloudflare.com/detecting-cgn-to-reduce-collateral-damage/) |
| 5% to 8% of sign-ins fail on an average day, and 2% to 5% of sign-in sessions are given up | Measured, in [a study of sign-ins at two universities](https://www.cs.cornell.edu/~marina/Gossamer.pdf). The tests use 1 failure in 14, which is 7%. |
| 70% of shopping carts are abandoned | An [average of 50 published studies](https://baymard.com/lists/cart-abandonment-rate). The tests use it for held seats and stock, which is an assumption. |
| An IPv6 privacy address changes about once a day, and keeps its /64 | [RFC 8981](https://www.rfc-editor.org/rfc/rfc8981.html) |
| 50 people an hour from one carrier address | Assumed: 1,000 people behind it, and 1 in 20 opens your site in a given hour. Of the 50, 1 in 5 uses a code, 1 in 10 meets a missing page, and 1 in 20 signs up or resets a password. |
| 200 sign-ins in 30 minutes from an office of 300, and 300 in 15 minutes from a campus class | Assumed |
| 30 people active in the same minute in that office, with 6 requests each | Assumed |
| 100 sign-ups in 10 minutes at an event | Assumed. Each person takes 1 minute to enter a code, and 2 minutes to open a verification link. |
| 60 payments an hour from a campus, with 1 card in 10 declined | Assumed |

If your site is small, a carrier address may bring you two people an hour instead of 50. Use the volumes in the next
table, and compare them with your own.

## Where each limit starts

"Lifts" says whether a person can get past the stop by solving a [challenge](how-it-works.md#challenges). A challenge
that no pass lifts is a plain 429. The last column says whether a volume above reaches the limit.

| Limit | Starts to stop people at | What they get | Lifts | Reached by |
|---|---|---|---|---|
| `many-tools` | The next request after 4 browser setups each miss one page in an hour | Challenge on every page, for a day | No | Carrier: 5 people an hour meet a missing page |
| `code-numbers-per-ip` | The 4th phone number in an hour | Challenge on every page, for an hour | No | Carrier (10 an hour), office, event |
| `code-unverified-ip` | The 4th code sent and not yet entered | Challenge on every page, for an hour | No | Event: 10 codes are waiting at any time |
| `code-ip` | The 6th code in an hour, even when every code was entered | Challenge on sending codes | No | Carrier (10 an hour), office, event |
| `code-unverified-prefix` | The 11th waiting code in one number range, when 80% of the range's codes are waiting | Challenge for that range, at every address | Yes | Event, when most people have local numbers |
| `verify-ip-failures` | The next request after 10 wrong codes in an hour | Challenge on every page, for an hour | No | None |
| `signup-ip` | The 6th sign-up in an hour | Challenge on sign-up | No | Event |
| `signup-unverified` | The 4th sign-up in a day whose link nobody opened yet | Challenge on sign-up | No | Event |
| `signup-surge` | The 31st sign-up in an hour across the site, unless past weeks average more than 6 an hour | Challenge on sign-up, at every address | No | Event |
| `reset-surge`, `subscribe-surge`, `code-surge` | The 31st reset, 51st newsletter sign-up, or 101st code in an hour across the site, unless past weeks average more than a fifth of that | Challenge on that form, at every address | No | None |
| `reset-ip` | The 6th reset request in an hour | Challenge on resets | No | Office: 5% of 200 people is 10 |
| `login-ip-burst` | The 31st sign-in in 5 minutes. Spread evenly, that is 91 in 15 minutes, or 181 in 30 | Challenge on every page, for an hour | Yes | Office (200 in 30 minutes), campus class |
| `login-ip-pace` | The 6th request to sign in within 10 seconds | Challenge on that request, with no flag | Yes | Office: about 1 sign-in in 170, by chance, and [more when a sign-in takes several requests](#campuses-and-offices). Campus class |
| `login-session-pace` | One person's 5th request to sign in within 10 seconds | Challenge on every page in that session, for 10 minutes | Yes | None. One person can, with a sign-in in several steps or a button pressed over and over |
| `login-ip-failures` | The next sign-in after 10 failures in 15 minutes. At 7% failures, that is the 141st sign-in in 15 minutes | Challenge on sign-in | No | Campus class (21 failures) |
| `unread-session-ip-failures` | The next post to a session or token path with a body Oluso can't read, after 10 of those were refused in 15 minutes | Challenge on such posts | No | None |
| `unread-session-ip-rate` | The 601st such post in 15 minutes, refused or not | Challenge on such posts | No | None. An office of 21 whose pages each save a session over `MAX_BODY` every 30 seconds would |
| `unread-session-client-spread` | The next such post after 10 refusals of one browser build in 15 minutes, from at least 10 addresses, when 80% of its posts are refused | Challenge on such posts from that build, at every address | No | None |
| `unread-session-surge` | The next such post after 30 refusals in 10 minutes across the site, when 70% of the posts are refused | Challenge on such posts, at every address | No | None |
| `login-client-spread` | 10 addresses with a failed sign-in from one browser build in an hour, when they are 80% of that build's addresses | Block on sign-in at those addresses, and a challenge at others, for an hour | No | 12 branch offices with 30 sign-ins each, on a site that only they use |
| `checkout-cards-per-ip` | The next request after 4 different cards are declined in an hour. With 1 card in 10 declined, that is the 41st payment | Block on every page, for an hour | No | Campus |
| `checkout-ip-declines` | The next request after 5 declines in an hour | Challenge on every page, for an hour | No | Campus, though the block above comes first |
| `reserve-ip-unbought` | The 16th hold in an hour that isn't paid | Challenge on every page, for an hour | No | Campus: 40 holds an hour, with 70% abandoned |
| `redeem-ip-invalid` | The next request after 10 wrong coupon codes in an hour | Challenge on every page, for an hour | No | None |
| `api-bad-keys` | The next request after 20 wrong keys in 10 minutes, all from one script if need be | Block on every page, for an hour | No | Office |
| `ip-rate` | The 121st request in a minute, with five images, scripts, or other [page assets](how-it-works.md#page-assets) counting as one, so the 601st asset. At 6 pages or API calls a person, that is 21 people | Challenge | Yes | Office: 30 people active at once |
| `not-found-spray` | The next request after 20 missing pages in 10 minutes | Challenge on every page, for an hour | No | Any busy address, if a popular page links to a missing file |
| `server-error-spray` | 10 server errors in 10 minutes, when they are half of the address's answers | Challenge | No | Any busy address, about 5 minutes into a full outage |
| `browse-pages-per-ip` | The 301st catalog page in 10 minutes | Challenge on every page, for an hour | Yes | None |
| `search-ip` | The 61st search in a minute | Challenge on search | Yes | None |
| `contact-ip` | The 4th message in 10 minutes | Challenge on the form | Yes | None |
| `comment-ip`, `listing-ip` | The 11th in 10 minutes | Challenge on the form | Yes | None |
| `subscribe-ip` | The 4th newsletter sign-up in an hour | Challenge on the form | No | Event, if you ask the crowd to subscribe |
| `export-ip` | The 11th export in an hour | Challenge on exports | No | None |
| `review-items-per-ip` | The 21st item reviewed in a day | Challenge on reviews | No | None |
| `message-recipients-per-ip` | The 41st recipient in an hour | Challenge on every page, for an hour | No | None |
| `invite-ip` | The 51st person invited in an hour | Challenge on every page, for an hour | No | None |
| `transfer-race` | The 4th transfer in 2 seconds | Challenge on every page, for 10 minutes | No | None. At about 200 transfers an hour all day, chance alone causes about one a day. |
| `record-harvest` | The 101st record in 10 minutes. At 4 records a person, that is 26 people | Challenge on every page, for an hour | No | None |

"None" means that no volume on this page reaches the limit. A bigger crowd can.

`login-accounts-per-ip` and `login-surge` stayed quiet for a class of 300 with 7% failures, because they compare
failures with all sign-ins. The tests don't cover `not-found-surge`, `client-not-found-spread`, or the other limits
that aren't in the table.

Limits that count every attempt also count the ones Oluso stops. People who keep trying after a stop on `signup-ip`
or `reset-ip` keep the address over its limit. The limits with `confirmed_by` don't count stopped attempts.

## What each kind of network runs into

### Mobile carriers

Fifty people an hour sign in, sign up, and reset passwords without trouble. Codes and missing pages are what stop them.

A carrier address can also carry a hacked phone or two. One caught device leaves its neighbors a challenge they can
pass, because every starter policy sets `address_flag_verdict` to `challenge`. A second caught device with a different
browser turns that into a block for everyone at the address: for `decoy_flag_ttl` (a day by default) after decoy hits,
or for `probe_flag_ttl` (an hour) after repeated attacks. You can shorten both times, but no setting turns off the
second step. A flag that comes back within a day of the last one lasts four times longer, up to a day, under
`repeat_flags`. On an address that carries many people, set `"repeat_flags": {"factor": 1}` to keep every flag at its
first length.

The hour for that block is for an address with no earlier flags. Every flag counts, a crowd's too: an address where the
morning's sign-ins tripped `login-ip-burst` once in the last day is blocked for 4 hours when a second device is caught,
and for 16 hours after two early mornings in a row. Nobody there can pass that block, and `factor` 1 brings it back to
an hour.

Attacks that go on for longer than their flag lengthen the block on the device, and the challenge its neighbors can
pass: 4 hours after an hour of attacks, 16 after 5 hours, and a day after 21. They never lengthen the block on everyone.
In the tests, two hacked phones that attack for 3 hours leave their neighbors a block for an hour, and then a challenge
they can pass for 3 more.

A crowd that stays over a passable limit, such as `login-ip-burst` or `browse-pages-per-ip`, for longer than the limit's
flag also gets a longer one: 4 hours instead of one, however long the crowd stays. Everyone there can pass it. A crowd
that stays over a limit nobody can pass, such as `code-numbers-per-ip`, keeps the first length.

### Campuses and offices

Sign-ins bunch up at the start of a day or a class, so `login-ip-burst` trips first and `login-ip-failures` second.
The office's half hour is too short to lengthen the flag that `login-ip-burst` sets, so it ends an hour after the last
sign-in that tripped it. A campus that signs in 7 people a minute for 2 hours a day has a challenge on its address for
those 2 hours and 4 more. It's the same every day, unless the rush starts earlier than it did the day before. A flag
that comes back within 24 hours of the last one is four times longer, so two early days in a row leave a challenge there
for 16 hours, and three leave it for a day. For an address like that, raise `max`, or set
`"repeat_flags": {"factor": 1}`.

`login-ip-pace` challenges the odd sign-in when 6 people happen to press the button within 10 seconds. It sets no flag,
so nobody else notices, on this site or on others that share its store ([Caught on another
site](spread-attacks.md#caught-on-another-site)). Raise its `max` when you raise the one on `login-ip-burst`.

Every POST under the sign-in path counts as a request to sign in. If `/login/password` and `/login/otp` follow
`/login`, one sign-in is three requests. Then `login-ip-pace` challenges about a quarter of a busy office's 200 people
when a sign-in takes two requests, and more than half when it takes three. `login-session-pace` stops one person who
presses a button twice and enters a wrong code within 10 seconds. For a sign-in like that, point the sign-in route's
`path_prefix` at the step that checks the password, because that is the one scripts repeat. If you can't, raise `max`
on both limits. Keep it at 7 or lower on `login-session-pace`: a script that signs in every 1.25 seconds sends 8
requests in 10 seconds.

Many people on one browser build don't add to the problem for limits that count one address.

They do for `login-client-spread`, which counts one build over many addresses. Its `min_failure_ratio` compares
addresses, and one typo marks a whole address as failing. At 7% failures, an address with 23 sign-ins has an 81% chance
of at least one. So a site whose users all sit in busy branch offices can look like a password spray. Visitors at home
prevent it: in the tests, 10 home addresses on the same build kept 12 branches under the ratio.

In a starter policy, sign-ins at paths that no route names count toward the `login-` limits too (see [Sign-in forms
nobody named](templates.md#sign-in-forms-nobody-named)). At a path that ends in a word such as `session` or `token`,
only a request that carries a password counts. A page that restores a session, or refreshes a token, adds nothing. If
you take `fields` out of `session-guess`, it does: the 31st refresh in 5 minutes trips `login-ip-burst` for the whole
office, and a 401 to each signed-out visitor counts as a failed sign-in for `login-ip-failures` and
`login-client-spread`. A post to those paths that Oluso can't read, such as a session over `MAX_BODY`, counts toward the
`unread-session-` limits instead. All but `unread-session-ip-rate` count only the ones your app refuses.

The two pace limits leave out the sign-ins that the `saas` template finds under `/api/`, because a customer's server
often signs in several times at once.

### Corporate proxies

A proxy that shows one user agent for everyone meets the same limits as an office. It never trips `many-tools`, because
Oluso sees one browser. The cost is that Oluso can't tell its people apart: one person who opens a decoy path gets the
client blocked at that address, and everyone behind the proxy is that client.

### IPv6 privacy addresses

Nothing goes wrong here. Oluso counts an IPv6 address by its /64, so a person whose address changes inside one /64
stays one sender. A pass earned on one address works on the next. In the tests, a new address on every request tripped
nothing.

### Event Wi-Fi

Sign-up stops at the 6th person, and codes at the 4th. `signup-surge` then stops sign-ups for the whole site, not only
for the event. If you run an event, change these limits before it starts.

## How to fix it

Set `CHALLENGE_SECRET` first. Without it, no challenge can be passed, and every one is a 429. See
[Settings](adapters.md#settings).

### Let people pass

Add `"passable": true` to a limit with the verdict `challenge`. A person's browser then solves the challenge and carries
on. A script with a solver passes too, so keep a limit on something other than the address behind it.

```json
{"name": "signup-ip", "by": "ip", "max": 20, "window": 3600, "verdict": "challenge", "passable": true}
```

For `many-tools`, also lower `flag_ttl`, or set it to 0. The limit then ends when the missing pages leave its window.

### Compare failures with all attempts

A crowd fails some of the time. An attacker fails almost every time. A ratio tells them apart and keeps `max` low.

```json
{"name": "login-ip-failures", "by": "ip", "outcome": "failure", "max": 10, "window": 900, "verdict": "challenge",
 "min_failure_ratio": 0.5}
```

- `min_failure_ratio` works on limits that count an outcome: `login-ip-failures`, `checkout-ip-declines`, and
  `checkout-cards-per-ip`. For the last one, name the card on payments that succeed too, or every card Oluso knows of is
  a declined one. Someone who signs in to accounts of their own between guesses can keep the ratio down, so keep
  `login-account-day` and `login-account-spread`.
- `min_unconfirmed_ratio` does the same for limits with `confirmed_by`: `code-unverified-ip` (0.8), and
  `reserve-ip-unbought` (0.9, since most honest holds aren't bought).
- For `login-client-spread`, count attempts instead of addresses. Replace `"by": "fingerprint_ips"` with this:

```json
{"name": "login-client-spread", "by": "fingerprint", "distinct": "ip", "min_distinct": 10, "outcome": "failure",
 "max": 10, "window": 3600, "verdict": "block", "flag_ttl": 3600, "min_failure_ratio": 0.8}
```

With `min_distinct`, `max` and the ratio count requests, and the 10 addresses are a separate condition.

### Raise the address limit and count something else

Counting by account, phone number, card, or session doesn't mix people up. The starter policies already have such
limits: `reset-account`, `code-number`, `login-account-day`, `checkout-card-declines`, and `checkout-session-declines`.
They only work when your app names the `target` and the [keys](how-it-works.md#outcomes-and-keys), and when
`session_keys` names your session cookie. Check that first. Then raise the address limit to fit your largest shared
address.

To serve 100 people at an event, the tests use a `max` of 200 for `code-ip` and `code-numbers-per-ip`, and a `max` of 20
for `code-unverified-ip` (with a ratio of 0.8) and `code-unverified-prefix`. Codes cost money, so list the places you
serve in `key_values` before you raise these.

### Spare people the site knows

`spare` works only on limits with `"by": "all"`, such as `signup-surge`. `within` spares an address that had a success
on the site lately, and `min_trust` spares accounts at a [trust tier](how-it-works.md#trust-tiers). `min_trust` needs an
account, so it can't help someone who is signing up.

```json
{"name": "signup-surge", "by": "all", "max": 30, "window": 3600, "verdict": "challenge", "surge_factor": 5,
 "baseline_windows": 168, "passable": true, "spare": {"within": 86400}}
```

No trust setting lifts a limit by `ip`. An action's `min_trust` only adds a requirement.

### Trust your own network

List your own office's address in `trusted_networks`. Oluso then skips every check for it and counts nothing, attacks
included. Never list a carrier, a campus, or a customer's proxy there.

### Use allow_networks for programs, not people

`allow_networks` says where a `machine` route may be called from. On a route for people, it exempts nobody. If a
partner's servers share an address, give their calls a route with `"kind": "machine"`. That route skips the global
limits, such as `ip-rate` and `many-tools`, and keeps its own action's limits.

A flag still crosses over. When `api-bad-keys` flags an address, people there are blocked on every page. Set its
`flag_ttl` to 0 to stop bad keys on the API alone.
