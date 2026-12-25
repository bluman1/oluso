# Customizing

You can add your own conditions to Oluso without changing its code. A rule is a named condition on what a request
carries, with a weight and examples. Rules live in your rule pack, next to the ones that ship with Oluso, and work like
the built-in checks: each adds a signal, and your policy decides what the score means.

If a coding agent does this work for you, point it at `AGENTS.md` in the repository, which gives the steps in short
form.

## Start

```sh
python -m oluso init --template store --out policy.json --rulepack rulepack.json
python -m oluso check --policy policy.json --rulepack rulepack.json
python -m oluso test --policy policy.json --rulepack rulepack.json
```

`--rulepack` writes a pack that extends `oluso:community`, which is the default pack plus rules shared by everyone. It
also records that you reviewed the shared rules as they are now, so the ones that arrive in later versions
[wait for your review](#shared-rules-and-updates). If you have a policy already, leave out `--template` and `--out`.
Then set `RULEPACK` in your [adapter](adapters.md) to the file, or pass its path to `build_engine`.

## Where each kind of change goes

| You want to | Use |
|---|---|
| Limit how often something happens | A limit in the policy |
| Require a proven account for an action | `min_trust` in the policy |
| Act on what one request carries | A rule |
| Change or switch off a signal or a rule on one action | `weights` or `disabled` in the policy |
| Change or switch off a shared rule everywhere | `overrides` in the rule pack |
| Leave out an entry of a shared list, such as a scanner you hired | [`remove`](#leave-out-an-entry) in the rule pack |
| Use something only your database knows | Your app, which tells Oluso |

A rule can't query your database. Your app does that, and passes the answer in one of three ways:

- A key, such as `device_seen` with the value `no`. Declare it in the policy's `keys`, and supply it through
  `KEY_PROVIDER` or `decide(req, keys={...})`. A rule reads it as `key:device_seen`.
- An outcome, such as `card_declined`, which limits count. See [Outcomes and keys](how-it-works.md#outcomes-and-keys).
- The account, through `TRUST_PROVIDER` or `decide(req, account=...)`. A rule reads its tier as `trust`.

## A rule

```json
{
  "id": "acme/large-transfer-new-device",
  "version": 1,
  "description": "A transfer of 5,000 or more from a device this account hasn't used before.",
  "weight": 60,
  "mode": "shadow",
  "when": {"all": [
    {"field": "action", "op": "equals", "value": "transfer"},
    {"field": "body:amount", "op": "gte", "value": 5000},
    {"field": "key:device_seen", "op": "equals", "value": "no"}
  ]},
  "examples": {
    "stops": [{"method": "POST", "path": "/transfers", "action": "transfer", "body": {"amount": 5000},
               "keys": {"device_seen": "no"}}],
    "passes": [{"method": "POST", "path": "/transfers", "action": "transfer", "body": {"amount": 5000},
                "keys": {"device_seen": "yes"}}]
  }
}
```

| Field | Required | What it is |
|---|---|---|
| `id` | yes | Lowercase letters, digits, and hyphens, with your own namespace in front, such as `acme/`. It names the signal, so keep it when the rule changes. |
| `version` | yes | A whole number from 1. Raise it when the rule changes. |
| `description` | yes | What the rule catches. It's the reason on each decision. |
| `weight` | yes | 0 to 100 points. They add to the score that the action's `challenge_at` (60 by default) and `block_at` (100) judge. |
| `when` | yes | The [condition](#conditions). |
| `examples` | yes | `stops` lists at least one request the rule fires on. `passes` lists requests it doesn't. |
| `mode` | no | `active` (the default) or `shadow`. |
| `replaces` | no | Ids of rules this one supersedes. |
| `origin` | no | The `id` and `fingerprint` of the contributed rule this one was accepted from. |

A pack can run up to 500 rules, with up to 50 conditions each. A rule runs on human and machine routes, and not on
requests from the policy's `trusted_networks`. It adds to the score, so it can lead to a challenge or a block. Where the
policy allows challenges to be solved, a challenge that comes from rules alone can be solved too.

A rule in `shadow` adds its signal with a weight of 0, whatever the policy's `weights` say, so it never changes a
verdict. Oluso logs an event for each request that a shadow rule fires on, even one it allows, with the rule's id in
`shadow_rules`.

## Conditions

A condition is one of these:

- `{"all": [...]}`: every condition in the list is true.
- `{"any": [...]}`: at least one is true.
- `{"not": {...}}`: the condition is false.
- `{"field": ..., "op": ..., "value": ...}`: one comparison.

### Fields

| Field | What it holds |
|---|---|
| `method` | The method, and the one an `X-HTTP-Method-Override` header names, if any. Either can match. |
| `host` | The host name, lowercase and without its port. |
| `path` | The path in the [canonical form](how-it-works.md#the-request) that routes match on. |
| `route`, `action` | The names the policy gives them. Prefer these to `path`, so a moved page keeps its rules. |
| `query:<name>` | A query parameter. |
| `header:<name>` | A header. Its name matches in any case. |
| `body:<name>` | A top-level field of a JSON, form, or multipart body. |
| `key:<name>` | A key the policy declares, as Oluso compares it: trimmed and lowercase, or only its digits for a `digits` key. |
| `country` | The two-letter code from your CDN or proxy. `XX`, which some CDNs send for unknown, counts as missing. |
| `asn` | The number of the client's network. |
| `ip` | The client's address. |
| `user_agent` | The user agent. |
| `trust` | The signed-in account's [tier](how-it-works.md#trust-tiers), 1 to 5. Missing when there's no account. |

If a query parameter or a form field repeats, the condition is true when any of its values matches. Of more than 10
values, Oluso looks at the first 5 and the last 5.

If a rule reads `trust`, the Django, WSGI, and ASGI adapters call `TRUST_PROVIDER` for each request that the rest of the
rule could match. Name the action or route first, so other requests don't pay for the lookup.

### Operators

| Operator | True when the value |
|---|---|
| `equals`, `in` | Is the value, or one from the list. |
| `prefix`, `suffix`, `contains` | Starts with, ends with, or holds the text. |
| `matches` | Matches a [pattern](#patterns). |
| `longer_than` | Has more characters than the number. |
| `gt`, `gte`, `lt`, `lte` | Is a number above, at least, below, or at most the value. Text such as `"5000"` counts as a number. |
| `in_network` | Is an address in one of the listed networks. For `ip` only. |
| `exists`, `missing` | Is there, or isn't. Blank text and `null` count as missing. These take no `value`. |

`asn` takes `equals` and `in`. `trust` takes those and the number operators. `ip` takes `equals`, `in`, and
`in_network`. Every field takes `exists` and `missing`.

Text is compared exactly, except in fields that have one spelling: `method`, `host`, `path`, `country`, and
`key:<name>`. For the others, add `"ignore_case": true` to compare without case.

### When Oluso can't tell

A comparison on something the request doesn't carry is neither true nor false. It's unknown, and `not` of unknown is
still unknown. A rule fires only when its whole condition is true. So `{"not": {"field": "country", "op": "in", "value":
["DE", "JP"]}}` fires on a request from France, and never on one whose country nobody knows. To catch absence, ask for
it with `missing`:

```json
{"any": [
  {"field": "header:X-Acme-App", "op": "missing"},
  {"not": {"field": "header:X-Acme-App", "op": "matches", "value": "^\\d{1,3}\\.\\d{1,3}$"}}
]}
```

`missing` is unknown too when the source couldn't have kept the value, so a rule doesn't fire on a gap in a log:

- A header, when the log kept only some headers, as an nginx combined log does.
- A body field, when no body arrived. A log and a proxy's auth check never carry one. A request with an empty body
  looks the same.
- A body field that wasn't found in a body too big to read in full. The `unread_input` signal marks those requests.
- A key, when nobody named any, or when the policy doesn't declare it.

### Patterns

`matches` takes a Python regular expression of up to 200 characters and searches the first 512 characters of the value.
Start it with `^` and end it with `$` to match the whole value. A pattern that contains `$` is unknown on a longer value,
because its end wasn't read.

Python's engine backtracks, so on text an attacker writes, a pattern such as `(a+)+$` can run for hours. Oluso counts the
most ways a pattern could split a 512-character value, and refuses to load one with more than a million. That rules out
a repeat inside a repeat, and several open-ended repeats in a row. If yours is refused:

- Start it with `^`. A pattern that can start anywhere counts 513 times.
- Bound each repeat: `\d{1,10}` in place of `\d+`.
- Use a character class in place of a choice: `[ab]` for `(a|b)`.

Look-around, back-references, and possessive groups are refused, since the count doesn't cover them. The patterns in a
pack also share a limit of 5 million.

The JavaScript engine reads every pattern the Python one does, except a character written by name, such as
`\N{LATIN SMALL LETTER E WITH ACUTE}`. It refuses to load a pack with one. `python -m oluso check` warns about it; write
`\u00e9` instead.

## Examples

An example describes a request: `method`, `host`, `path`, `query`, `headers`, `body`, `ip`, `country`, `asn`, `keys`,
`trust`, `action`, and `route`, all optional, and a `note` for the reader. A `body` that is an object is sent as JSON.
Leave `trust` out for a visitor with no account.

`python -m oluso test --rulepack rulepack.json` runs each example of each running rule through the engine, and exits
with status 1 if a `stops` example doesn't raise the rule's signal or a `passes` example does. It fits in CI. With
`--policy`, your policy picks each example's route, so a renamed route shows up as a failure. Without it, an example's
`route` and `keys` stand in for a policy.

Write the closest legitimate request you can think of as a `passes` example. Don't copy real requests: use made-up
values, `example.com`, and the networks set aside for documentation (`192.0.2.0/24`, `198.51.100.0/24`, and
`203.0.113.0/24`).

## Try a rule on your traffic

1. Set `"mode": "shadow"` on the rule.
2. Replay your logs with `python -m oluso.replay access.log --policy policy.json --rulepack rulepack.json --labels
   labels.json`. The report lists, for each rule, how many attack, good, other, and unlabeled requests it fired on.
   Access logs hold no bodies, keys, or accounts, so a rule that reads those shows 0 there.
3. Deploy it in shadow for a day or more, and read the events that name it in `shadow_rules`.
4. Remove `mode`, or set it to `active`.

## Worked examples

All three are in [the example rule pack](../examples/rulepack.example.json), with their examples.

### A large transfer from a new device

This is the rule above. Your app knows whether the account has used the device before, so it says so:

```python
def keys_for(request):  # KEY_PROVIDER
    return {"device_seen": "yes" if device_known(request) else "no"}
```

Add `"device_seen": {}` to the policy's `keys`. The amount is in the request's own body, so the rule reads it directly.

### Sign-ups from a country you don't serve

```json
{"all": [
  {"field": "action", "op": "equals", "value": "signup"},
  {"not": {"field": "country", "op": "in", "value": ["BR", "DE", "JP", "KE"]}}
]}
```

Set `COUNTRY_HEADER` in the adapter to the header your CDN puts the country in. People travel and use VPNs, so keep the
weight low enough that this alone asks for a challenge and doesn't block.

### An API call without your app's header

Your own app sends a header, such as its version, on each call. A script written from your public pages often doesn't.
The condition is in [When Oluso can't tell](#when-oluso-cant-tell), with a `path` condition for the app's API beside it.
Anyone can copy a header, so treat this as a small weight that adds to others.

## Shared rules and updates

`oluso:community` extends `oluso:default` with rules contributed for everyone. The default pack itself holds no rules,
so a policy that names no rule pack, or a pack that extends `oluso:default`, runs none of them.

### One rule runs once

A shared rule and one of yours count as the same rule when any of these is true:

- They have the same `id`.
- They have the same fingerprint: a hash of `when` that ignores order, and doesn't cover the description, weight, or
  version.
- One names the other in `replaces` or `origin`.

Only your copy runs, so nothing counts twice. `python -m oluso check` lists each pair.

### Reviews

The `upstream` section of your pack records each shared rule you reviewed: its fingerprint, weight, mode, `replaces`,
and `origin`. When a new version of Oluso arrives:

- A rule you haven't reviewed runs in shadow.
- A rule whose conditions, `replaces`, or `origin` changed runs in shadow, and what it newly replaces keeps running.
- A rule whose weight or mode changed keeps the ones you reviewed.

So an upgrade never starts blocking anyone through a shared rule before you look. The cost is that a rule whose
conditions changed stops counting until you review it, so review soon after an upgrade. A pack with no `upstream`
section runs every shared rule as shipped.

The review covers rules. The default pack's lists, such as scanner paths and attack tools, apply as soon as you upgrade,
and go through the [release gate](updating.md#the-release-gate).

### Review an update

```sh
python -m oluso update --rulepack rulepack.json
```

This prints the shared rules that are new, changed, or removed, the ones that now duplicate a rule of yours, and your
overrides on rules that changed. It changes nothing. When you agree with the plan, run it again with `--accept`:

```sh
python -m oluso update --rulepack rulepack.json --accept \
    --policy policy.json --labels labels.json --logs access.log
```

`--accept` runs every rule's examples, and with `--logs`, replays your traffic with the rules before and after. If an
example fails, if a kind of good traffic is flagged more often, or if an attack is caught less often, it writes nothing
and exits with status 1. Otherwise it writes the new review to the file and leaves your other settings as they are. To
roll back, put the previous version of the file back, so keep it in version control.

To switch from your copy of a rule to the shared one, add `--drop-local acme/my-rule`. That deletes your copy and keeps
its weight and mode as an override. If your policy names your rule's id in `weights` or `disabled`, change it to the
shared rule's id.

### Overrides

```json
"overrides": {
  "oluso/byte-range-flood": {"weight": 30, "description": "Our partners' download tool asks for many ranges."},
  "oluso/debugger-session": {"mode": "shadow"},
  "oluso/write-disguised-as-read": {"enabled": false}
}
```

An override changes a rule's `weight` or `mode`, or switches it off, and stays in place when Oluso is upgraded. It can't
make a rule active before you review it. To change a rule on one action only, use the policy's `weights` and `disabled`.

### Leave out an entry

A pack adds to the lists of the pack it extends. To leave out an entry instead, name the list and the entry in
`remove`:

```json
"remove": {
  "scanner_user_agent_markers": ["tls tester from https://testssl.sh"],
  "scanner_paths": ["/wp-admin"]
}
```

It works on every list of text, such as `scanner_user_agent_markers`, `tool_headers`, and `oob_domains`. Write the entry
as the pack lists it. Case and outer spaces don't matter, except in `bad_user_agents`, where case does. An entry that no
pack lists is a warning from `python -m oluso check`, so an upgrade that drops one can't stop your pack from loading.
Rules have `overrides` instead.

An entry you leave out counts nowhere on your site. To change a signal on one action only, use the policy's `weights`
and `disabled`. To let in a scanner you hired, see
[Allow a scanner you hired](how-it-works.md#allow-a-scanner-you-hired).

## Share a rule

A rule that would help other sites can go upstream:

```sh
python -m oluso contribute acme/my-rule --rulepack rulepack.json --out bundle \
    --policy policy.json --labels labels.json --logs access.log
```

The bundle holds the rule as a pack of its own, an evidence file, and a `README.md` with the steps for a pull request.
The evidence is counts by kind of traffic, with no addresses, label names, or file names. The replay options are
optional.

The command refuses a rule that fails its examples, and one whose examples carry something that can hold a credential: a
cookie, an authorization header, or a header, query parameter, or body field with a name such as `password` or
`access_token`. It warns about values that look like email addresses, phone numbers, or real
internet addresses. It can't recognize everything private, so read the files before you share them.
[Contributing](../CONTRIBUTING.md#contributing-a-rule) says what reviewers look for.

When your rule is accepted, it gets an `oluso/` id and keeps yours in `origin`. Your next upgrade sees that they are one
rule, runs your copy, and offers to switch.

## For editors and programs

`oluso/schema/policy.schema.json` and `oluso/schema/rulepack.schema.json` describe both files as JSON Schema, for an
editor to complete and check as you type. `python -m oluso check --json` prints errors, warnings, the rules that run,
duplicates, and what needs a review. `test` and `update` take `--json` too.
