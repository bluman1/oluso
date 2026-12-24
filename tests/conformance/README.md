# Conformance vectors

These files prove that the JavaScript engine in `clients/js` decides what the Python engine decides. The Python engine
is the reference. `build.py` plays requests through it and writes down each decision, each store write, and each call
to a challenge provider. Two tests read the result:

- `tests/test_conformance.py` rebuilds the vectors and compares them with the files. It fails when the Python engine's
  behavior changes, and names the vector and the step.
- `clients/js/test/conformance.test.js` plays the same requests through the JavaScript engine, and fails at the first
  step that differs. It skips when `clients/js/src/engine/index.js` doesn't exist.

## Rebuild the vectors

When you mean to change what the engine does, rebuild the vectors and commit them with the change:

```
python -m tests.conformance.build
```

To see which files would change without writing them, add `--check`. To read one vector in full, name its group and the
vector:

```
python -m tests.conformance.build --show flags decoy
```

Read the diff before you commit it. Each step is on its own line, so the diff shows which decisions changed.

## Where the vectors come from

| Files | Source |
| --- | --- |
| `signals`, `routes`, `rules`, `limits`, `flags`, `keys`, `swap` | `scenarios.py`, at least one per feature |
| `challenges`, `providers`, `runtime` | `scenarios.py`: the puzzle, the providers, and the adapters' Runtime |
| `python-tokens` | Tokens and passes from Python: good ones to accept, and changed ones to refuse |
| `loading` | Policies and rule packs, and whether the loader accepts each |
| `tests-*` | The engine's own tests, captured by `captured.py` |
| `traffic-*` | Random traffic from `traffic.py`, for the example policy and each template |

`captured.py` runs the engine's tests, notes what each asks of the engine, and plays that again through a clean engine.
A new test in one of its `MODULES` therefore becomes a vector, and you rebuild after you add one. It leaves out tests
that use random tokens, threads, an adapter, or a stand-in for the packs that ship with Oluso. It moves senders to
addresses reserved for documentation.

`traffic.py` draws every number from a fixed seed, so the traffic is the same each time.

## Add a scenario

1. In `scenarios.py`, find the function for the group.
2. Make a `Scene` with a name, a line that says what it shows, and a policy.
3. Call `decide`, `record`, or `visit` (both together) for each request. Each call moves the clock on by one second,
   and `wait` moves it further.
4. Add the scene to the list the function returns.
5. Rebuild, then read the new vector with `--show` and check that it shows what you meant.

Use only documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, and 2001:db8::/32) and example
domains. The exceptions are values a check can't work without: a public address in a URL, and one address that Google
publishes for its crawler.

## The format

A file holds `format` (1), `group`, `shared`, and `vectors`. To keep files small, a value that repeats is written once
in `shared`, and `{"$": 3}` stands for item 3 wherever it was. Items in `shared` can point to earlier items. `expand` in
`build.py` and in `clients/js/test/conformance/run.js` puts every value back. The rest of this page describes the
expanded form.

A vector holds:

- `name` and `about`.
- `engines`: one or more engines. Each has `policy`, `rulepack` (left out for the default pack), and either `options`
  for an Engine (`target_salt`, `challenge_secret`, `provider_secrets`) or `settings` for a Runtime. `labels` holds the
  policy version, the rule pack's name, and its digest. Engines with the same `store` number share a store.
- `steps`, in order.

A step holds `do`, `at` (the clock, in seconds), `engine` (its index, 0 when left out), and the fields of its action:

| `do` | What it does | Its fields |
| --- | --- | --- |
| `decide` | `Engine.decide` | `request`, `action`, `target`, `account`, `keys` |
| `record` | `record_outcome`, or the Runtime's `record` | `of`, `status`, `outcome`, `keys`, `request` |
| `issue` | `issue_challenge` | `request`, `save` |
| `submit` | `submit_challenge` | `request`, `token`, `answer`, `provider_token`, `reply`, `save` |
| `swap` | `Engine.swap` | `policy`, `rulepack` |
| `handle` | What an adapter does, through the Runtime | `call`, `action`, `account`, `prefix`, `reply`, `save` |
| `take_outcome` | The Runtime's `take_outcome` | `headers` |

In a `record` step, `of` is the index of the step that made the decision, and `request` is there only when it differs
from that step's.

A `request` holds the arguments of `Request.build`: `method`, `host`, `path`, `headers` (an object, or a list of pairs),
and `options`. When `options` has no `ts`, the step's `at` is used. An `account` lists only the fields that differ from
an empty account. `store_down` makes every store call in the step fail.

### What a step expects

`expect` holds the result, and `writes` holds what the step wrote to the store.

For a decision, `expect` has every field of `Decision` except `reference` and `ts`. A signal is
`[key, weight, reason]`, with `true` added when it is a hard signal. `sent` says whether the sink got an event. A field
that is left out holds its usual value: see `QUIET` in `record.py`, and the engine's `labels`. The runner fills those
in and compares every field. Scenarios written by hand also record `event`, without its reference.

`writes` lists `["hit", key, window]`, `["add", key, member, window]`, and `["flag", key, ttl, reason]`. Compare them as
a set that keeps repeats, because an engine may batch its writes in another order. Reads aren't recorded. The keys must
match exactly, since a Python and a JavaScript service can share one Redis.

`calls` lists what the engine sent a provider: `url`, `method`, `headers`, and `form`. The step's `reply` is what the
provider answers, as `status` and `body`, or `"unreachable"`.

### Random values

A token, a pass, and a reference differ each time, so a vector names them. `save` names what a step got, and
`{{t1}}` stands for that value in later steps. `{{t1.nonce}}`, `{{t1.run}}`, and `{{t1.cdata}}` are its random parts, as
they show up in store keys and in a provider's reply. `{{reference}}` is any reference. An `answer` of `{"solve": 8}` is
a right answer at 8 bits, and `{"wrong": 8}` is a well-formed wrong one.

The tokens and passes in `python-tokens` are written out, because Python issued them with fixed random parts.

## What has no vector

- `check_error`: no known input makes a check fail. The Python tests patch a check to raise.
- Requests that race. Their order isn't fixed.
- The text of the challenge page. The vectors check its status and headers.
- Redis and SQLite. Vectors run on the memory store.
