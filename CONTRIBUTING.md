# Contributing

Oluso stays small on purpose. Changes that keep these properties are welcome:

- The request path uses the Python standard library only. Optional packages (Django, `redis`) stay optional.
- Nothing in the request path calls a network service or a model. The same request, state, and versions always
  get the same verdict. When a policy names a challenge provider, Oluso calls it to check a widget's token. That happens
  when the client posts the token, and never while Oluso decides about a request.
- Every check produces a named signal with a weight that a policy can change or switch off, and every verdict
  lists its reasons.
- Defaults work for any site, of any size, anywhere. Data about one attack or one region belongs in an incident
  pack or a policy, not in the default pack.

## Running the tests

```sh
python -m unittest discover -s tests -t .
cd clients/js && npm test
cd clients/go && go test -race ./...
docker run --rm --network none -v "$PWD/clients":/clients:ro php:8.1-cli php /clients/php/tests/run.php
```

The Python suite needs nothing installed. Tests that need Django, `node`, `redis-server`, or `wrangler` run when
those are present and are skipped otherwise. CI runs every suite on each pull request. A change to a check comes
with a test that fails without it, and a new check comes with a test that real browser traffic still passes.

## Pull requests

Fork the repository, make the change on a branch, and open a pull request against `main`, one change to each. The
maintainer reviews every pull request before it merges, and merges it as one squashed commit. Checks on a pull request
from a fork run after the maintainer approves them, with a read-only token and no secrets.

If a coding agent writes the change, have it follow [AGENTS.md](AGENTS.md), and read the change yourself before you
open the pull request.

## Changing a rule pack or the default policy

Run `python -m oluso check` on the changed files, then follow the release gate in
[Updating](docs/updating.md): replay against the labeled history, shadow mode, then enforce. Say in the pull
request what replay showed for catches and false alarms.

## Contributing a rule

A custom rule that would help other sites goes in `oluso/rulepacks/community.json`. Run `python -m oluso contribute
acme/my-rule --rulepack rulepack.json --out bundle` on your own pack, then follow the `README.md` it writes.
[Customizing](docs/customizing.md#share-a-rule) covers the command. In the pull request:

- Give the rule an id that starts with `oluso/`, and keep the `origin` the bundle wrote, so your copy and the shared one
  count as one rule.
- Include the closest legitimate request as a `passes` example, and a test in `tests/test_rule_layers.py` that real
  browser traffic doesn't trip it.
- Paste the bundle's `README.md` and the counts from its `evidence.json`. Leave out logs.
- Raise the pack's `version`.

Reviewers accept a rule that applies to any site, in any country, whatever its size, and whose weight stays under
100, so no shared rule blocks on its own. A rule about one business, one attack, or one region belongs in that
business's pack.

To change a shared rule, keep its `id` and raise its `version`. To supersede one, add the new rule with the old id in
`replaces`. Everyone who reviewed the old one gets the change in shadow until they review it.

## What review looks for

A change that merges reaches every site that upgrades, so review checks a change that weakens Oluso as closely as it
checks for bugs.

- A shared rule runs in shadow at each site until that site reviews it. The default pack's lists don't wait: scanner
  paths, attack tools, disposable inbox domains, hosting ASNs, and crawler networks apply as soon as a site upgrades.
  A change to a list says where its entries come from.
- Crawler networks change only through `scripts/update_crawlers.py`, which reads each crawler's own published list.
  A hand edit to `oluso/rulepacks/crawlers.json` isn't accepted.
- A lower weight, a check that's removed or narrowed, a new trusted network or exempt path, and a change to how Oluso
  reads a request's headers, address, path, or body each needs a reason, and a test that the attack the check was
  built for is still caught.
- The conformance vectors record what the engine decides. A change to a decision changes them, so the diff shows
  every verdict that moved, and the pull request says why each one did.
- `init` reads apps through `oluso/discover.py` and `oluso/discover.json`, and the JavaScript package carries a copy of
  the tables in `clients/js/src/cli/data.js`. The dashboard's page is `oluso/dashboard.html`, its descriptions of each
  check come from the signal table in `docs/how-it-works.md`, and the JavaScript package carries both in
  `clients/js/src/cli/page.js`. After a change to any of these, the templates, the rule packs, or the dashboard's
  sample logs in `tests/dashboard/`, run `python -m tests.discover.record` and commit what it writes. It also updates
  the hash of the page's script in its Content-Security-Policy. The tests fail while the recorded output is out of
  date.
- A change under `.github/` changes what CI runs, and is read line by line.

## The guard check

Each pull request also runs the `Guard` check in `.github/workflows/guard.yml`. It runs the scripts in `scripts/guard/`
from `main` and reads the pull request's files as data, without running them. It reports five kinds of finding:

| Finding | What it means |
| --- | --- |
| Weakens | A list entry, rule, recorded verdict, or test goes away or gets softer, or an attack in the replay scores lower than it does on `main`. |
| Flags real traffic | A new entry matches the browsers, headers, mail domains, home networks, paths, or text in `scripts/guard/corpus.json`, a block covers more than a /16 (a /32 for IPv6) or lasts over 400 days, or a real request in the replay scores higher. |
| Hidden text | The change adds invisible or direction-changing characters. |
| Sensitive | The change touches what runs, ships, or checks pull requests: workflows, the guard, packaging files, and `.gitattributes`. |
| Broken | A pack doesn't load, a JavaScript copy differs from the Python one, or a rule example now fails. |

The replay builds its requests from the packs on `main` and decides them with both versions, so an entry that's
removed shows up as the attack it no longer stops. A finding asks a maintainer to read that part. When they agree with
it, they add the `guard-accepted` label, which runs the check again and passes it. A later push needs the label again.

To see the report before you open the pull request, run it on your branch:

```sh
python3 -I scripts/guard/check.py --base main --head HEAD
```

## Reporting a false alarm

Open an issue with the false alarm form. It asks for the decision's reference, the event Oluso logged for it, and the
policy and rule pack versions. Leave out request bodies, cookies, and anything else that identifies a person.

## Reporting a security issue

Report it privately through the repository's security advisory form, not in a public issue.

## License

Oluso is released under the Apache License 2.0, and contributions are accepted under the same license.
