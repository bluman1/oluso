# Updating

Oluso changes in four layers, from the most frequent to the least.

| Layer | What changes | How often | Who changes it |
|---|---|---|---|
| Rule pack | What attacks look like: scanner paths, the user agents and headers of attack tools (`tool_headers`), injection test strings for the body (`injection_markers`) and for headers (`header_markers`), callback domains, internal host names, disposable inbox domains, hosting ASNs, Tor exits, blocked networks, the oldest current browser version, and the networks of verified crawlers. | Weekly, or within the hour during an attack | Whoever maintains the pack, plus scheduled feeds |
| Custom rules | Named conditions on what a request carries: a business's own, and shared ones in `oluso:community`. | When the business finds a new pattern, and with each release | The business's engineers or their coding agent, and contributors |
| Policy | What one business protects: routes, actions, thresholds, limits, trust requirements, machine callers, trusted networks, decoys. | When the business changes, or when replay shows a better setting | The business's engineers |
| Engine | New kinds of checks or limits. | A release, with semantic versioning | Oluso's maintainers |

Most updates are data. A new scanner, a new campaign user agent, or a new attacker network is one line in the
rule pack. Code changes only when a new kind of evidence appears, such as a new header to compare.

Keep `header_markers` to strings no real client puts in a header, such as `${jndi:`. Every header value is
searched for them, including the user agent and the referer, so a common word there would flag real users.

An entry in `bad_user_agent_markers` or `scanner_user_agent_markers` matches anywhere in a user agent, so a short name
also matches the longer names that contain it: `fimap` is inside "WiFiMap". Add the character that follows the name,
such as `wfuzz/`, or put the whole user agent in `bad_user_agents`. An attack tool goes in the first list. A scanner
that names itself openly, for research or for a site's owner, goes in the second, which weighs less.

## Shared rules wait for a review

A new version of Oluso can add, change, or remove rules in `oluso:community`. Your rule pack's `upstream` section
records the ones you reviewed: each rule's fingerprint (a hash of its conditions), weight, mode, `replaces`, and
`origin`.

- A new rule runs in shadow until you review it.
- So does a rule whose conditions, `replaces`, or `origin` changed. Until then, a rule it newly replaces keeps running,
  and the changed rule counts for nothing.
- A rule whose weight or mode changed keeps the ones you reviewed.
- A review recorded without `replaces` and `origin` counts as changed, so you review the rule once more.
- A shared rule that is the same as one of yours doesn't run. Yours does.

After an upgrade, run `python -m oluso update --rulepack rulepack.json` to see the plan, and again with `--accept` to
record the review. `--accept` runs the rules' examples, and a replay when you give it logs, and writes nothing if either
comes out worse. A pack with no `upstream` section runs every shared rule as shipped.
[Customizing](customizing.md#shared-rules-and-updates) has the details.

The other lists in the default pack aren't held for a review. They go through the gate below.

## The release gate

Every change, whatever its layer, passes the same steps before it can block anyone.

1. Validate it: `python -m oluso check --policy policy.json --rulepack rulepack.json`. A file that fails here
   would also be refused by the running engine, which keeps its current version. If the pack has custom rules, also
   run `python -m oluso test --policy policy.json --rulepack rulepack.json`.
2. Replay it against the labeled history: every past incident window as an attack label, and the known good
   traffic as good labels. Compare the report with the last release. A catch rate that drops or a false positive
   that appears stops the release. Past incidents become regression tests this way.
3. Replay it with `--disguise one-config` and `--disguise per-address`, so a change that only helps against
   careless attackers shows up as one.
4. Ship it in shadow mode: set the route's or the policy's `mode` to `shadow`, and watch the events for a day. For one
   custom rule, set the rule's own `mode` to `shadow`, and the rest keeps enforcing.
5. Switch to `enforce`, or the rule to `active`.

Steps 1 to 3 run in seconds to minutes and fit in CI. A pull request to Oluso's own packs also passes the [guard
check](../CONTRIBUTING.md#the-guard-check), which replays the change against sample browser requests and known attacks
before anyone reviews it. During an active attack you can shorten step 4 for a rule pack entry that matches only the
attacker (a campaign's exact user agent or a network block), because replay already shows what it touches.

## Loading a new version

The running engine checks the policy and rule pack files every 30 seconds (`CHECK_EVERY` in the adapters,
`check_every` in `build_engine`). A changed file that validates replaces the running version for the next
request. A changed file that fails validation is logged and skipped. Every decision records the policy version
and the rule pack's name, version, and digest, so any block can be traced to the exact data that made it.

When you upgrade Oluso itself, upgrade every worker on one store together, and every site that shares it. Old and new
engines can run side by side for the length of a rolling deploy: they read each other's counters, passes, and strikes,
so the next flag on an address is as long as it would have been. But a newer engine can keep a flag under a name an
older one doesn't look for. Until the old workers are upgraded, they let through some requests that the new ones
challenge.

To roll back, put the previous file back, whether you edited it or `python -m oluso update --accept` did. The digest
of a rule pack depends only on its content, so the rolled back version reports the same digest it had before.

## Feeds

Some rule pack entries go stale on their own and suit a scheduled job that rebuilds the pack and sends it
through the gate:

- Tor exit addresses, from the Tor Project's published exit list.
- Disposable inbox domains, from a maintained public list, merged with the domains your own sign-ups reveal.
- The oldest current browser version, from the browsers' release schedules. Raise it about once a month.
- Hosting ASNs, from a public ASN database.
- Crawler networks, from the lists Google, Bing, Apple, OpenAI, and DuckDuckGo publish:
  `python3 scripts/update_crawlers.py` rewrites `oluso/rulepacks/crawlers.json`. A list that fails to download
  or check keeps its current entry, and the script exits with status 1 to say so. A crawler from a range newer
  than the file meets the browser checks and `crawler_unverified`, so refresh it at least monthly.

## Releasing Oluso

A release is a pair of tags on one commit of `main` that CI passed on. Only the maintainer can create, move, or delete
them. Pushing the first tag starts `.github/workflows/release.yml`, which runs every suite, builds the packages, and
publishes `oluso-shield` to PyPI and `oluso-shield` and `oluso-shield-browser` to npm. Both registries take the upload
through trusted publishing, so no token is stored in the repository, and each publish job waits for the maintainer to
approve it in the `pypi` or `npm` environment.

1. Raise the version in `pyproject.toml`, `oluso/__init__.py`, `clients/js/package.json`,
   `clients/browser/package.json`, and the `Version:` line of `clients/wordpress/oluso/oluso.php`. The workflow stops
   when the tag and these don't agree.
2. Change the version in the `go get` commands in `README.md` and `clients/go/README.md`.
3. Merge that, and wait for CI to pass on `main`.
4. Tag the commit twice, once for the packages and once for the Go module, which lives in a subfolder:

   ```sh
   git tag -a v0.2.0 -m "Oluso 0.2.0"
   git tag -a clients/go/v0.2.0 -m "Oluso 0.2.0"
   git push origin v0.2.0 clients/go/v0.2.0
   ```

5. Approve the `pypi` and `npm` jobs when the build job passes.
6. Write the release notes on GitHub, with the decisions that changed since the last release.

Each registry needs a trusted publisher set up once, for repository `bluman1/oluso` and workflow `release.yml`: on
PyPI, a publisher for the project `oluso-shield` with the environment `pypi`; on npm, one for each of the two packages
with the environment `npm`.

## Where a language model can help

A language model has no place in the request path: it is slow and costly per request, its answers vary, and the
text it reads (user agents, paths, bodies) is written by the attacker. It can still save time around the gate.
It can read an incident's events and draft rule pack entries or policy changes, summarize a replay report, or
group unlabeled flagged traffic for a person to label. Its drafts go through the same gate as anything a person
writes, and a person approves them.
