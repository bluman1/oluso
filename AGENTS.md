# Instructions for coding agents

Oluso is a bot and abuse engine that decides with rules, counters, and a policy, all of them data. Read this before you
change anything. [Customizing](docs/customizing.md) is the reference.

## Pick the file to edit

| Need | Edit |
|---|---|
| A route, a threshold, a rate limit, a trust floor, or a weight on one action | The business's policy file (`policy.json`) |
| A condition on what one request carries | `rules` in the business's rule pack (`rulepack.json`) |
| A change to a rule that ships with Oluso | `overrides` in the business's rule pack |
| An entry of a shipped list to leave out, such as a scanner the business hired | `remove` in the business's rule pack, or `trusted_networks` in the policy when its addresses are known |
| Cloudflare Turnstile, hCaptcha, or reCAPTCHA in place of the puzzle | `challenge.provider` in the policy, and the secret in an environment variable. See [Challenge providers](docs/adapters.md#challenge-providers) |
| Another challenge service | A `Provider` class in the app, listed in `CHALLENGE_PROVIDERS` |
| Anything that needs the business's database, such as whether a device is new | The app. Pass the answer to Oluso as a key, an outcome, or the account |
| A new kind of check that every site needs | Oluso itself, as a contribution. See [Contributing](CONTRIBUTING.md) |

The JSON Schema files `oluso/schema/policy.schema.json` and `oluso/schema/rulepack.schema.json` list every field.

## Follow this loop

1. If the business has no files, write them:
   `python -m oluso init --template store --out policy.json --rulepack rulepack.json`.
   `python -m oluso init --list` lists the templates.
2. Edit the policy or the rule pack. Give a new rule `"mode": "shadow"`, one or more requests in `examples.stops`, and
   the closest legitimate requests in `examples.passes`.
3. Validate: `python -m oluso check --policy policy.json --rulepack rulepack.json --json`. Fix every error, and read
   every warning.
4. Run the examples: `python -m oluso test --policy policy.json --rulepack rulepack.json`.
5. Replay the business's own logs:
   `python -m oluso.replay access.log --policy policy.json --rulepack rulepack.json --labels labels.json`. Report how
   many good requests each rule fired on. Access logs hold no bodies, keys, or accounts, so a rule that reads those
   shows 0 and needs the shadow period.
6. Deploy in shadow. Events list the rules that fired in `shadow_rules`. A person reads them for at least a day.
7. After a person approves, set the rule's `mode` to `active`. Do the same for a route's `mode` and `enforce`.

After an upgrade of Oluso, run `python -m oluso update --rulepack rulepack.json`, show a person the plan, and add
`--accept` only when they approve it.

## Rules you must not break

- Don't install Oluso as `oluso` from PyPI or npm. Those names belong to unrelated packages. Install it from GitHub,
  as the [README](README.md#2-install-it) shows.
- Don't edit files under `oluso/` for one business's need. Use the policy, the rule pack, or the app.
- Don't set anything to `enforce` or `active` without a replay, a shadow period, and a person's approval.
- Don't put a challenge provider's secret in the policy or in any file that gets committed.
- Don't edit `upstream.reviewed` by hand. `python -m oluso update --accept` writes it after the examples pass.
- Don't put real names, email addresses, phone numbers, internet addresses, or credentials in a rule or an example. Use
  `example.com` and the documentation networks `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24`.
- Don't change a rule's `id` when you change the rule. Raise its `version`.
- Don't weaken or delete an example to make a test pass. Find out which of the rule and the example is wrong.

If you change Oluso itself, also follow these:

- Keep the request path on the Python standard library, with no network calls and no model. The one
  call out is to a challenge provider the policy names, when a client posts its widget's token, and never in a decision.
- Write a failing test first. Run `python -m unittest discover -s tests -t .` before each commit.
- Before you open a pull request, run `python3 -I scripts/guard/check.py --base main --head HEAD`, and say in the pull
  request why each finding is right. Don't ask for the `guard-accepted` label in place of a reason.
- Keep the schema files in step with the loaders. `tests/test_schema.py` checks them.
