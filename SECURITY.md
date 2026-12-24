# Security

To report a vulnerability in Oluso, use GitHub's private reporting: open the repository's **Security** tab and choose
**Report a vulnerability**. Don't open a public issue for it.

Include the version or commit, a request or log line that shows the problem, and what you expected Oluso to do. A way
around a check counts as a vulnerability when it lets a request through that the policy says to stop.

A commit on `main`, a release tag, or a change to CI that looks like nobody reviewed it counts as a security issue
too.

## After you report

The maintainer answers in the advisory and works on the fix there with you. The advisory is published when the release
with the fix is out, and it credits you unless you ask it not to.

## Supported versions

Fixes go into the latest release. Upgrade to it to get them.

## Sharing an attacker's behavior

To share the user agents, networks, or sequence of requests an attacker used, follow
[CONTRIBUTING.md](CONTRIBUTING.md#contributing-a-rule).
