# Server sign-in logs

Oluso also reads the log that sshd writes on a Linux server. Each sign-in becomes a request to a path under `/ssh/`,
judged by the same engine, policy language, and counters as web traffic, and written out as the same event lines. So
the [alert and blocklist commands](alerts-and-blocklists.md), the `ALERTS` hooks, [the dashboard](dashboard.md), and
the replay all work on SSH sign-ins unchanged.

Oluso reads the log after sshd has written it. It holds no connection, so the try that trips a limit has already
reached sshd. The firewall stops the next one, from a list the `blocklist` command writes.

## Set it up

1. Write the policy. It starts in shadow mode:

   ```sh
   python -m oluso init --template ssh --out ssh-policy.json
   ```

2. Put the networks you sign in from in `trusted_networks`, so a run of typos can't lock you out:

   ```json
   "trusted_networks": ["198.51.100.0/24"]
   ```

3. Read the log, and look at what Oluso would stop:

   ```sh
   sudo python -m oluso ssh /var/log/auth.log* --policy ssh-policy.json > ssh-events.log
   ```

   Ubuntu and Debian write `/var/log/auth.log`; Red Hat, Fedora, and Amazon Linux write `/var/log/secure`. The command
   reads rotated logs too, `.gz` included, oldest first, whatever order you name them in. A server that keeps its log
   only in the journal pipes it in:

   ```sh
   journalctl -u ssh -o json --since "7 days ago" | python -m oluso ssh - --policy ssh-policy.json
   ```

   The unit is `ssh` on Ubuntu and Debian, and `sshd` on most other systems. The summary on standard error counts
   the failed tries, accepted sign-ins, probes, and connections that left, and how many addresses Oluso flagged.

4. Keep it running with `--follow`. It reads the log, then each line sshd adds, and carries on across rotations:

   ```ini
   # /etc/systemd/system/oluso-ssh.service
   [Unit]
   Description=Oluso SSH sign-in watch
   After=ssh.service

   [Service]
   ExecStart=/bin/sh -c 'exec python3 -m oluso ssh /var/log/auth.log --follow --policy /etc/oluso/ssh-policy.json --hooks /etc/oluso/alerts.json >> /var/log/oluso-ssh.log'
   Restart=always

   [Install]
   WantedBy=multi-user.target
   ```

   `--hooks` sends alerts as Oluso flags sign-ins, in the same format as the app's own: see [Alerts from the
   app](alerts-and-blocklists.md#alerts-from-the-app). Without it, `alert` reads the event log on a schedule.

5. After a day in shadow mode, with a person's approval, block at the firewall. Create the sets once, with a timeout,
   so each entry lapses on its own:

   ```sh
   ipset create oluso-ssh hash:net timeout 86400 -exist
   ipset create oluso-ssh-v6 hash:net family inet6 timeout 86400 -exist
   iptables -I INPUT -p tcp --dport 22 -m set --match-set oluso-ssh src -j DROP
   ip6tables -I INPUT -p tcp --dport 22 -m set --match-set oluso-ssh-v6 src -j DROP
   ```

   Then refresh them every minute or so from the event log:

   ```sh
   python -m oluso blocklist /var/log/oluso-ssh.log --since 1d --min-blocks 1 --format ipset --set-name oluso-ssh \
     | ipset -exist restore
   ```

   On a cloud server, a network rule at the provider works as well, from the `plain` format.

## What it reads

Each connection is one event, or one per password it tried, of four kinds:

| Kind | Path | What sshd wrote |
|---|---|---|
| attempt | `/ssh/attempt` | A failed sign-in: `Invalid user`, `Failed password`, or a connection that closed while it was signing in. |
| accepted | `/ssh/accepted` | `Accepted publickey`, `Accepted password`, and the other methods. |
| probe | `/ssh/probe` | Something that isn't an SSH client, such as a web request sent to the SSH port, or a connection that broke the protocol. |
| left | `/ssh/left` | A connection that closed before it tried to sign in, including a client that couldn't agree on algorithms with the server. Port scanners do this, and so does `ssh-keyscan`. |

The username goes in the key `user`, so limits can count it, and event lines hold only its salted hash. A try for a
user the server doesn't have reports the outcome `unknown_user`.

A client chooses its username, and sshd writes it before the address. A username such as
`x from 198.51.100.7 port 22` can't move a try to another address: the reader takes the address and port that sshd
put last in the line. A certificate's ID is also the client's text, and sshd writes it after the address, so a line
that reads with two different addresses is skipped. So is a line that names a host in place of an address, since
reverse DNS lets a client choose the name. In `journalctl -o json`, the reader takes only records that journald saw a
root process write, so another user's program that calls itself `sshd` adds nothing. A classic syslog file doesn't
record who wrote a line, so on a server where people other than its admins have accounts, read the journal.

Each connection counts once however many lines it writes. sshd writes a connection's lines from its own process, so a
client that connects again from the same port is a new connection, and so is one that comes back after the old
connection closed.

The reader takes classic syslog lines (`Dec 26 10:00:01 web1 sshd[4242]: ...`), the ISO times that newer rsyslog and
`journalctl -o short-iso` write, and `journalctl -o json`. It reads `sshd`, and the `sshd-session` and `sshd-auth`
programs that OpenSSH 9.8 and later split off. A classic syslog line has no year: `--year` gives the first line's, and
without it the reader takes the current year, or the year before for a date that would be in the future. Its times are
in the reading machine's zone, which is right on the server itself.

## The ssh template

| Limit or route | Stops | For how long |
|---|---|---|
| `ssh-unknown-user` | The next try from an address that tried a user the server doesn't have. One is let through, for a typo. | A day. |
| `ssh-guessing` | An address past five failed sign-ins in ten minutes. | An hour, and longer when it comes back. |
| `ssh-slow-guessing` | An address past ten failed sign-ins in a day, spaced out to stay under the ten minute limit. | A day. |
| `ssh-user-spray` | Tries for one user once twenty addresses have failed on it within an hour. Its accepted sign-ins go through. | While it lasts. |
| `ssh-probe` route | An address that sent something that isn't SSH. | A day. |
| `ssh-connect-and-leave` | An address past ten connections in an hour that closed before they tried. | An hour. |

Oluso never stops an accepted sign-in. One from an address it blocked is flagged, with the reason `flagged_actor`: that
sender got in, or the firewall list is out of date. Either is worth an alert.

To stop the first try for any name you don't use, list the names that sign in to the server. Every other name then
gets `key_not_listed`, which blocks on the first try:

```json
"ssh_sign_in": {"key_values": {"user": ["deploy", "ubuntu"]}, ...}
```

## Replay

The replay reads sign-in logs with `--format sshd`, and measures a policy against labeled addresses, as it does for
access logs:

```sh
python -m oluso.replay /var/log/auth.log* --format sshd --policy ssh-policy.json --labels labels.json
```

A label names addresses or networks (`ips`, `cidrs`) and a time range, as in [the example labels
file](../examples/labels.example.json). With password sign-in turned off, an address with an accepted sign-in holds a key,
which makes it a good label for your own traffic.

[Effectiveness](effectiveness.md#ssh-sign-in-logs) has the template's results on two production servers next to
Fail2ban and CrowdSec, and [scripts/ssh-compare](../scripts/ssh-compare/README.md) runs the same comparison on your
own log.
