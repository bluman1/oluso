"""Two commands that read Oluso's event lines, off the request path.

alert says how many requests Oluso flagged in a window and exits 3 when the blocks reach a level, so a scheduled job
can tell someone while a policy is still in shadow mode. blocklist turns the networks Oluso blocked most into a list
an edge firewall loads, so a sender that keeps trying is stopped before it reaches the app.

    python -m oluso alert app.log [--since 15m] [--min 100]
    docker logs --since 15m web 2>&1 | python -m oluso alert - --min 100 || send-the-alert
    python -m oluso blocklist app.log [--min-blocks 50] [--format plain|cloudflare|nginx|ipset]
"""
from __future__ import annotations

import ipaddress
import re
import sys
import time
from collections import Counter, defaultdict
from typing import IO, List, Optional

from .dashboard import gather
from .request import network_key

ALERT = 3
FLAGGED = ("block", "hold", "challenge")
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
FORMATS = ("plain", "cloudflare", "nginx", "ipset")


def seconds(text: Optional[str]) -> Optional[float]:
    """15m, 2h, 1d, 90s, or a number of seconds, as seconds."""
    if text is None:
        return None
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*", text)
    if not match or float(match.group(1)) <= 0:
        raise ValueError(f"--since {text}: give a time such as 90s, 15m, 2h, or 1d")
    return float(match.group(1)) * UNITS[match.group(2) or "s"]


def _events(args, stdin: Optional[IO[bytes]]) -> List[dict]:
    apps = gather(args.logs, [], [], stdin if stdin is not None else sys.stdin.buffer)
    window = seconds(args.since)
    start = time.time() - window if window else None
    found = []
    for app in apps:
        for item in app["log"]["events"]:
            ts = item.get("ts")
            if item.get("verdict") not in FLAGGED or isinstance(ts, bool) or not isinstance(ts, (int, float)):
                continue
            if start is None or ts >= start:
                found.append(item)
    return found


def _text(value, n: int = 120) -> str:
    return value[:n] if isinstance(value, str) else "?"


def _logs(parser) -> None:
    parser.add_argument("logs", nargs="+", metavar="LOG", help="a log with Oluso's event lines, or - for standard input")
    parser.add_argument("--since", help="only events this recent: 90s, 15m, 2h, or 1d; the whole log when left out")


def add_alert_options(parser) -> None:
    _logs(parser)
    parser.add_argument("--min", type=int, default=100,
                        help="blocks that raise the alert (exit status 3); 100 by default")
    parser.add_argument("--top", type=int, default=5, help="how many networks, hosts, and reasons to list")


def alert_command(args, stdin: Optional[IO[bytes]] = None) -> int:
    found = _events(args, stdin)
    verdicts = Counter(item["verdict"] for item in found)
    blocks = [item for item in found if item["verdict"] == "block"]
    enforced = sum(1 for item in blocks if item.get("enforced") is True)
    window = f" in the last {args.since}" if args.since else ""
    print(f"Oluso flagged {len(found):,} requests{window}: {len(blocks):,} would be blocked or were blocked "
          f"({enforced:,} enforced), {verdicts['hold']:,} held, {verdicts['challenge']:,} challenged.")
    if found:
        networks = Counter(network_key(_text(item.get("ip"))) for item in found)
        reasons = Counter(signal for item in found for signal in item.get("signals") or [] if isinstance(signal, str))
        hosts = Counter(_text(item.get("host")) for item in found)
        print("Networks: " + ", ".join(f"{net}: {n:,}" for net, n in networks.most_common(args.top)))
        print("Hosts: " + ", ".join(f"{host}: {n:,}" for host, n in hosts.most_common(args.top)))
        print("Reasons: " + ", ".join(f"{reason} {n:,}" for reason, n in reasons.most_common(args.top)))
    if len(blocks) >= args.min:
        print(f"Alert: {len(blocks):,} blocks reach the alert level of {args.min:,}.")
        return ALERT
    print(f"That is below the alert level of {args.min:,} blocks.")
    return 0


def add_blocklist_options(parser) -> None:
    _logs(parser)
    parser.add_argument("--min-blocks", type=int, default=50,
                        help="list a network Oluso blocked at least this many times; 50 by default")
    parser.add_argument("--format", choices=FORMATS, default="plain",
                        help="plain (one per line), cloudflare (a rule expression), nginx (deny lines), or ipset")
    parser.add_argument("--set-name", default="oluso-block",
                        help="the ipset set; IPv6 networks go to the same name with -v6")
    parser.add_argument("--limit", type=int, default=500, help="the most networks to list, busiest first")


# Addresses no client on the internet has. One in a block means the app reads the address of its proxy or a
# private network, and listing it would block everyone behind that proxy.
NOT_PUBLIC = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "::ffff:0:0/96", "fc00::/7", "fe80::/10", "ff00::/8"))


def _public(ip: str) -> bool:
    """Checked on the address, not its /64: ::1 sits in ::/64."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    return not any(addr.version == net.version and addr in net for net in NOT_PUBLIC)


def blocklist_command(args, stdin: Optional[IO[bytes]] = None) -> int:
    counts = Counter()
    private = set()
    for item in _events(args, stdin):
        if item["verdict"] != "block" or not isinstance(item.get("ip"), str):
            continue
        net = network_key(item["ip"])
        if _public(item["ip"]):
            counts[net] += 1
        else:
            private.add(net)
    listed = sorted((net for net, n in counts.items() if n >= args.min_blocks), key=lambda net: (-counts[net], net))
    left_out = listed[args.limit:]
    listed = sorted(listed[:args.limit], key=_order)
    if private:
        print(f"skipped {len(private):,} addresses that aren't public, such as {sorted(private)[0]}. If that is a "
              "proxy, the app isn't reading the client address from the right header.", file=sys.stderr)
    if not listed:
        print(f"no network was blocked {args.min_blocks:,} times", file=sys.stderr)
        return 0
    print(f"{len(listed):,} networks blocked at least {args.min_blocks:,} times"
          + (f"; left out {len(left_out):,} past --limit" if left_out else ""), file=sys.stderr)
    if args.format == "cloudflare":
        print("(ip.src in {" + " ".join(listed) + "})")
    else:
        for net in listed:
            if args.format == "nginx":
                print(f"deny {net};")
            elif args.format == "ipset":
                v6 = ipaddress.ip_network(net, strict=False).version == 6
                print(f"add {args.set_name}{'-v6' if v6 else ''} {net}")
            else:
                print(net)
    return 0


def _order(net: str):
    """IPv6 before IPv4, then by address, so the same blocks always come out in the same order."""
    parsed = ipaddress.ip_network(net, strict=False)
    return (-parsed.version, parsed.network_address.packed)
