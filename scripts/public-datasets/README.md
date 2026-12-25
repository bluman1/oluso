# Replaying a public dataset

These scripts replay CSE-CIC-IDS2018 through Oluso, and its earlier sibling CIC-IDS2017 (at the end). The
results are in [Effectiveness](../../docs/effectiveness.md#a-public-lab-dataset). CSE-CIC-IDS2018 records a lab
network in AWS in February 2018, with full packet captures, attacks on a web server running DVWA, and scripted users
browsing the web. It is on the [AWS Open Data Registry](https://registry.opendata.aws/cse-cic-ids2018/) and needs
no account.

Run everything from this folder. The captures are untrusted data: run the extractor with `python3 -I` and keep its
output in a folder of its own.

## 1. Pull the HTTP requests out of the captures

`pcap_http.py` reads one capture from inside a day's `pcap.zip` with ranged reads, so only that capture's bytes
move. It reassembles each TCP connection, matches every plain-HTTP response to its request, and writes Caddy-style
JSON lines that `oluso.replay` reads. It also counts requests whose headers never finished, per client, which is
how slow attacks show up.

```sh
B="https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Original%20Network%20Traffic%20and%20Log%20data"
mkdir -p data
python3 -I pcap_http.py --zip "$B/Thursday-22-02-2018/pcap.zip" --member pcap/UCAP172.31.69.28 \
    --out data/thu22.jsonl.gz 2> data/thu22.stats.json
```

To list a day's captures, run `python3 -I ziplist.py "$B/<day>/pcap.zip"`. The captures used here:

| Day folder | Capture | What it holds |
|---|---|---|
| `Thursday-22-02-2018` | `pcap/UCAP172.31.69.28` | Brute force, cross-site scripting, and SQL injection on the web server |
| `Friday-23-02-2018` | `pcap/UCAP172.31.69.28` | The same three attacks again |
| `Thursday-15-02-2018` | `pcap/UCAP172.31.69.25` | GoldenEye and Slowloris floods |
| `Friday-16-02-2018` | `pcap/UCAP172.31.69.25-part1.pcap`, `-part2.pcap` | SlowHTTPTest and Hulk floods |
| `Wednesday-21-02-2018` | `pcap/UCAP172.31.69.28 part 1`, `part 2` | The HOIC flood, in part 2 |
| `Thursday-22-02-2018` | the 30 listed in `browsing-sample-22-feb.txt` | Scripted users browsing the web |

The flood captures are large: the 21 February one is 20 GB unpacked, and the 16 February one holds 1.8 million
requests. The extractor streams them in constant memory, but each takes several minutes.

## 2. Make a rule pack for 2018

```sh
python3 make_rulepack.py rulepack-2018.json
```

This is the default rule pack with its stale-browser cutoffs moved back to what was current in February 2018.

## 3. Score them

```sh
export PYTHONPATH=../..:.
python3 score_web.py --labels labels-cse-cic-ids2018-web.json --setup adopter --rulepack rulepack-2018.json \
    data/thu22.jsonl.gz data/fri23.jsonl.gz
python3 score_floods.py labels-cse-cic-ids2018-floods.json rulepack-2018.json hulk.json data/fri16-*.jsonl.gz
python3 score_browsing.py rulepack-2018.json browsing.json data/browsing/*.jsonl.gz
```

`score_web.py` takes `--setup untouched`, `adopter`, or `outcomes`, each a version of the basic template:

| Setup | What changes |
|---|---|
| `untouched` | Nothing. The template knows nothing about the app. |
| `adopter` | The two edits the template asks for: the sign-in route's path and the session cookie. |
| `outcomes` | `adopter`, plus failed sign-ins reported to Oluso. DVWA answers a failed sign-in with a redirect back to the form, so the script turns that redirect into the 401 an adopter would report. |

`score_floods.py` streams its input, so it handles the million-request captures in constant memory. It uses the
untouched template unless `--setup` names another. The results page scores one day at a time.

`score_browsing.py` gives each site the browsing reaches its own engine and store, as if every one of them ran the
untouched template, and reports browsers apart from other clients.

To add the `datacenter` signal, pass `--asn-table ip2asn-combined.tsv.gz` to `score_web.py` or `score_floods.py`.
The lab ran in AWS, so every attacker address is on a hosting network, which makes the attacks easier to catch than
attacks from home networks would be.

## The labels

Each attack is labeled by its attacker addresses and time window, as the dataset's authors published them. The lab
clock is four hours behind UTC, which the request bursts confirm. The labels file in UTC is what the scripts read.
One address on the New Brunswick education network, where the dataset's authors work, browsed the web server
between attacks. It is labeled good.

## CIC-IDS2017

The same lab published an earlier dataset, recorded in July 2017 on a smaller lab network. On Thursday 6 July an
attacker outside the network ran brute force, cross-site scripting, and SQL injection against DVWA at `/dv/`, and
later that day a machine inside the network was infected and ran a web scan of its neighbors. The same capture holds
the lab's ordinary browsing.

The download site asks for a short registration form on the
[dataset page](https://www.unb.ca/cic/datasets/ids-2017.html). After you send it, the site sets a cookie named
`Token`. Copy it from your browser and pass it to the extractor through an environment variable, so it never lands
in a file:

```sh
read -rs C17 && export C17   # paste Token=<the cookie's value>, then press Enter
U="https://cicresearch.ca/CICDataset/CIC-IDS-2017/download.php?file=CIC-IDS-2017%2FPCAPs%2FThursday-WorkingHours.pcap"
mkdir -p data/2017
python3 -I pcap_http.py --url "$U" --cookie-env C17 --out data/2017/thu.jsonl.gz 2> data/2017/thu.stats.json
```

The capture is 8.3 GB and streams through in constant memory. The extractor writes the MD5 of what it read into
`thu.stats.json`. Compare it with the one the site publishes next to the capture, `Thursday-WorkingHours.md5`.

Make the rule pack for July 2017, then score. The attack labels are in `labels-cic-ids2017-thursday.json`. The
victim answers on two addresses, so `--only-hosts` keeps the web scores to it. The browsing score leaves out the
victim, the outside attacker, and the two infected machines.

```sh
python3 make_rulepack.py rulepack-2017.json 2017
export PYTHONPATH=../..:.
V=205.174.165.68,192.168.10.50
S='{"sign_in": "/dv/login.php", "session_keys": ["PHPSESSID"], "failure_location": "login.php"}'
python3 score_web.py --labels labels-cic-ids2017-thursday.json --setup adopter --rulepack rulepack-2017.json \
    --site "$S" --only-hosts "$V" data/2017/thu.jsonl.gz
python3 score_browsing.py rulepack-2017.json browsing-2017.json data/2017/thu.jsonl.gz --skip-hosts "$V" \
    --skip-ips 172.16.0.1,192.168.10.8,192.168.10.25
```

## Citation

Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset
and Intrusion Traffic Characterization," 4th International Conference on Information Systems Security and Privacy
(ICISSP), 2018.
