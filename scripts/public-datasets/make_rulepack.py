"""Write the default rule pack with its browser cutoffs moved back to when a capture was made.

    python3 make_rulepack.py rulepack-2018.json            # February 2018: Chrome 64 and Firefox 58 current
    python3 make_rulepack.py rulepack-2017.json 2017       # July 2017: Chrome 59 and Firefox 54 current

The cutoffs sit six versions behind the browsers that were current when the capture was made. The shipped pack sets
its own fixed cutoffs for today's browsers, so without this every browser in an old capture looks years out of date.
"""
import json
import os
import sys

ERAS = {
    "2018": ("feb-2018", "February 2018", 64, 58),
    "2017": ("jul-2017", "July 2017", 59, 54),
}

here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "..", "..", "oluso", "rulepacks", "default.json"), encoding="utf-8") as fh:
    pack = json.load(fh)
era = sys.argv[2] if len(sys.argv) > 2 else "2018"
tag, when, chrome, firefox = ERAS[era]
pack["name"] = f"oluso-default-as-of-{tag}"
pack["version"] += f"-{era}"
pack["description"] = (f"The default pack with browser cutoffs moved back to {when} (Chrome {chrome} and Firefox "
                       f"{firefox} current), for replaying {era} captures.")
pack["min_browser_versions"] = {"chrome": chrome - 6, "firefox": firefox - 6}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(pack, fh, indent=1)
    fh.write("\n")
