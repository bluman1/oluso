"""Writes challenge-vectors.json from Oluso's own challenge code. Run it from the repository's root:

    python clients/mobile/fixtures/generate.py
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.getcwd())

from oluso.challenge import ALGORITHM, leading_zero_bits, solve  # noqa: E402

TOKENS = [("v1.abcdef0123456789.1800000000.%d.0011223344556677.0123456789abcdef0123456789abcdef", (1, 8, 10, 12, 14)),
          ("v1.00ff00ff00ff00ff.1800000300.%d.8899aabbccddeeff.fedcba9876543210fedcba9876543210", (8, 13, 16))]


def main():
    solutions = []
    for template, difficulties in TOKENS:
        for difficulty in difficulties:
            token = template % difficulty
            answer = solve(token, difficulty)
            digest = hashlib.sha256(f"{token}:{answer}".encode()).digest()
            solutions.append({"token": token, "difficulty": difficulty, "answer": answer, "sha256": digest.hex(),
                              "bits": leading_zero_bits(digest)})
    digests = ["ff" * 32, "80" + "00" * 31, "7f" + "ff" * 31, "01" + "ff" * 31, "00ff" + "00" * 30,
               "0001" + "ff" * 30, "000000" + "1f" * 29, "00" * 31 + "01", "00" * 32]
    data = {"algorithm": ALGORITHM, "solutions": solutions,
            "leading_zero_bits": [{"digest": d, "bits": leading_zero_bits(bytes.fromhex(d))} for d in digests]}
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "challenge-vectors.json")
    with open(path, "w") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


if __name__ == "__main__":
    main()
