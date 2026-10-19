"""Run PhishGuard over a labelled set of URLs and report how well it does.

Usage: python evaluation/evaluate.py [path/to/urls.csv]
"""
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detector import analyse_phishing, normalise_url, parse_url  # noqa: E402

DEFAULT_DATASET = Path(__file__).with_name("urls.csv")


def evaluate(path):
    true_pos = false_pos = true_neg = false_neg = 0
    missed, false_alarms = [], []

    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            url, is_phishing = row["url"], row["label"] == "phishing"
            flags = analyse_phishing(parse_url(normalise_url(url)))
            flagged = bool(flags)

            if flagged and is_phishing:
                true_pos += 1
            elif flagged:
                false_pos += 1
                false_alarms.append((url, [f["title"] for f in flags]))
            elif is_phishing:
                false_neg += 1
                missed.append(url)
            else:
                true_neg += 1

    phishing, legitimate = true_pos + false_neg, true_neg + false_pos
    print(f"Phishing URLs flagged:      {true_pos}/{phishing} ({true_pos / phishing:.0%})")
    print(f"Legitimate URLs flagged:    {false_pos}/{legitimate} ({false_pos / legitimate:.0%})")

    if false_alarms:
        print("\nFalse positives:")
        for url, titles in false_alarms:
            print(f"  {url}  <- {', '.join(titles)}")
    if missed:
        print("\nMissed phishing URLs:")
        for url in missed:
            print(f"  {url}")


if __name__ == "__main__":
    evaluate(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_DATASET)
