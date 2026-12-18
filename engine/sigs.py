"""Shared signature library (JSON rules in signatures/).

    python3 -m engine.sigs list
    python3 -m engine.sigs export my_rules.json     # share yours
    python3 -m engine.sigs import their_rules.json  # add someone else's (duplicates skipped)
"""
import sys

from .analysis.signatures import _cli

if __name__ == "__main__":
    _cli(sys.argv[1:] or ["list"])
