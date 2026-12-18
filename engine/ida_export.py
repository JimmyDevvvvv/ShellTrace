"""Write IDA annotations (comments/colours/names) from an analysed trace.

    python3 -m engine.ida_export web/trace.json -o notes.json
Then run ida_bridge/import_to_ida.py inside IDA and pick notes.json.
"""
import argparse
import json

from .analysis.ida import annotations


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("trace")
    ap.add_argument("-o", "--out", default="ida_annotations.json")
    a = ap.parse_args(argv)
    from .run import read_trace
    notes = annotations(read_trace(a.trace))
    with open(a.out, "w") as f:
        json.dump(notes, f, indent=1)
    print("%d comments, %d colours, %d names -> %s" % (len(notes["comments"]), len(notes["colors"]),
                                                       len(notes["names"]), a.out))
    return notes


if __name__ == "__main__":
    main()
