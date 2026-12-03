#!/usr/bin/env python3
"""Small JSONL reference/buggy pair, with an equivalent dependency-free Node adapter.

The intentional bug accepts NUL characters in JSON string values and object keys.
No source code, command, or URL found in an input is executed or opened.
"""
from __future__ import annotations

import argparse
import json
import sys


def contains_nul(value):
    """Inspect JSON iteratively, including object keys, without altering strings."""
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if "\x00" in item:
                return True
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
    return False


def evaluate(value, mode="reference"):
    """Return the oracle result. The buggy variant deliberately skips validation."""
    if mode not in ("reference", "buggy"):
        raise ValueError("mode must be reference or buggy")
    return {"accepted": True if mode == "buggy" else not contains_nul(value)}


NODE_SOURCE = r'''"use strict";
// Equivalent JSONL demo oracle; requires only Node's built-in readline module.
const readline = require("node:readline");
const mode = process.argv[2] || "reference";
if (mode !== "reference" && mode !== "buggy") {
  process.stderr.write("sample_oracle: mode must be reference or buggy\n");
  process.exit(2);
}
function containsNul(value) {
  const pending = [value];
  while (pending.length) {
    const item = pending.pop();
    if (typeof item === "string") {
      if (item.includes("\u0000")) return true;
    } else if (Array.isArray(item)) {
      for (const child of item) pending.push(child);
    } else if (item !== null && typeof item === "object") {
      for (const key of Object.keys(item)) pending.push(key, item[key]);
    }
  }
  return false;
}
const lines = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let lineNumber = 0;
let stopped = false;
lines.on("line", line => {
  if (stopped) return;
  lineNumber += 1;
  try {
    const value = JSON.parse(line);
    process.stdout.write(JSON.stringify({ accepted: mode === "buggy" || !containsNul(value) }) + "\n");
  } catch (error) {
    stopped = true;
    process.stderr.write("sample_oracle: invalid JSON input on line " + lineNumber + "\n");
    process.exitCode = 2;
    lines.close();
    process.stdin.destroy();
  }
});
'''


def _reject_constant(value):
    raise ValueError("not a JSON number: " + value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", nargs="?", default="reference",
                        choices=("reference", "buggy", "node-source"),
                        help="JSONL oracle variant, or print the Node adapter source")
    args = parser.parse_args(argv)
    if args.mode == "node-source":
        sys.stdout.write(NODE_SOURCE)
        return 0
    for line_number, line in enumerate(sys.stdin, 1):
        try:
            value = json.loads(line, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            print(f"sample_oracle: invalid JSON input on line {line_number}", file=sys.stderr)
            return 2
        print(json.dumps(evaluate(value, args.mode), ensure_ascii=True,
                         separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
