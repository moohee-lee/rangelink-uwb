#!/usr/bin/env python3
"""Summarize integration-only RL timing logs without treating a commit as an event.

New logs separate boards and transport generations. Legacy logs need one
board/phone at a time. Batch timestamps represent the oldest member, not a phone
sample interval. Hello shift estimates age, not one-way network latency or RF loss.
"""
from __future__ import annotations
import argparse
import json
import math
import re
from pathlib import Path

PATTERN = re.compile(r"RL timing sample=(\d+) receive=(\d+) start=(\d+) end=(\d+) ok=(true|false)([^\r\n]*)")


def percentiles(values: list[int]) -> dict:
    """Nearest-rank percentiles; an empty series has no latency estimate."""
    ordered = sorted(values)
    return {f"p{p}": ordered[math.ceil(len(ordered) * p / 100) - 1] if ordered else None
            for p in (50, 95, 99)}


def analyze(text: str) -> dict:
    intervals = []
    previous = {}
    groups = {}
    for match in PATTERN.finditer(text):
        measured, received, started, ended = map(int, match.groups()[:4])
        fields = dict(re.findall(r"\b(n|board|generation)=([^\s]+)", match[6]))
        board, generation = fields.get("board"), fields.get("generation")
        group = (board, generation)
        count = int(fields["n"]) if fields.get("n", "").isdigit() else 0
        item = {
            "board_id": board,
            "transport_generation": generation,
            "batch_items": count,
            "sample_epoch_ms": measured,
            "arrival_age_estimate_ms": received - measured,
            "actor_queue_ms": started - received,
            "actor_work_ms": ended - started,
            "age_after_actor_estimate_ms": ended - measured,
            "commit_returned_true": match[5] == "true",
        }
        prior = previous.get(group)
        if prior is not None:
            gap = measured - prior[0]
            if gap > 0 and received >= prior[1] and count == 0 and prior[2] == 0:
                item["sample_gap_ms"] = gap
                item["receive_gap_ms"] = received - prior[1]
        intervals.append(item)
        groups.setdefault(group, []).append(item)
        previous[group] = (measured, received, count)
    return {
        "frames": len(intervals),
        "sample_gaps_over_5s": sum(row.get("sample_gap_ms", 0) > 5000 for row in intervals),
        "arrived_older_than_raw_sample_budget": sum(row["arrival_age_estimate_ms"] > 1000 for row in intervals),
        "actor_work_over_raw_sample_budget": sum(row["actor_work_ms"] > 1000 for row in intervals),
        "maximum_actor_work_ms": max((row["actor_work_ms"] for row in intervals), default=None),
        "maximum_actor_queue_ms": max((row["actor_queue_ms"] for row in intervals), default=None),
        "groups": [{
            "board_id": board,
            "transport_generation": generation,
            "frames": len(rows),
            "telemetry_items": sum(row["batch_items"] or 1 for row in rows),
            "actor_work_ms": percentiles([row["actor_work_ms"] for row in rows]),
            "actor_queue_ms": percentiles([row["actor_queue_ms"] for row in rows]),
        } for (board, generation), rows in groups.items()],
        "limitations": [
            "commit_returned_true includes a safely discarded stale sample; it does not prove publication",
            "sample gaps include RF, Android reporting, BLE, and board coalescing; correlate their logs before assigning cause",
            "Hello shift estimates age; it is not a one-way network-delay measurement",
            "legacy logs without board/generation require one board and phone without reconnects",
            "batch age is the oldest member; batch sample gaps are omitted because membership may change",
            "percentiles use nearest rank; these driver timings do not measure app history or Routine latency",
        ],
        "intervals": intervals,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    print(json.dumps(analyze(args.log.read_text(errors="replace")), indent=2))


if __name__ == "__main__":
    main()
