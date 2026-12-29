#!/usr/bin/env python3
"""CLI entry point: extract PUSCH frequency offsets into outputs/pusch.csv."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from pusch_parser import DEFAULT_INPUT_DIR, DEFAULT_OUTPUT_CSV, parse_logs_to_csv


def main() -> None:
    total = parse_logs_to_csv(DEFAULT_INPUT_DIR, DEFAULT_OUTPUT_CSV)
    print(f"Wrote {total} records to {DEFAULT_OUTPUT_CSV}")


if __name__ == "__main__":
    main()
