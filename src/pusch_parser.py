"""PUSCH frequency-offset extraction from NB-IoT base station logs.

Scans log files for the `Get Ul PDU` macRxProc.c line (PUSCH decoding result)
and classifies each UL PDU as:

  - msg3 : scheduled by `MSG3-PUSCH-RSC ALLOC SUCCESS`
  - msg5 : the first regular PUSCH allocation after a RACH MSG3
  - pusch: all other regular PUSCH allocations
"""

from __future__ import annotations

import csv
import re
from collections import defaultdict
from pathlib import Path
from typing import Iterable

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT_DIR = PROJECT_ROOT / "data" / "inputs"
DEFAULT_OUTPUT_CSV = PROJECT_ROOT / "outputs" / "pusch.csv"

FIELDNAMES = [
    "timestamp",
    "filename",
    "line_no",
    "tti",
    "rnti",
    "status",
    "crc_status",
    "packet_type",
    "freq_offset_hz",
    "timing_advance",
    "snr_db",
    "rssi_dbm",
]

UL_PDU_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\s+\w+\s+\[MAC\]\s+.*"
    r"Get Ul PDU at tti\((?P<tti>\d+)\)\s*\.\s*"
    r"RNTI\((?P<rnti>\d+)\)\s*\.\s*"
    r"Status\((?P<status>\d+)\)\s+"
    r"Signal\(snr\s+(?P<snr>-?\d+)\s*,\s*rssi\s+(?P<rssi>-?\d+)\)\s+"
    r"BITS\(\d+\)\s+mode\(\d+\)\s+numOfPdus\(\d+\)\s+i\s+\(\d+\)\s+"
    r"timingOfThisPdu\s+(?P<timing_advance>-?\d+)\s+"
    r"freqOffsetOfThisPdu\s+(?P<freq_offset>-?\d+)"
)

MSG3_ALLOC_RE = re.compile(
    r"MSG3-PUSCH-RSC ALLOC SUCCESS\(UE\s+(?P<rnti>\d+)\).*?"
    r"PUSCH\(start\s+(?P<start>\d+).*?endTti\s+(?P<end>\d+)\)"
)

PUSCH_ALLOC_RE = re.compile(
    r"PUSCH-RSC ALLOC SUCCESS\(UE\s+(?P<rnti>\d+)\).*?"
    r"PUSCH\(start\s+(?P<start>\d+).*?endTti\s+(?P<end>\d+)\)"
)


def iter_log_files(directory: Path) -> list[Path]:
    """Return log files in the input directory, sorted by name."""
    if not directory.exists():
        raise FileNotFoundError(f"Input directory not found: {directory}")
    return sorted(p for p in directory.iterdir() if p.is_file() and "log" in p.name)


def status_to_crc(status: int) -> str:
    """Map Status field to CRC status: 0 -> OK, 9 -> ERROR, others -> BAD."""
    if status == 0:
        return "OK"
    if status == 9:
        return "ERROR"
    return "BAD"


def build_packet_classifier(log_file: Path) -> dict:
    """Pre-scan a log file and return a classifier: (rnti, tti) -> packet_type.

    Rules:
      1. Any TTI inside a MSG3-PUSCH allocation range is msg3.
      2. For each RNTI, the first regular PUSCH allocation whose start TTI is
         after the last MSG3 end TTI is msg5.
      3. Everything else is a regular pusch.
    """
    msg3_ranges: dict[int, list[tuple[int, int]]] = defaultdict(list)
    pusch_allocs: dict[int, list[tuple[int, int]]] = defaultdict(list)

    with log_file.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = MSG3_ALLOC_RE.search(line)
            if m:
                rnti = int(m.group("rnti"))
                start = int(m.group("start"))
                end = int(m.group("end"))
                msg3_ranges[rnti].append((start, end))
                continue

            m = PUSCH_ALLOC_RE.search(line)
            if m:
                rnti = int(m.group("rnti"))
                start = int(m.group("start"))
                end = int(m.group("end"))
                if not any(start <= e and end >= s for s, e in msg3_ranges.get(rnti, [])):
                    pusch_allocs[rnti].append((start, end))

    classifier: dict[tuple[int, int], str] = {}

    for rnti, ranges in msg3_ranges.items():
        for start, end in ranges:
            for tti in range(start, end + 1):
                classifier[(rnti, tti)] = "msg3"

    for rnti, ranges in msg3_ranges.items():
        if not ranges:
            continue
        last_msg3_end = max(end for _, end in ranges)
        candidates = [(s, e) for s, e in pusch_allocs.get(rnti, []) if s > last_msg3_end]
        if not candidates:
            continue
        candidates.sort()
        msg5_start, msg5_end = candidates[0]
        for tti in range(msg5_start, msg5_end + 1):
            if (rnti, tti) not in classifier:
                classifier[(rnti, tti)] = "msg5"

    return classifier


def extract_records(log_file: Path, classifier: dict) -> Iterable[dict]:
    """Yield one record per PUSCH UL PDU line in a log file."""
    filename = log_file.name
    with log_file.open("r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, start=1):
            m = UL_PDU_RE.search(line)
            if not m:
                continue
            status = int(m.group("status"))
            rnti = int(m.group("rnti"))
            tti = int(m.group("tti"))
            yield {
                "timestamp": m.group("ts"),
                "filename": filename,
                "line_no": line_no,
                "tti": tti,
                "rnti": rnti,
                "status": status,
                "crc_status": status_to_crc(status),
                "packet_type": classifier.get((rnti, tti), "pusch"),
                "freq_offset_hz": int(m.group("freq_offset")),
                "timing_advance": int(m.group("timing_advance")),
                "snr_db": int(m.group("snr")),
                "rssi_dbm": int(m.group("rssi")),
            }


def parse_logs_to_csv(
    input_dir: Path = DEFAULT_INPUT_DIR,
    output_csv: Path = DEFAULT_OUTPUT_CSV,
    log_files: list[Path] | None = None,
) -> int:
    """Parse log files and write the PUSCH CSV. Returns the record count."""
    files = log_files if log_files is not None else iter_log_files(input_dir)
    if not files:
        return 0

    output_csv.parent.mkdir(parents=True, exist_ok=True)

    records = []
    for log_file in files:
        classifier = build_packet_classifier(log_file)
        records.extend(extract_records(log_file, classifier))

    # Sort by log timestamp so the CSV order matches the time-series charts.
    records.sort(key=lambda r: (r["timestamp"], r["filename"], r["line_no"]))

    with output_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(records)
    return len(records)
