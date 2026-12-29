"""NTN parameter extraction from UE logs.

Extracts from terminal (UE) logs:
  - configured UE position (lat/lon/height + ECEF xyz)
  - broadcast SIB31 contents (common TA, satellite position, T317, ...)
  - coarse RTT (`ntn rtt 493 kmac 0`, milliseconds)
  - precise timing advance (`6666 TA total 946025 ...`, unit: 1/1.92M second)

Outputs four CSV files under outputs/:
  ntn_position.csv, ntn_sib31.csv, ntn_rtt.csv, ntn_ta.csv
"""

from __future__ import annotations

import csv
import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POSITION_CSV = PROJECT_ROOT / "outputs" / "ntn_position.csv"
DEFAULT_SIB31_CSV = PROJECT_ROOT / "outputs" / "ntn_sib31.csv"
DEFAULT_RTT_CSV = PROJECT_ROOT / "outputs" / "ntn_rtt.csv"
DEFAULT_TA_CSV = PROJECT_ROOT / "outputs" / "ntn_ta.csv"

TA_TICK_HZ = 1_920_000  # TA total unit: 1 / 1.92M second

POSITION_FIELDS = [
    "timestamp", "latitude_deg", "longitude_deg", "height_m",
    "ecef_x_m", "ecef_y_m", "ecef_z_m", "gnss_mode", "filename", "line_no",
]
SIB31_FIELDS = [
    "timestamp", "ta_common", "pos_x", "pos_y", "pos_z",
    "extra1", "extra2", "extra3", "t317_end", "filename", "line_no",
]
RTT_FIELDS = ["timestamp", "rtt_ms", "filename", "line_no"]
TA_FIELDS = [
    "timestamp", "ta_total", "ta_total_ms", "ta_com", "ta_ue",
    "nta_com", "dis", "filename", "line_no",
]

# phy_ul_npusch.c:422 ... 6666 TA UE_GNSS 0 pos 321733.000000 1187086.000000 400000.000000 xyz -2595781.750000 4739608.000000 3376733.500000
UE_GNSS_RE = re.compile(
    r"TA UE_GNSS (?P<gnss>\d+) pos (?P<lat>-?\d+(?:\.\d+)?) (?P<lon>-?\d+(?:\.\d+)?) (?P<h>-?\d+(?:\.\d+)?) "
    r"xyz (?P<x>-?\d+(?:\.\d+)?) (?P<y>-?\d+(?:\.\d+)?) (?P<z>-?\d+(?:\.\d+)?)"
)
# phy_msg.c:1109 ... sib31 Ta 7568218 0 0, pos -17192729 27501149 -37395 -10 6 19 T317End 5221195
SIB31_RE = re.compile(
    r"sib31 Ta (?P<ta>\d+) \d+ \d+, pos (?P<x>-?\d+) (?P<y>-?\d+) (?P<z>-?\d+) "
    r"(?P<e1>-?\d+) (?P<e2>-?\d+) (?P<e3>-?\d+) T317End (?P<t317>\d+)"
)
# phy_msg.c:3893 ... ntn rtt 493 kmac 0
RTT_RE = re.compile(r"ntn rtt (?P<rtt>\d+) kmac")
# phy_ul_npusch.c:382 ... 6666 TA total 946025 com 473012 ue 473013, sf 492 ts 1385 ntaCom 7568205 0 0 dis 111514
TA_TOTAL_RE = re.compile(
    r"TA total (?P<total>\d+) com (?P<com>-?\d+) ue (?P<ue>-?\d+), "
    r"sf \d+ ts \d+ ntaCom (?P<ntacom>\d+) \d+ \d+ dis (?P<dis>-?\d+)"
)


def _timestamp(line: str) -> str:
    m = re.match(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\]", line)
    return m.group(1) if m else ""


def parse_ntn(log_files: list[Path]) -> dict[str, list[dict]]:
    """Extract NTN parameters from UE log files. Returns lists of records."""
    position: list[dict] = []
    sib31: list[dict] = []
    rtt: list[dict] = []
    ta: list[dict] = []

    for path in log_files:
        filename = path.name
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, start=1):
                if "pos" in line and "UE_GNSS" in line:
                    m = UE_GNSS_RE.search(line)
                    if m:
                        position.append({
                            "timestamp": _timestamp(line),
                            # pos values are degrees * 1e4; height is millimetres
                            "latitude_deg": round(float(m.group("lat")) / 1e4, 6),
                            "longitude_deg": round(float(m.group("lon")) / 1e4, 6),
                            "height_m": round(float(m.group("h")) / 1000.0, 3),
                            "ecef_x_m": float(m.group("x")),
                            "ecef_y_m": float(m.group("y")),
                            "ecef_z_m": float(m.group("z")),
                            "gnss_mode": int(m.group("gnss")),
                            "filename": filename,
                            "line_no": line_no,
                        })
                    continue

                if "sib31 Ta" in line:
                    m = SIB31_RE.search(line)
                    if m:
                        sib31.append({
                            "timestamp": _timestamp(line),
                            "ta_common": int(m.group("ta")),
                            "pos_x": int(m.group("x")),
                            "pos_y": int(m.group("y")),
                            "pos_z": int(m.group("z")),
                            "extra1": int(m.group("e1")),
                            "extra2": int(m.group("e2")),
                            "extra3": int(m.group("e3")),
                            "t317_end": int(m.group("t317")),
                            "filename": filename,
                            "line_no": line_no,
                        })
                    continue

                if "ntn rtt" in line:
                    m = RTT_RE.search(line)
                    if m:
                        rtt.append({
                            "timestamp": _timestamp(line),
                            "rtt_ms": int(m.group("rtt")),
                            "filename": filename,
                            "line_no": line_no,
                        })
                    continue

                if "TA total" in line:
                    m = TA_TOTAL_RE.search(line)
                    if m:
                        total = int(m.group("total"))
                        ta.append({
                            "timestamp": _timestamp(line),
                            "ta_total": total,
                            "ta_total_ms": round(total / TA_TICK_HZ * 1000.0, 6),
                            "ta_com": int(m.group("com")),
                            "ta_ue": int(m.group("ue")),
                            "nta_com": int(m.group("ntacom")),
                            "dis": int(m.group("dis")),
                            "filename": filename,
                            "line_no": line_no,
                        })

    return {"position": position, "sib31": sib31, "rtt": rtt, "ta": ta}


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = sorted(rows, key=lambda r: (r["timestamp"], r["filename"], r["line_no"]))
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def parse_ntn_to_csv(
    log_files: list[Path],
    position_csv: Path = DEFAULT_POSITION_CSV,
    sib31_csv: Path = DEFAULT_SIB31_CSV,
    rtt_csv: Path = DEFAULT_RTT_CSV,
    ta_csv: Path = DEFAULT_TA_CSV,
) -> dict[str, int]:
    """Parse UE logs and write the four NTN CSVs. Returns per-dataset counts."""
    data = parse_ntn(log_files)
    _write_csv(position_csv, POSITION_FIELDS, data["position"])
    _write_csv(sib31_csv, SIB31_FIELDS, data["sib31"])
    _write_csv(rtt_csv, RTT_FIELDS, data["rtt"])
    _write_csv(ta_csv, TA_FIELDS, data["ta"])
    return {k: len(v) for k, v in data.items()}
