#!/usr/bin/env python3
"""Flask web UI for NB-IoT base station log analysis.

Run with:  uv run python src/webapp.py
"""

from __future__ import annotations

import csv
import time
from pathlib import Path

from flask import Flask, jsonify, render_template, request, send_file
from werkzeug.utils import secure_filename

from pusch_parser import DEFAULT_OUTPUT_CSV, FIELDNAMES, parse_logs_to_csv
from rach_parser import (
    DEFAULT_OUTPUT_EVENTS,
    DEFAULT_OUTPUT_SESSIONS,
    EVENT_FIELDS,
    SESSION_FIELDS,
    parse_rach,
)
from ntn_parser import (
    DEFAULT_POSITION_CSV,
    DEFAULT_RTT_CSV,
    DEFAULT_SIB31_CSV,
    DEFAULT_TA_CSV,
    POSITION_FIELDS,
    RTT_FIELDS,
    SIB31_FIELDS,
    TA_FIELDS,
    parse_ntn_to_csv,
)
from rach_parser import detect_log_type

PROJECT_ROOT = Path(__file__).resolve().parent.parent
UPLOAD_DIR = PROJECT_ROOT / "data" / "temp" / "uploads"
PUSCH_CSV = DEFAULT_OUTPUT_CSV
RACH_EVENTS_CSV = DEFAULT_OUTPUT_EVENTS
RACH_SESSIONS_CSV = DEFAULT_OUTPUT_SESSIONS

app = Flask(__name__, template_folder=str(Path(__file__).parent / "templates"))
app.config["MAX_CONTENT_LENGTH"] = 512 * 1024 * 1024  # 512 MB per upload

app_state = {
    "files": [],
    "record_count": 0,
    "last_run": None,
}


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/upload")
def upload_logs():
    """Accept base-station and/or relay log uploads, then rebuild pusch.csv."""
    saved_files = []
    upload_group = UPLOAD_DIR / time.strftime("%Y%m%d_%H%M%S")

    for field in ("base_log", "relay_log"):
        for file in request.files.getlist(field):
            if not file.filename:
                continue
            upload_group.mkdir(parents=True, exist_ok=True)
            dest = upload_group / secure_filename(file.filename)
            file.save(dest)
            saved_files.append(dest)

    if not saved_files:
        return jsonify({"error": "No log file uploaded"}), 400

    try:
        total = parse_logs_to_csv(output_csv=PUSCH_CSV, log_files=saved_files)
        n_events, n_sessions = parse_rach(saved_files)
        ue_files = [p for p in saved_files if detect_log_type(p) == "ue"]
        parse_ntn_to_csv(ue_files)
    except Exception as exc:  # parsing errors surface to the UI
        return jsonify({"error": f"Parse failed: {exc}"}), 500

    app_state["files"] = [str(p.relative_to(PROJECT_ROOT)) for p in saved_files]
    app_state["record_count"] = total
    app_state["rach_sessions"] = n_sessions
    app_state["last_run"] = time.strftime("%Y-%m-%d %H:%M:%S")

    return jsonify(
        {
            "message": "ok",
            "record_count": total,
            "rach_sessions": n_sessions,
            "files": app_state["files"],
        }
    )


@app.get("/api/pusch/status")
def pusch_status():
    has_data = PUSCH_CSV.exists()
    record_count = app_state["record_count"]
    if has_data and record_count == 0:
        with PUSCH_CSV.open(encoding="utf-8") as f:
            record_count = max(sum(1 for _ in f) - 1, 0)
    return jsonify(
        {
            "has_data": has_data,
            "record_count": record_count,
            "files": app_state["files"],
            "last_run": app_state["last_run"],
        }
    )


@app.get("/api/pusch/data")
def pusch_data():
    """Return the parsed CSV as JSON for the table and the chart."""
    if not PUSCH_CSV.exists():
        return jsonify({"columns": FIELDNAMES, "rows": []})
    with PUSCH_CSV.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return jsonify({"columns": FIELDNAMES, "rows": rows})


def _read_csv(path: Path, columns: list[str]):
    if not path.exists():
        return {"columns": columns, "rows": []}
    with path.open(encoding="utf-8") as f:
        return {"columns": columns, "rows": list(csv.DictReader(f))}


@app.get("/api/rach/sessions")
def rach_sessions():
    return jsonify(_read_csv(RACH_SESSIONS_CSV, SESSION_FIELDS))


@app.get("/api/rach/events")
def rach_events():
    return jsonify(_read_csv(RACH_EVENTS_CSV, EVENT_FIELDS))


@app.get("/api/rach/download/sessions")
def rach_download_sessions():
    if not RACH_SESSIONS_CSV.exists():
        return jsonify({"error": "rach_sessions.csv not generated yet"}), 404
    return send_file(RACH_SESSIONS_CSV, as_attachment=True, download_name="rach_sessions.csv")


@app.get("/api/rach/download/events")
def rach_download_events():
    if not RACH_EVENTS_CSV.exists():
        return jsonify({"error": "rach_events.csv not generated yet"}), 404
    return send_file(RACH_EVENTS_CSV, as_attachment=True, download_name="rach_events.csv")


@app.get("/api/ntn/<dataset>")
def ntn_data(dataset: str):
    mapping = {
        "position": (DEFAULT_POSITION_CSV, POSITION_FIELDS),
        "sib31": (DEFAULT_SIB31_CSV, SIB31_FIELDS),
        "rtt": (DEFAULT_RTT_CSV, RTT_FIELDS),
        "ta": (DEFAULT_TA_CSV, TA_FIELDS),
    }
    if dataset not in mapping:
        return jsonify({"error": "unknown dataset"}), 404
    path, columns = mapping[dataset]
    return jsonify(_read_csv(path, columns))


@app.get("/api/ntn/download/<dataset>")
def ntn_download(dataset: str):
    mapping = {
        "position": DEFAULT_POSITION_CSV,
        "sib31": DEFAULT_SIB31_CSV,
        "rtt": DEFAULT_RTT_CSV,
        "ta": DEFAULT_TA_CSV,
    }
    if dataset not in mapping:
        return jsonify({"error": "unknown dataset"}), 404
    path = mapping[dataset]
    if not path.exists():
        return jsonify({"error": f"ntn_{dataset}.csv not generated yet"}), 404
    return send_file(path, as_attachment=True, download_name=f"ntn_{dataset}.csv")


@app.get("/api/pusch/download")
def pusch_download():
    if not PUSCH_CSV.exists():
        return jsonify({"error": "pusch.csv not generated yet"}), 404
    return send_file(PUSCH_CSV, as_attachment=True, download_name="pusch.csv")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
