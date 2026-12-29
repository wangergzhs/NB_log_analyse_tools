"""RACH (random access) flow analysis from base-station and UE logs.

Supports two log formats:
  - base: NB-IoT base station log
        `2026-12-28 07:35:48.194086 INFO   [MAC] /path/macRach.c:363 ...`
  - ue:   terminal (UE) log
        `[2026-12-28 15:40:37.120] umac.cpp :6280 [UMAC][INF][9909][3]preamble tx_sfn=...`

Both parsers emit a unified event stream (rach_events.csv) and per-attempt
session summaries (rach_sessions.csv), so the UI can present either side alone
or both sides aligned on a shared time axis.
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Iterable

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_EVENTS = PROJECT_ROOT / "outputs" / "rach_events.csv"
DEFAULT_OUTPUT_SESSIONS = PROJECT_ROOT / "outputs" / "rach_sessions.csv"

EVENT_FIELDS = [
    "session_id", "side", "timestamp", "filename", "line_no",
    "event_type", "rnti", "tti", "detail",
]
SESSION_FIELDS = [
    "session_id", "side", "rnti", "start_ts", "end_ts", "duration_ms",
    "preamble_count", "result", "fail_stage", "event_count",
]

# event types
PRACH = "prach"
CE = "ce"
RAR = "rar"
MSG3_SCHED = "msg3_sched"
MSG3_RX = "msg3_rx"
CONN_REQ = "conn_req"
MSG5 = "msg5"
RA_SUCCESS = "ra_success"
RA_FAIL = "ra_fail"
MSG3_TIMEOUT = "msg3_timeout"
CONN_RELEASE = "conn_release"
CR_START = "cr_start"
CR_TIMEOUT = "cr_timeout"
RAR_TIMER_START = "rar_timer_start"

RESULT_SUCCESS = "success"
RESULT_FAIL = "fail"
RESULT_UNKNOWN = "unknown"

# ---------------------------------------------------------------------------
# format detection
# ---------------------------------------------------------------------------

BASE_LINE_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+\s+\w+\s+\[\w+\]\s+")
UE_LINE_RE = re.compile(r"^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+\]\s+\S+\.(?:c|cpp)\s*:\d+")


def detect_log_type(path: Path, sample_lines: int = 50) -> str:
    """Return 'base', 'ue', or 'unknown' by sampling the first log lines."""
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                if i >= sample_lines:
                    break
                if BASE_LINE_RE.match(line):
                    return "base"
                if UE_LINE_RE.match(line):
                    return "ue"
    except OSError:
        pass
    return "unknown"


# ---------------------------------------------------------------------------
# base station log patterns
# ---------------------------------------------------------------------------

BASE_TS_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)")
BASE_PRACH_RE = re.compile(
    r"\[sfn:(?P<hf>\d+)-(?P<fn>\d+)-(?P<sf>\d+)\]Get Prach Rpt Cnt\((?P<cnt>\d+)\), "
    r"Preamble ID0\((?P<pid>\d+)\) RSSI\((?P<rssi>-?\d+)\) Timing Advance RAR\((?P<ta>-?\d+)\)"
)
BASE_CEOP_RE = re.compile(
    r"CEOP: MsG3 MCS (?P<msg3_mcs>\d+) RAR MCS(?P<rar_mcs>\d+) CEIdx (?P<ce>\d+) rep (?P<rep>\d+)"
)
BASE_RAR_RE = re.compile(
    r"Prachd DL Rsc\((?P<pdcch_s>\d+),(?P<pdcch_l>\d+)\)\((?P<pdsch_s>\d+),(?P<pdsch_l>\d+)\) rarRnti=(?P<rar_rnti>\d+)"
)
BASE_MSG3_SCHED_RE = re.compile(
    r"MSG3-PUSCH-RSC ALLOC SUCCESS\(UE\s+(?P<rnti>\d+)\).*?"
    r"PUSCH\(start\s+(?P<start>\d+).*?endTti\s+(?P<end>\d+)\)"
)
BASE_MSG3_RX_RE = re.compile(
    r"Get Ul PDU at tti\((?P<tti>\d+)\)\. RNTI\((?P<rnti>\d+)\)\. Status\((?P<status>\d+)\) "
    r"Signal\(snr\s+(?P<snr>-?\d+),\s*rssi\s+(?P<rssi>-?\d+)\)"
)
BASE_CONN_REQ_RE = re.compile(r"recv msg tSrnti (?P<rnti>\d+), msgType 0 LTE_RRC_CONN_REQ")
BASE_MSG5_RE = re.compile(r"recv msg ue: \d+,(?P<rnti>\d+) msg->msgType \[2 LTE_RRC_CONN_SETUP_CPLT\]")
BASE_RELEASE_RE = re.compile(r"releaseUeInSig transId \d+ LTE_RRC_CONN_RLS")
BASE_RRC_RLS_RE = re.compile(r"Dcch send msg msgType \[8 LTE_RRC_CONN_RLS\]")

STATUS_OK = 0


def _base_ts(line: str) -> str:
    m = BASE_TS_RE.match(line)
    return m.group("ts") if m else ""


def extract_base_events(path: Path) -> Iterable[dict]:
    """Yield unified RACH events from a base station log."""
    filename = path.name
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, start=1):
            ts = _base_ts(line)

            m = BASE_PRACH_RE.search(line)
            if m:
                yield {
                    "timestamp": ts, "filename": filename, "line_no": line_no,
                    "event_type": PRACH, "rnti": "", "tti": "",
                    "detail": json.dumps({
                        "preamble_id": int(m.group("pid")),
                        "rssi": int(m.group("rssi")),
                        "ta": int(m.group("ta")),
                        "sfn": f"{m.group('hf')}-{m.group('fn')}-{m.group('sf')}",
                    }, ensure_ascii=False),
                }
                continue

            m = BASE_CEOP_RE.search(line)
            if m:
                yield {
                    "timestamp": ts, "filename": filename, "line_no": line_no,
                    "event_type": CE, "rnti": "", "tti": "",
                    "detail": json.dumps({
                        "ce_level": int(m.group("ce")),
                        "rep": int(m.group("rep")),
                        "msg3_mcs": int(m.group("msg3_mcs")),
                    }, ensure_ascii=False),
                }
                continue

            m = BASE_RAR_RE.search(line)
            if m:
                yield {
                    "timestamp": ts, "filename": filename, "line_no": line_no,
                    "event_type": RAR, "rnti": "", "tti": "",
                    "detail": json.dumps({
                        "rar_rnti": int(m.group("rar_rnti")),
                        "pdsch_start": int(m.group("pdsch_s")),
                    }, ensure_ascii=False),
                }
                continue

            m = BASE_MSG3_SCHED_RE.search(line)
            if m:
                yield {
                    "timestamp": ts, "filename": filename, "line_no": line_no,
                    "event_type": MSG3_SCHED, "rnti": m.group("rnti"),
                    "tti": m.group("start"),
                    "detail": json.dumps({
                        "pusch_start": int(m.group("start")),
                        "pusch_end": int(m.group("end")),
                    }, ensure_ascii=False),
                }
                continue

            m = BASE_MSG3_RX_RE.search(line)
            if m:
                status = int(m.group("status"))
                yield {
                    "timestamp": ts, "filename": filename, "line_no": line_no,
                    "event_type": MSG3_RX, "rnti": m.group("rnti"), "tti": m.group("tti"),
                    "detail": json.dumps({
                        "crc": "OK" if status == STATUS_OK else "ERROR",
                        "status": status,
                        "snr_db": int(m.group("snr")),
                        "rssi_dbm": int(m.group("rssi")),
                    }, ensure_ascii=False),
                }
                continue

            m = BASE_CONN_REQ_RE.search(line)
            if m:
                yield {
                    "timestamp": ts, "filename": filename, "line_no": line_no,
                    "event_type": CONN_REQ, "rnti": m.group("rnti"), "tti": "",
                    "detail": "{}", "continue_check": True,
                }

            m = BASE_MSG5_RE.search(line)
            if m:
                yield {
                    "timestamp": ts, "filename": filename, "line_no": line_no,
                    "event_type": MSG5, "rnti": m.group("rnti"), "tti": "",
                    "detail": "{}", "continue_check": True,
                }

            m = BASE_RELEASE_RE.search(line)
            if m:
                yield {
                    "timestamp": ts, "filename": filename, "line_no": line_no,
                    "event_type": CONN_RELEASE, "rnti": "", "tti": "",
                    "detail": "{}",
                }


# ---------------------------------------------------------------------------
# UE log patterns
# ---------------------------------------------------------------------------

UE_LINE = re.compile(
    r"^\[(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\]\s+"
    r"(?P<src>\S+\.(?:c|cpp))\s+:(?P<srcline>\d+)\s+"
    r"\[(?P<tag>\w+)\]\[(?P<lvl>\w+)\]\[(?P<counter>\d+)\]\[(?P<seq>\d+)\]\s*(?P<msg>.*)$"
)
UE_PREAMBLE_RE = re.compile(
    r"preamble tx_sfn=(?P<sfn>\d+) tx_sf=(?P<sf>\d+) pwr (?P<pwr>-?\d+) "
    r"pl (?P<pl>\d+) target (?P<target>-?\d+) step (?P<step>\d+) counter (?P<counter>\d+)"
)
UE_RAR_TIMER_RE = re.compile(r"Start rar timer (?P<win>\d+)")
UE_MSG2_DCI_OK_RE = re.compile(r"Msg2DciOk, Snr: (?P<snr>-?\d+)")
UE_MSG2_DCI_MISS_RE = re.compile(r"no msg2 DCI")
UE_CR_START_RE = re.compile(r"Start CR Timer (?P<win>\d+)")
UE_CR_TIMEOUT_RE = re.compile(r"CR Timer Out")
UE_RA_SUCCESS_RE = re.compile(r"Rach SuccessInd .*expected TA (?P<ta>\d+) (?P<ta2>\d+)")
UE_RA_FAIL_RE = re.compile(r"Rach failure in idle:send pmb counter (?P<pmb>\d+),Cr timerout counter (?P<cr>\d+)")
UE_RA_FAIL_RRC_RE = re.compile(r"receive umac ra failure,Ra type/Cause/ErrCode is (?P<type>\d+)/(?P<cause>\d+)/(?P<err>\d+)")


def extract_ue_events(path: Path) -> Iterable[dict]:
    """Yield unified RACH events from a UE log."""
    filename = path.name
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, start=1):
            m = UE_LINE.match(line)
            if not m:
                continue
            ts = m.group("ts")
            msg = m.group("msg")
            ev = None

            pm = UE_PREAMBLE_RE.search(msg)
            if pm:
                ev = {
                    "event_type": PRACH, "rnti": "", "tti": "",
                    "detail": json.dumps({
                        "tx_sfn": int(pm.group("sfn")), "tx_sf": int(pm.group("sf")),
                        "pwr": int(pm.group("pwr")), "pl": int(pm.group("pl")),
                        "target_pwr": int(pm.group("target")),
                        "step": int(pm.group("step")),
                        "counter": int(pm.group("counter")),
                    }, ensure_ascii=False),
                }
            elif UE_RA_SUCCESS_RE.search(msg):
                sm = UE_RA_SUCCESS_RE.search(msg)
                ev = {
                    "event_type": RA_SUCCESS, "rnti": "", "tti": "",
                    "detail": json.dumps({
                        "expected_ta": int(sm.group("ta")),
                        "final_ta": int(sm.group("ta2")),
                    }, ensure_ascii=False),
                }
            elif UE_RA_FAIL_RRC_RE.search(msg):
                fm = UE_RA_FAIL_RRC_RE.search(msg)
                ev = {
                    "event_type": RA_FAIL, "rnti": "", "tti": "",
                    "detail": json.dumps({
                        "ra_type": int(fm.group("type")),
                        "cause": int(fm.group("cause")),
                        "err_code": int(fm.group("err")),
                    }, ensure_ascii=False),
                }
            elif UE_CR_START_RE.search(msg):
                cm = UE_CR_START_RE.search(msg)
                ev = {
                    "event_type": CR_START, "rnti": "", "tti": "",
                    "detail": json.dumps({"window_ms": int(cm.group("win"))}),
                }
            elif UE_CR_TIMEOUT_RE.search(msg):
                ev = {
                    "event_type": CR_TIMEOUT, "rnti": "", "tti": "",
                    "detail": "{}",
                }
            elif UE_RA_FAIL_RE.search(msg):
                fm = UE_RA_FAIL_RE.search(msg)
                ev = {
                    "event_type": RA_FAIL, "rnti": "", "tti": "",
                    "detail": json.dumps({
                        "pmb_counter": int(fm.group("pmb")),
                        "cr_timeout_counter": int(fm.group("cr")),
                    }, ensure_ascii=False),
                }
            elif UE_RAR_TIMER_RE.search(msg):
                rm = UE_RAR_TIMER_RE.search(msg)
                ev = {
                    "event_type": RAR_TIMER_START, "rnti": "", "tti": "",
                    "detail": json.dumps({"window_ms": int(rm.group("win"))}),
                }
            elif UE_MSG2_DCI_OK_RE.search(msg):
                dm = UE_MSG2_DCI_OK_RE.search(msg)
                ev = {
                    "event_type": RAR, "rnti": "", "tti": "",
                    "detail": json.dumps({
                        "direction": "rx", "snr_db": int(dm.group("snr")),
                    }, ensure_ascii=False),
                }
            elif UE_MSG2_DCI_MISS_RE.search(msg):
                continue  # too chatty: one line per subframe without MSG2 DCI

            if ev:
                ev.update({
                    "timestamp": ts, "filename": filename, "line_no": line_no,
                })
                yield ev


# ---------------------------------------------------------------------------
# session aggregation
# ---------------------------------------------------------------------------

def _new_session(side: str, seq: int, start_ts: str) -> dict:
    return {
        "session_id": f"{side}-{seq:04d}",
        "side": side,
        "rnti": "",
        "start_ts": start_ts,
        "end_ts": start_ts,
        "events": [],
        "preamble_count": 0,
    }


def _finalize_session(s: dict) -> dict:
    evs = s["events"]
    types = [e["event_type"] for e in evs]
    has_msg5 = MSG5 in types
    has_conn_req = CONN_REQ in types
    has_msg3_rx = MSG3_RX in types
    has_msg3_ok = any(
        e["event_type"] == MSG3_RX and json.loads(e["detail"]).get("crc") == "OK"
        for e in evs
    )
    has_release = CONN_RELEASE in types
    has_success = RA_SUCCESS in types
    has_fail = RA_FAIL in types
    has_cr_timeout = CR_TIMEOUT in types

    if has_msg5 or has_success:
        result, fail_stage = RESULT_SUCCESS, ""
    elif has_fail or has_release:
        result = RESULT_FAIL
        if has_release and has_conn_req and not has_msg5:
            fail_stage = "msg5"
        elif has_release:
            fail_stage = "release"
        elif has_cr_timeout:
            fail_stage = "cr_timeout"
        elif has_msg3_rx and not has_msg3_ok:
            fail_stage = "msg3_crc"
        elif has_msg3_rx or has_conn_req:
            fail_stage = "msg4_msg5"
        else:
            fail_stage = "rar"
    elif has_msg3_rx and not has_msg3_ok:
        result, fail_stage = RESULT_FAIL, "msg3_crc"
    else:
        result, fail_stage = RESULT_UNKNOWN, ""

    s.update({
        "end_ts": evs[-1]["timestamp"] if evs else s["start_ts"],
        "result": result,
        "fail_stage": fail_stage,
        "event_count": len(evs),
    })
    return s


def aggregate_base_sessions(events: list[dict]) -> list[dict]:
    """Group base-side events into per-attempt RACH sessions.

    Returns (sessions, orphans): events that could not be attached to any
    session (e.g. RNTI reuse across closed sessions) are returned separately
    so callers can still keep them in the event CSV.
    """
    events = sorted(events, key=lambda e: (e["timestamp"], e["filename"], e["line_no"]))
    sessions = []
    unbound: list[dict] = []   # sessions with prach but no RNTI yet
    by_rnti: dict[str, dict] = {}  # rnti -> open session
    by_rnti_closed: dict[str, list[dict]] = {}  # rnti -> closed sessions (time order)
    seq = 0

    def attach_to_closed(ev: dict) -> dict | None:
        cands = by_rnti_closed.get(ev["rnti"])
        if not cands:
            return None
        return min(cands, key=lambda s: abs(_to_duration_ms(s["start_ts"], ev["timestamp"])))

    for ev in events:
        et = ev["event_type"]
        if et == PRACH:
            seq += 1
            s = _new_session("base", seq, ev["timestamp"])
            s["events"].append(ev)
            unbound.append(s)
            sessions.append(s)
        elif et == CE:
            # CE level attaches to the most recent unbound session (same RACH try)
            if unbound:
                unbound[-1]["events"].append(ev)
        elif et == MSG3_SCHED:
            s = unbound.pop(0) if unbound else _new_session("base", (seq := seq + 1), ev["timestamp"])
            s["rnti"] = ev["rnti"]
            s["preamble_count"] += 1
            s["events"].append(ev)
            by_rnti[s["rnti"]] = s
        elif et in (RAR,):
            # RAR scheduling is logged after MSG3 allocation; attach to the
            # most recent session regardless of binding state
            if sessions:
                sessions[-1]["events"].append(ev)
        elif et == MSG3_RX:
            s = by_rnti.get(ev["rnti"]) or attach_to_closed(ev)
            if s is not None:
                s["events"].append(ev)
        elif et in (CONN_REQ, MSG5):
            s = by_rnti.get(ev["rnti"]) or attach_to_closed(ev)
            if s is not None:
                s["events"].append(ev)
                if et == MSG5 and by_rnti.get(ev["rnti"]) is s:
                    by_rnti.pop(ev["rnti"], None)
                    by_rnti_closed.setdefault(ev["rnti"], []).append(s)
        elif et == CONN_RELEASE:
            # release lines carry no RNTI; close the oldest open rnti session
            for rnti, s in sorted(by_rnti.items(), key=lambda kv: kv[1]["start_ts"]):
                s["events"].append(ev)
                by_rnti.pop(rnti)
                by_rnti_closed.setdefault(rnti, []).append(s)
                break

    claimed = {id(ev) for s in sessions for ev in s["events"]}
    orphans = [ev for ev in events if id(ev) not in claimed]
    for s in sessions:
        _finalize_session(s)
    return sessions, orphans


def aggregate_ue_sessions(events: list[dict]) -> tuple[list[dict], list[dict]]:
    """Group UE-side events into per-attempt RACH sessions. Returns (sessions, orphans)."""
    events = sorted(events, key=lambda e: (e["timestamp"], e["filename"], e["line_no"]))
    sessions = []
    cur: dict | None = None
    seq = 0

    for ev in events:
        et = ev["event_type"]
        if et == PRACH:
            detail = json.loads(ev["detail"])
            counter = detail.get("counter", 1)
            if cur is None or counter == 1:
                # a counter reset to 1 starts a new power-ramp attempt
                seq += 1
                cur = _new_session("ue", seq, ev["timestamp"])
                cur["last_counter"] = 0
                sessions.append(cur)
            cur["preamble_count"] += 1
            cur["last_counter"] = counter
            cur["events"].append(ev)
        elif cur is not None:
            cur["events"].append(ev)
            if et in (RA_SUCCESS, RA_FAIL):
                cur = None  # attempt concluded
        elif sessions and _to_duration_ms(sessions[-1]["start_ts"], ev["timestamp"]) >= 0 and \
                _to_duration_ms(sessions[-1]["start_ts"], ev["timestamp"]) < 60_000:
            # trailing duplicate failure reports (e.g. both UMAC and RRC log
            # the same failure) attach to the most recent session
            sessions[-1]["events"].append(ev)

    for s in sessions:
        s.pop("last_counter", None)
        _finalize_session(s)
    claimed = {id(ev) for s in sessions for ev in s["events"]}
    orphans = [ev for ev in events if id(ev) not in claimed]
    return sessions, orphans


def _to_duration_ms(start: str, end: str) -> int:
    from datetime import datetime
    fmt = "%Y-%m-%d %H:%M:%S.%f"
    try:
        return int((datetime.strptime(end, fmt) - datetime.strptime(start, fmt)).total_seconds() * 1000)
    except ValueError:
        return -1


# ---------------------------------------------------------------------------
# public entry
# ---------------------------------------------------------------------------

def parse_rach(
    log_files: list[Path],
    events_csv: Path = DEFAULT_OUTPUT_EVENTS,
    sessions_csv: Path = DEFAULT_OUTPUT_SESSIONS,
) -> tuple[int, int]:
    """Parse base and/or UE logs, write rach_events.csv and rach_sessions.csv.

    Returns (n_events, n_sessions). Each side is aggregated independently.
    """
    all_events: list[dict] = []
    all_sessions: list[dict] = []
    all_orphans: list[dict] = []

    for path in log_files:
        kind = detect_log_type(path)
        if kind == "base":
            evs = list(extract_base_events(path))
            all_events.extend(evs)
            sessions, orphans = aggregate_base_sessions(evs)
            all_sessions.extend(sessions)
            all_orphans.extend(orphans)
        elif kind == "ue":
            evs = list(extract_ue_events(path))
            all_events.extend(evs)
            sessions, orphans = aggregate_ue_sessions(evs)
            all_sessions.extend(sessions)
            all_orphans.extend(orphans)

    all_events.sort(key=lambda e: (e["timestamp"], e["filename"], e["line_no"]))
    all_orphans.sort(key=lambda e: (e["timestamp"], e["filename"], e["line_no"]))

    events_csv.parent.mkdir(parents=True, exist_ok=True)
    with events_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=EVENT_FIELDS)
        w.writeheader()
        for s in all_sessions:
            for ev in s["events"]:
                row = {k: ev.get(k, "") for k in EVENT_FIELDS}
                row["session_id"] = s["session_id"]
                row["side"] = s["side"]
                w.writerow(row)
        # orphan events: kept in the CSV with an empty session_id
        for ev in all_orphans:
            row = {k: ev.get(k, "") for k in EVENT_FIELDS}
            row["session_id"] = ""
            w.writerow(row)

    with sessions_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=SESSION_FIELDS)
        w.writeheader()
        for s in all_sessions:
            w.writerow({
                "session_id": s["session_id"],
                "side": s["side"],
                "rnti": s["rnti"],
                "start_ts": s["start_ts"],
                "end_ts": s["end_ts"],
                "duration_ms": _to_duration_ms(s["start_ts"], s["end_ts"]),
                "preamble_count": s["preamble_count"],
                "result": s["result"],
                "fail_stage": s["fail_stage"],
                "event_count": s["event_count"],
            })

    return len(all_events), len(all_sessions)
