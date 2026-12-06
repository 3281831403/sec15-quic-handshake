"""QUIC handshake crypto stream reassembly over a recorded flight.

Each frame belongs to one encryption level and carries an offset, a length, a
finish flag and a hex payload.  The walk is parse, merge, order, keys and
emit: parsing closes the frame shape, merging assembles every level into one
contiguous buffer and refuses gaps, conflicting overlaps, regressing offsets
and a wrongly placed finish flag, ordering refuses a frame that steps back to
an earlier level, keys closes the requested epoch and phase against the
recorded state, and emit publishes the totals.  A refusal stops at its own
stage, keeps the stages already walked and hands the caller's counters back
untouched.
"""

from __future__ import annotations

import re

ERROR = "invalid crypto flight"
STAGES = ("parse", "merge", "order", "keys", "emit")
FRAME_FIELDS = ("lv", "off", "len", "fin", "data")
LEVELS = ("initial", "handshake", "app")
MAX_FRAMES = 16
MAX_OFFSET = 1048575
MAX_LEN = 4096
MAX_EPOCH = 3
DIGITS = re.compile(r"[0-9]+")
PAYLOAD = re.compile(r"[0-9a-f]{2,8192}")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _int(value, low, high):
    text = _text(value, 12)
    if not DIGITS.fullmatch(text):
        raise ValueError(ERROR)
    if len(text) > 1 and text.startswith("0"):
        raise ValueError(ERROR)
    number = int(text)
    if not low <= number <= high:
        raise ValueError(ERROR)
    return number


def _summary(value):
    return dict(value) if isinstance(value, dict) else {}


def parse_frames(text):
    """Decode the recorded flight, keeping its arrival order."""
    body = _text(text, 65536)
    frames = []
    for chunk in body.split("|"):
        fields = {}
        for part in chunk.split(";"):
            name, sep, value = part.partition("=")
            if not sep or name not in FRAME_FIELDS or name in fields or not value:
                raise ValueError(ERROR)
            fields[name] = value
        if len(fields) != len(FRAME_FIELDS):
            raise ValueError(ERROR)
        if fields["lv"] not in LEVELS:
            raise ValueError(ERROR)
        if fields["fin"] not in ("0", "1"):
            raise ValueError(ERROR)
        length = _int(fields["len"], 1, MAX_LEN)
        if not PAYLOAD.fullmatch(fields["data"]):
            raise ValueError(ERROR)
        if len(fields["data"]) != 2 * length:
            raise ValueError(ERROR)
        frames.append(
            {
                "lv": fields["lv"],
                "off": _int(fields["off"], 0, MAX_OFFSET),
                "len": length,
                "fin": fields["fin"],
                "data": fields["data"],
            }
        )
    if not 1 <= len(frames) <= MAX_FRAMES:
        raise ValueError(ERROR)
    return tuple(frames)


def level_rank(level):
    """Return the position of one encryption level in the handshake order."""
    return {"initial": 0, "handshake": 1, "app": 2}[level]


def checksum_of(data):
    """Fold a byte string into the flight checksum."""
    return (sum(data) + 1) % 4096


def merge_frames(frames):
    """Assemble every level into one contiguous buffer."""

    def rejected(reason):
        return {
            "state": "rejected",
            "reason": reason,
            "bytes": 0,
            "checksum": 0,
            "levels": (),
        }

    grouped = {}
    for frame in frames:
        grouped.setdefault(frame["lv"], []).append(frame)
    levels = []
    byte_sum = 0
    total = 0
    for level in LEVELS:
        chunk = grouped.get(level)
        if not chunk:
            continue
        levels.append(level)
        buffer = bytearray()
        last = 0
        ends = []
        seen = set()
        for frame in chunk:
            key = (frame["off"], frame["len"], frame["fin"], frame["data"])
            if key in seen:
                continue
            seen.add(key)
            data = bytes.fromhex(frame["data"])
            start = frame["off"]
            if start < last:
                return rejected("offset_regression")
            last = start
            if start > len(buffer):
                return rejected("gap")
            if start < len(buffer):
                overlap = min(len(buffer) - start, len(data))
                if buffer[start : start + overlap] != data[:overlap]:
                    return rejected("overlap_conflict")
            buffer[start : start + len(data)] = data
            if frame["fin"] == "1":
                ends.append(start + len(data))
        if len(ends) != 1 or ends[0] != len(buffer):
            return rejected("fin_mismatch")
        total += len(buffer)
        byte_sum += sum(buffer)
    return {
        "state": "ok",
        "reason": "",
        "bytes": total,
        "checksum": (byte_sum + 1) % 4096,
        "levels": tuple(levels),
    }


def check_order(frames):
    """Refuse a frame that steps back to an earlier encryption level."""
    previous = 0
    for frame in frames:
        current = level_rank(frame["lv"])
        if current < previous:
            return {"state": "rejected", "reason": "level_regression"}
        previous = current
    return {"state": "ok", "reason": ""}


def check_keys(policy, state):
    """Close the requested epoch and phase against the recorded state."""
    epoch = int(policy.get("epoch", 0))
    phase = str(policy.get("phase", "0"))
    if not 0 <= epoch <= MAX_EPOCH:
        return {"state": "rejected", "reason": "epoch_limit"}
    current = int(_summary(state).get("epoch", 0))
    current_phase = str(_summary(state).get("phase", "0"))
    if epoch not in (current, current + 1):
        return {"state": "rejected", "reason": "epoch_regression"}
    if epoch == current and phase != current_phase:
        return {"state": "rejected", "reason": "phase_mismatch"}
    if epoch == current + 1 and phase == current_phase:
        return {"state": "rejected", "reason": "phase_mismatch"}
    return {"state": "ok", "reason": ""}


def _reject(result, stage, reason, state):
    result.update(
        state="rejected",
        stage=stage,
        reason=reason,
        stages=list(STAGES[: STAGES.index(stage) + 1]),
        bytes=0,
        checksum=0,
        next_state=_summary(state),
    )
    return result


def process_flight(frames_text, policy=None, state=None):
    """Walk parse, merge, order, keys and emit for one recorded flight."""
    policy = dict(policy or {})
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "bytes": 0,
        "checksum": 0,
        "next_state": _summary(state),
    }
    try:
        frames = parse_frames(frames_text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_flight", state)
    merged = merge_frames(frames)
    if merged["state"] != "ok":
        return _reject(result, "merge", merged["reason"], state)
    ordered = check_order(frames)
    if ordered["state"] != "ok":
        return _reject(result, "order", ordered["reason"], state)
    try:
        keys = check_keys(policy, state)
    except (TypeError, ValueError):
        return _reject(result, "keys", "bad_policy", state)
    if keys["state"] != "ok":
        return _reject(result, "keys", keys["reason"], state)
    next_state = {
        "epoch": int(policy.get("epoch", 0)),
        "phase": str(policy.get("phase", "0")),
        "bytes": merged["bytes"],
        "levels": merged["levels"],
    }
    result.update(
        state="accepted",
        stage="emit",
        reason="",
        stages=list(STAGES),
        bytes=merged["bytes"],
        checksum=merged["checksum"],
        next_state=next_state,
    )
    return result