"""Public smoke tests for QUIC crypto stream reassembly."""

from __future__ import annotations

import pytest

from quichs import (
    STAGES,
    check_keys,
    check_order,
    checksum_of,
    level_rank,
    merge_frames,
    parse_frames,
    process_flight,
)

FLIGHT = (
    "lv=initial;off=0;len=3;fin=0;data=010203|"
    "lv=initial;off=3;len=2;fin=1;data=0405|"
    "lv=handshake;off=0;len=2;fin=1;data=ff00"
)
DUP = (
    "lv=initial;off=0;len=3;fin=0;data=010203|"
    "lv=initial;off=0;len=3;fin=0;data=010203|"
    "lv=initial;off=3;len=2;fin=1;data=0405|"
    "lv=handshake;off=0;len=2;fin=1;data=ff00"
)
THREE = FLIGHT + "|lv=app;off=0;len=3;fin=1;data=000102"


def test_frame_shape_is_closed() -> None:
    frames = parse_frames(FLIGHT)
    assert frames[0] == {
        "lv": "initial",
        "off": 0,
        "len": 3,
        "fin": "0",
        "data": "010203",
    }
    assert level_rank("initial") == 0
    assert level_rank("handshake") == 1
    assert level_rank("app") == 2
    with pytest.raises(ValueError):
        parse_frames("lv=initial;off=0;len=2;fin=1;data=01020304")
    with pytest.raises(ValueError):
        parse_frames("lv=initial;off=0;len=1;fin=1;data=0A")


def test_merge_publishes_the_flight_totals() -> None:
    merged = merge_frames(parse_frames(FLIGHT))
    assert merged == {
        "state": "ok",
        "reason": "",
        "bytes": 7,
        "checksum": 271,
        "levels": ("initial", "handshake"),
    }
    assert checksum_of(b"\x01\x02\x03\x04\x05\xff\x00") == 271


def test_repeated_frame_is_idempotent() -> None:
    merged = merge_frames(parse_frames(DUP))
    assert merged["state"] == "ok"
    assert merged["bytes"] == 7
    assert merged["checksum"] == 271
    assert merged["levels"] == ("initial", "handshake")


def test_order_refuses_a_step_back() -> None:
    backwards = "lv=app;off=0;len=1;fin=1;data=00|lv=initial;off=0;len=1;fin=1;data=00"
    assert check_order(parse_frames(backwards)) == {
        "state": "rejected",
        "reason": "level_regression",
    }
    assert check_order(parse_frames(FLIGHT)) == {"state": "ok", "reason": ""}


def test_flight_walk_stops_at_its_stage() -> None:
    outcome = process_flight(FLIGHT, {"epoch": 0, "phase": "0"}, {})
    assert outcome["state"] == "accepted"
    assert outcome["stage"] == "emit"
    assert outcome["stages"] == list(STAGES)
    assert outcome["bytes"] == 7
    assert outcome["checksum"] == 271
    assert outcome["next_state"] == {
        "epoch": 0,
        "phase": "0",
        "bytes": 7,
        "levels": ("initial", "handshake"),
    }
    denied = process_flight(FLIGHT, {"epoch": 2, "phase": "0"}, {})
    assert denied["stage"] == "keys"
    assert denied["reason"] == "epoch_regression"
    assert denied["stages"] == ["parse", "merge", "order", "keys"]
    assert check_keys({"epoch": 1, "phase": "1"}, {"epoch": 0, "phase": "0"}) == {
        "state": "ok",
        "reason": "",
    }