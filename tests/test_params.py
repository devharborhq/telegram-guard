"""Tests for the ArduPilot /param lookup (no network: a fake fetcher serves a tiny parameter file)."""
import asyncio
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ardupilot_params as ap  # noqa: E402

COPTER = {
    "json": {"version": 0},
    "Copter": {
        "FS_THR_ENABLE": {"DisplayName": "Throttle Failsafe Enable", "Description": "Throttle failsafe.",
                          "Values": {"0": "Disabled", "1": "Enabled always RTL", "3": "Enabled always Land"}},
    },
    "BATT_": {
        "BATT_LOW_VOLT": {"DisplayName": "Low battery voltage", "Description": "Voltage that triggers a failsafe.",
                          "Range": {"low": "0", "high": "120"}, "Units": "V", "Increment": "0.1"},
        "BATT_FS_LOW_ACT": {"DisplayName": "Low battery failsafe action", "Description": "What to do.",
                            "Values": {"0": "Warn only", "2": "RTL"}},
        "BATT_MONITOR": {"DisplayName": "Battery monitoring", "Description": "Monitor type.",
                         "RebootRequired": "True", "Values": {"0": "Disabled", "4": "Analog Voltage and Current"}},
    },
    "BATT2_": {
        "BATT2_LOW_VOLT": {"DisplayName": "Low battery voltage", "Description": "Second battery."},
    },
    "ARMING_": {
        "ARMING_SKIPCHK": {"DisplayName": "Arm Checks to Skip (bitmask)", "Description": "Checks to skip.",
                           "Bitmask": {"0": "All", "1": "Barometer"}},
    },
}
PLANE = {"ARSPD_": {"ARSPD_USE": {"DisplayName": "Airspeed use", "Description": "Use airspeed.",
                                  "Values": {"0": "DoNotUse", "1": "Use"}}}}
DATA = {"ArduCopter": COPTER, "ArduPlane": PLANE, "Rover": {"X_": {}}, "ArduSub": {"Y_": {}}}


def _store(tmp_path, calls=None, fail=False):
    async def fetch(url):
        if calls is not None:
            calls.append(url)
        if fail:
            raise OSError("offline")
        return json.dumps(DATA[url.split("/")[-2]]).encode()
    return ap.ParamStore(tmp_path, fetch=fetch)


def ask(store, *args):
    return asyncio.run(store.answer(list(args)))


def test_flatten_skips_non_parameter_entries():
    flat = ap.flatten(COPTER)
    assert "FS_THR_ENABLE" in flat and "BATT_LOW_VOLT" in flat
    assert "version" not in flat and "JSON" not in flat


def test_parse_args_vehicle_and_aliases():
    assert ap.parse_args(["plane", "ARSPD_USE"]) == ("plane", "ARSPD_USE")
    assert ap.parse_args(["quad", "FS_THR_ENABLE"]) == ("copter", "FS_THR_ENABLE")
    assert ap.parse_args(["FS_THR_ENABLE"]) == (None, "FS_THR_ENABLE")
    # a lone vehicle word is a search, not a vehicle with an empty query
    assert ap.parse_args(["plane"]) == (None, "plane")


def test_exact_lookup_shows_values_and_docs_link(tmp_path):
    out = ask(_store(tmp_path), "fs_thr_enable")
    assert "<b>FS_THR_ENABLE</b> · Copter" in out
    assert "<code>1</code> Enabled always RTL" in out
    assert "https://ardupilot.org/copter/docs/parameters.html#fs-thr-enable" in out


def test_range_units_and_reboot(tmp_path):
    store = _store(tmp_path)
    assert "0 … 120 V (step 0.1)" in ask(store, "BATT_LOW_VOLT")
    assert "Reboot needed" in ask(store, "BATT_MONITOR")


def test_falls_back_to_other_vehicles(tmp_path):
    out = ask(_store(tmp_path), "ARSPD_USE")
    assert "· Plane" in out and "/plane/docs/" in out


def test_explicit_vehicle_only_searches_that_vehicle(tmp_path):
    out = ask(_store(tmp_path), "plane", "FS_THR_ENABLE")
    assert "No parameter called" in out and "in Plane" in out


def test_prefix_listing(tmp_path):
    out = ask(_store(tmp_path), "BATT_*")
    assert "3 parameters" in out
    assert "BATT_FS_LOW_ACT" in out and "BATT2_LOW_VOLT" not in out


def test_typo_gets_suggestions(tmp_path):
    out = ask(_store(tmp_path), "FS_THR_ENABL")
    assert "Did you mean" in out and "/param FS_THR_ENABLE" in out


def test_renamed_parameter_points_to_new_name(tmp_path):
    out = ask(_store(tmp_path), "ARMING_CHECK")
    assert "renamed to <code>ARMING_SKIPCHK</code>" in out
    assert "bit 1</code> Barometer" in out


def test_word_search_prefers_unnumbered_names(tmp_path):
    out = ask(_store(tmp_path), "low", "battery")
    assert out.index("BATT_LOW_VOLT") < out.index("BATT2_LOW_VOLT")


def test_usage_without_arguments(tmp_path):
    assert "parameter lookup" in ask(_store(tmp_path))


def test_html_is_escaped(tmp_path):
    out = ask(_store(tmp_path), "<b>hi</b>")
    assert "<b>hi</b>" not in out.replace("<b>&lt;", "")
    assert "&lt;b&gt;" in out


def test_cache_is_reused_and_survives_restart(tmp_path):
    calls = []
    store = _store(tmp_path, calls)
    ask(store, "FS_THR_ENABLE")
    ask(store, "BATT_LOW_VOLT")
    assert len(calls) == 1
    # a new store (bot restart) reads the cache file instead of downloading
    store2 = _store(tmp_path, calls)
    ask(store2, "FS_THR_ENABLE")
    assert len(calls) == 1


def test_stale_cache_is_used_when_refresh_fails(tmp_path):
    ask(_store(tmp_path), "FS_THR_ENABLE")
    old = time.time() - ap.MAX_AGE - 10
    os.utime(tmp_path / "copter.json", (old, old))
    out = ask(_store(tmp_path, fail=True), "FS_THR_ENABLE")
    assert "<b>FS_THR_ENABLE</b>" in out


def test_offline_without_cache_says_so_and_backs_off(tmp_path):
    calls = []
    store = _store(tmp_path, calls, fail=True)
    assert "Couldn't load" in ask(store, "FS_THR_ENABLE")
    n = len(calls)
    ask(store, "FS_THR_ENABLE")
    assert len(calls) == n  # no new download attempt right after a failure
