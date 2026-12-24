"""IS-IS settings that IOS-XR prints per level, checked by editing captures."""

from pathlib import Path

import pytest

from muninn import Muninn

_ROOT = Path(__file__).parent / "cisco_iosxr"
_PER_LEVEL = (
    "Overload Bit Level-1: not configured\n"
    "  Overload Bit Level-2: configured, set\n"
    "    interarea prefixes suppressed, external prefixes suppressed\n"
    "      always set\n"
    "    set since Fri Dec 18 2026 13:54:26.123 UTC"
)


def _find(value: object, key: str) -> object:
    """Return the first value stored under a key at any depth."""
    if not isinstance(value, dict):
        return None
    if key in value:
        return value[key]
    return next((v for v in (_find(x, key) for x in value.values()) if v), None)


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show isis", "show_isis/001_basic"),
        ("show isis protocol", "show_isis_protocol/003_multiple_areas"),
        ("show protocols afi-all all", "show_protocols_afi-all_all/003_xrv9000"),
    ],
)
def test_overload_bit_by_level(runtime: Muninn, command: str, case: str) -> None:
    """One line per level replaces the single overload bit line."""
    text = (_ROOT / case / "input.txt").read_text()
    row = "Overload Bit: not configured"
    assert row in text
    result = runtime.parse("ios-xr", command, text.replace(row, _PER_LEVEL))
    assert _find(result, "overload_bit_levels") == {
        "Level-1": {"status": "not configured"},
        "Level-2": {
            "status": "configured, set",
            "suppressed_prefixes": ["interarea", "external"],
            "condition": "always set",
            "set_since": "Fri Dec 18 2026 13:54:26.123 UTC",
        },
    }
    assert _find(result, "overload_bit") is None
    assert _find(result, "maximum_metric") == "not configured"


def test_sr_mpls_heading(runtime: Muninn) -> None:
    """The label blocks can follow a heading, as in show isis."""
    text = (_ROOT / "show_protocols_afi-all_all/002_isis/input.txt").read_text()
    old = "  SRLB allocated: 0 - 0\n  SRGB not allocated"
    assert old in text
    new = (
        "  SR-MPLS:\n"
        "    SRLB allocated: 15000 - 15999\n"
        "    SRGB allocated: 16000 - 23999"
    )
    result = runtime.parse(
        "ios-xr", "show protocols afi-all all", text.replace(old, new)
    )
    assert _find(result, "srlb_start") == 15000
    assert _find(result, "srgb_end") == 23999
