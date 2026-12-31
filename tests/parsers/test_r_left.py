"""Check alternate command spellings and edits to the captured tables."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent
_SHIELD = "show platform software live-protect shield"


@pytest.mark.parametrize(
    "case",
    [
        "show_controller_VDSL_0_0_0/001_partial",
        "show_controller_VDSL_0_2_0/001_vdsl2",
        "show_controller_VDSL_0_2_0/002_adsl2",
        "show_controller_VDSL_0_0_0_local/001_sfp",
    ],
)
def test_vdsl_alias(runtime: Muninn, case: str) -> None:
    """Both spellings preserve the same fields, including tab-separated readings."""
    directory = _ROOT / "iosxe" / case
    command = (directory.parent / "command.txt").read_text().strip()
    plural = command.replace("controller VDSL", "controllers vdsl")
    text = (directory / "input.txt").read_text()
    assert runtime.parse("iosxe", plural, text) == runtime.parse("iosxe", command, text)


def test_lsp_detail_down(runtime: Muninn) -> None:
    """Accept the detail echo and keep the same result as extensive."""
    directory = _ROOT / "juniper_junos/show_mpls_lsp_name_test_lsp_01_detail"
    command = (directory / "command.txt").read_text().strip()
    text = (directory / "001_transit/input.txt").read_text()
    text = text.replace("LSPstate: Up", "LSPstate: Down").replace(
        "Up 1, Down 0", "Up 0, Down 1"
    )
    result = runtime.parse("junos", command, f"user@mx> {command}\n{text}")
    assert result == runtime.parse(
        "junos", command.replace("detail", "extensive"), text
    )
    sessions = result["directions"]["Transit"]["sessions"]
    assert sessions["10.49.194.125"]["10.49.194.127"]["test_lsp_01"]["state"] == "Down"


def _shields() -> str:
    directory = _ROOT / "iosxe" / _SHIELD.replace(" ", "_")
    return (directory / "001_mixed_modes/input.txt").read_text()


@pytest.mark.parametrize("missing", ["  ", "N/A", "not set", "NA", "not applicable"])
def test_shield_counts(runtime: Muninn, missing: str) -> None:
    """A missing count leaves the other columns and printed total intact."""
    text = _shields().replace("Enforcement", "Suspended  ", 1).replace("25", missing, 1)
    result = runtime.parse("iosxe", _SHIELD, text)
    assert result["shields"]["cve-2026-30001-v01"] == {
        "mode": "Suspended",
        "monitoring_hits": 3,
        "total_hits": 28,
    }


@pytest.mark.parametrize(
    ("name", "gap"),
    [
        ("cve-2026-123456789-v01", ""),
        ("cve-2026-1234567890123456789012-v01", " "),
        ("cve-2026-1234567890123456789012-v01", "\n" + " " * 22),
    ],
)
def test_long_shield_id(runtime: Muninn, name: str, gap: str) -> None:
    """A full or wrapped ID must leave the mode and sparse hit columns intact."""
    text = (
        _shields().replace("cve-2026-30001-v01    ", name + gap).replace("28 ", "   ")
    )
    result = runtime.parse("iosxe", _SHIELD, text)
    assert result["shields"][name] == {
        "mode": "Enforcement",
        "enforcing_hits": 25,
        "monitoring_hits": 3,
    }


def test_shield_garbage(runtime: Muninn) -> None:
    """Two stray words cannot stand in for a shield row."""
    with pytest.raises(ParseError, match="unreadable-data row"):
        runtime.parse("iosxe", _SHIELD, _shields() + "\nunreadable-data row")


@pytest.mark.parametrize(
    ("old", "new"), [("25", "unreadable"), ("30001-v02", "30001-v01")]
)
def test_invalid_shield_row(runtime: Muninn, old: str, new: str) -> None:
    """Identify a malformed counter or a repeated shield ID."""
    with pytest.raises(ParseError, match=new):
        runtime.parse("iosxe", _SHIELD, _shields().replace(old, new))
