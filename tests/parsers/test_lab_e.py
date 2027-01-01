"""Check IOS-XR policy counter ownership across class boundaries."""

import json
import re
from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_CASE = (
    Path(__file__).parent
    / "cisco_iosxr/show_policy-map_interface_GigabitEthernet0_0_0_0/001_child_policies"
)
_INTERFACE = "GigabitEthernet0/0/0/0"
_COMMAND = f"show policy-map interface {_INTERFACE}"


@pytest.mark.parametrize(
    ("direction", "policy", "child"),
    [
        ("input", "", ""),
        ("input", "CAP-IN-CHILD", "CAP-VOICE"),
        ("input", "CAP-IN-CHILD", "class-default"),
        ("output", "", ""),
        ("output", "CAP-CHILD-Q", "CAP-VOICE"),
        ("output", "CAP-CHILD-Q", "CAP-DATA"),
        ("output", "CAP-CHILD-Q", "class-default"),
    ],
)
def test_matched_packets(
    runtime: Muninn, direction: str, policy: str, child: str
) -> None:
    """Changing one packet count must leave every other statistic intact."""
    expected = json.loads((_CASE / "expected.json").read_text())
    stats = expected["interfaces"][_INTERFACE][direction]["classes"]["class-default"]
    heading = f"{_INTERFACE} {direction}:"
    if child:
        heading = f"Policy {policy} Class {child}"
        stats = stats["child_policies"][policy][child]
    stats["traffic"]["matched"]["packets"] = 1234

    before, marker, after = (_CASE / "input.txt").read_text().partition(heading)
    edited = re.sub(r"(Matched\s*:\s*)\d+/", r"\g<1>1234/", after, count=1)
    assert runtime.parse("ios-xr", _COMMAND, before + marker + edited) == expected


@pytest.mark.parametrize(
    "heading",
    [
        "    Policy grandchild Class CAP-VOICE",
        "  Policy CAP-CHILD-Q Class CAP-VOICE Policy grandchild Class CAP-VOICE",
        "  Policy unknown",
        "  Unknown policy Class CAP-DATA",
        "    Class nested",
        "    Policy CAP-CHILD-Q Policy grandchild Class voice:1",
        "    Unknown policy Class voice:1",
        "    Service Policy grandchild",
        "    Nested policy statistics",
        "    Policy: nested Class: voice",
    ],
)
def test_unrecognized_heading(runtime: Muninn, heading: str) -> None:
    """Skip an unsupported block and resume at the next direct child."""
    raw = (_CASE / "input.txt").read_text()
    sibling = "  Policy CAP-CHILD-Q Class CAP-DATA"
    extra = f"{heading}\n        Matched : 999/1000 1\n"
    edited = raw.replace(sibling, extra + sibling)
    assert runtime.parse("ios-xr", _COMMAND, edited) == runtime.parse(
        "ios-xr", _COMMAND, raw
    )


@pytest.mark.parametrize("heading", ["Unknown policy Class voice:1", "Policy unknown"])
def test_unknown_first_child(runtime: Muninn, heading: str) -> None:
    """A new child heading cannot credit a queue to the parent."""
    raw = (_CASE / "input.txt").read_text()
    first = "  Policy CAP-CHILD-Q Class CAP-VOICE"
    extra = f"  {heading}\n      Queue ID : 45\n"
    edited = raw.replace(first, extra + first)
    assert runtime.parse("ios-xr", _COMMAND, edited) == runtime.parse(
        "ios-xr", _COMMAND, raw
    )


def test_duplicate_child_class(runtime: Muninn) -> None:
    """A second class with the same key cannot overwrite the first."""
    raw = (_CASE / "input.txt").read_text()
    with pytest.raises(ParseError, match="Duplicate policy class.*CAP-VOICE"):
        runtime.parse("ios-xr", _COMMAND, raw.replace("CAP-DATA", "CAP-VOICE"))


def test_unreadable_child_counter(runtime: Muninn) -> None:
    """Report the offending child counter with its label and value."""
    raw = (_CASE / "input.txt").read_text()
    edited = re.sub(r"(Queue\(conform\)\s*:\s*)0/0", r"\g<1>bad/0", raw, count=1)
    with pytest.raises(ParseError, match=r"Queue\(conform\).*bad/0"):
        runtime.parse("ios-xr", _COMMAND, edited)


@pytest.mark.parametrize(
    "notice", ["Policy statistics are enabled", "All Class counters are approximate"]
)
def test_policy_notice(runtime: Muninn, notice: str) -> None:
    """An informational line must not end a parent or child class."""
    raw = (_CASE / "input.txt").read_text()
    edited = raw.replace(
        "Classification statistics", f"{notice}\n  Classification statistics"
    )
    assert runtime.parse("ios-xr", _COMMAND, edited) == runtime.parse(
        "ios-xr", _COMMAND, raw
    )


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("Class class-default", "  Class class-default"),
        ("Class cap", "Class cap\n  Policy statistics"),
    ],
)
def test_flat_class_boundary(runtime: Muninn, old: str, new: str) -> None:
    """Indentation and short notices must preserve the released flat result."""
    case = _CASE.parents[1] / "show_policy-map_interface_TenGigE0_2_0_3"
    raw = next(case.glob("*/input.txt")).read_text()
    command = "show policy-map interface TenGigE0/2/0/3"
    edited = raw.replace(old, new)
    assert runtime.parse("ios-xr", command, edited) == runtime.parse(
        "ios-xr", command, raw
    )


@pytest.mark.parametrize("reading", ["123/456", "123/456 --", "--"])
def test_child_counter_placeholders(runtime: Muninn, reading: str) -> None:
    """Keep a reported packet and byte pair even without a rate."""
    raw = (_CASE / "input.txt").read_text()
    edited = re.sub(r"Queue\(conform\).*", f"Queue(conform) : {reading}", raw, count=1)
    expected = json.loads((_CASE / "expected.json").read_text())
    parent = expected["interfaces"][_INTERFACE]["output"]["classes"]["class-default"]
    traffic = parent["child_policies"]["CAP-CHILD-Q"]["CAP-VOICE"]["traffic"]
    if reading == "--":
        del traffic["queue_conform"]
    else:
        traffic["queue_conform"] = {"packets": 123, "bytes": 456}
    assert runtime.parse("ios-xr", _COMMAND, edited) == expected
