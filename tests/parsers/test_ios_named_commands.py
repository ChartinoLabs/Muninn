"""Exercise boundaries of the IOS and IOS-XE named policy and ACL commands."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError
from muninn.exceptions import ParserNotFoundError


@pytest.mark.parametrize("os", ["ios", "iosxe"])
@pytest.mark.parametrize("command", ["show access-lists", "show ip access-lists"])
@pytest.mark.parametrize(("count", "suffix"), [(1, "match"), (17, "matches")])
def test_acl_activity(
    runtime: Muninn, os: str, command: str, count: int, suffix: str
) -> None:
    """Changing schedule state and match counts must preserve configured text."""
    folder = Path(__file__).parent / os / "show_access-lists_LAB-ACL/001_named"
    raw = (folder / "input.txt").read_text()
    active = raw.replace("(inactive)", f"(active) ({count} {suffix})")
    selected = f"{command} LAB-ACL"
    before = runtime.parse(os, selected, raw)["access_lists"]["LAB-ACL"]
    after = runtime.parse(os, selected, active)["access_lists"]["LAB-ACL"]
    rule = after["entries"]["25"]
    assert rule["line"] == before["entries"]["25"]["line"]
    assert rule["matches"] == count
    assert rule["parsed"]["time_range"] == {"name": "LAB-WINDOW", "status": "active"}


@pytest.mark.parametrize(
    ("os", "port"), [("ios", "GigabitEthernet0/2"), ("iosxe", "Ethernet0/2")]
)
def test_unattached_policy(runtime: Muninn, os: str, port: str) -> None:
    """A port heading alone means no input policy, while extra text needs parsing."""
    command = f"show policy-map interface {port} input"
    with pytest.raises(EmptyOutputError):
        runtime.parse(os, command, f" {port} \n")
    with pytest.raises(ParseError):
        runtime.parse(os, command, f" {port} \nunknown policy format")


@pytest.mark.parametrize("os", ["ios", "iosxe"])
@pytest.mark.parametrize(
    "command",
    [
        "show access-lists LAB-ACL extra",
        "show ip access-lists 23 extra",
        "show policy-map interface Gi0/1 input extra",
    ],
)
def test_command_boundaries(runtime: Muninn, os: str, command: str) -> None:
    """The named forms cannot consume additional command tokens."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse(os, command, "unexpected output")
