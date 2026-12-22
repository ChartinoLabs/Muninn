"""Check VRRP groups shared by IPv4 and IPv6 on IOS-XE."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from muninn.runtime import Muninn


@pytest.mark.parametrize("command", ["show vrrp all", "show vrrp detail"])
def test_vrrp_keeps_both_address_families(runtime: Muninn, command: str) -> None:
    """Group 10 on Vlan33 must retain both IPv4 and IPv6 entries."""
    case = Path(__file__).parent / "iosxe/show_vrrp/002_multiple_groups_ipv4_ipv6"
    result = runtime.parse("iosxe", command, (case / "input.txt").read_text())

    expected = json.loads((case / "expected.json").read_text())
    assert result == expected


@pytest.mark.parametrize("command", ["show vrrp all", "show vrrp detail"])
def test_vrrp_configured_priority(runtime: Muninn, command: str) -> None:
    """The long form of Configured reports the same priority as cfgd."""
    case = Path(__file__).parent / "iosxe/show_vrrp_all/001_basic"
    output = (case / "input.txt").read_text().replace("(cfgd 110)", "(Configured 110)")
    assert runtime.parse("iosxe", command, output) == json.loads(
        (case / "expected.json").read_text()
    )


def test_vrrp_numeric_state_change_reason(runtime: Muninn) -> None:
    """Keep the numeric reason printed after a colon in show vrrp all."""
    case = Path(__file__).parent / "iosxe/show_vrrp_detail/002_init_state"
    output = (
        (case / "input.txt")
        .read_text()
        .replace("State change reason is VRRP_INIT", "State change reason:7")
    )
    result = runtime.parse("iosxe", "show vrrp all", output)
    group = result["interfaces"]["GigabitEthernet0/0/2.150"]["groups"]["2"]
    assert group["address_families"]["IPv4"]["state_change_reason"] == "7"
