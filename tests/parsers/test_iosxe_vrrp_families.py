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
    families = expected["interfaces"]["Vlan33"]["groups"]["10"]["address_families"]
    for entry in families.values():
        entry["state_duration_secs"] = pytest.approx(entry["state_duration_secs"])
    assert result == expected
