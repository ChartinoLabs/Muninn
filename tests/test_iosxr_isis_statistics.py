"""Regression tests for IOS-XR IS-IS statistics."""

import json
from pathlib import Path

from muninn import Muninn

CAPTURE = Path(__file__).parent / "parsers/cisco_iosxr/show_isis_statistics/001_basic"


def test_mgmteth_first_preserves_instance_statistics() -> None:
    """Keep the first interface's Level-2 counters separate from the instance's."""
    raw = (CAPTURE / "input.txt").read_text()
    expected = json.loads((CAPTURE / "expected.json").read_text())["instances"]["64512"]

    source = "TenGigE0/0/0/21.20"
    management = "MgmtEth0/RP0/CPU0/0"
    block = raw[raw.index(source) :].split("\n\n", 1)[0].rstrip()
    copy = block.replace(source, management, 1)
    raw = raw.replace("Loopback0", f"{copy}\n\nLoopback0", 1)

    instance = Muninn().parse("ios-xr", "show isis statistics", raw)["instances"][
        "64512"
    ]
    assert (
        instance["interfaces"][management]
        == expected["interfaces"]["TenGigabitEthernet0/0/0/21.20"]
    )
    assert instance["levels"]["2"] == expected["levels"]["2"]
