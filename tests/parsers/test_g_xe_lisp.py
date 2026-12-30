"""Exercise IOS-XE LISP detail layouts with edited CLI captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "iosxe"
_PUBLICATION = "show lisp 0 instance-id 11 ipv4 publication detail"
_SERVICE = "show lisp instance-id 101 ipv4"
_SERVICE_V6 = "show lisp instance-id 101 ipv6"


def _capture(command: str, case: str) -> str:
    return (_ROOT / command.replace(" ", "_") / case / "input.txt").read_text()


def test_down_locator(runtime: Muninn) -> None:
    """Omit a missing metric while retaining both locator IDs and the state."""
    raw = _capture(_PUBLICATION, "001_locator_metrics")
    raw = raw.replace("up        -                   1/11      0", "down - 1/11 -", 1)
    result = runtime.parse("iosxe", _PUBLICATION, raw)
    prefixes = result["routers"]["0"]["11"]["vrfs"]["prov1"]["prefixes"]
    locators = prefixes["0.0.0.0/0"]["publishers"]["4.2.1.1:4342"]["locators"]
    assert locators["1.3.1.1"] == {
        "priority": 1,
        "weight": 50,
        "state": "down",
        "domain_id": "1",
        "multihoming_id": "11",
    }
    assert locators["1.3.2.1"]["metric"] == 0


def test_sparse_locator_columns(runtime: Muninn) -> None:
    """A full address, blank ID pair, or absent metric must not shift columns."""
    raw = _capture(_PUBLICATION, "001_locator_metrics")
    raw = raw.replace("1.3.1.1     1/50", "192.0.2.11125/50", 1)
    raw = raw.replace("1/11      0", "1/11", 1).replace("1/11      0", "          7", 1)
    raw = raw.replace("-                   2/22      0", "21", 1)
    result = runtime.parse("iosxe", _PUBLICATION, raw)
    prefixes = result["routers"]["0"]["11"]["vrfs"]["prov1"]["prefixes"]
    locators = prefixes["0.0.0.0/0"]["publishers"]["4.2.1.1:4342"]["locators"]
    assert locators["192.0.2.11"] == {
        "priority": 125,
        "weight": 50,
        "state": "up",
        "domain_id": "1",
        "multihoming_id": "11",
    }
    assert locators["1.3.2.1"] == {
        "priority": 1,
        "weight": 50,
        "state": "up",
        "metric": 7,
    }
    assert locators["2.5.1.1"]["encap_iid"] == "21"
    assert "metric" not in locators["2.5.1.1"]


def test_source_interfaces(runtime: Muninn) -> None:
    """Keep interfaces without addresses distinct from a wrapped locator."""
    raw = _capture(_SERVICE_V6, "002_source_locator")
    raw = raw.replace(
        "Loopback0 ", "Lo0\n     Lo1 (-)\n     TenGigabitEthernet1/0/24\n     "
    )
    result = runtime.parse("iosxe", _SERVICE_V6, raw)
    service = result["routers"]["0"]["101"]["vrfs"]["red"]
    assert service["global_top_source_locators"] == {
        "Loopback0": {},
        "Loopback1": {},
        "TenGigabitEthernet1/0/24": {
            "address": "3110:3110:3110:3110:3110:3110:3110:3110"
        },
    }


def test_peer_attributes(runtime: Muninn) -> None:
    """Wrapped and missing peer attributes leave warnings and timers intact."""
    raw = _capture(_SERVICE_V6, "001_resolver_prefix_lists")
    raw = raw.replace(" prefix-list site1list", "\n    prefix-list not set", 1)
    raw = raw.replace(" domain-id 1", "\n    domain-id not set", 1)
    raw = raw.replace("domain-id 1 (never)", "domain-id (never)", 1)
    result = runtime.parse("iosxe", _SERVICE_V6, raw)
    service = result["routers"]["0"]["101"]["vrfs"]["red"]
    peer = "3120:3120:3120:3120:3120:3120:3120:3120"
    assert service["itr_map_resolvers"][peer] == {"reachable": False}
    assert service["etr_map_servers"][peer] == {"last_map_reg_sent": "never"}
    assert service["etr_map_servers"][peer.replace("3120", "3130")] == {
        "last_map_reg_sent": "never"
    }


def test_ipv6_publisher_locator(runtime: Muninn) -> None:
    """The publisher table uses the same locator columns as publication details."""
    raw = _capture("show lisp instance-id 102 ipv6 publisher address", "001_locator")
    raw = raw.replace("Encap-IID", "Encap-IID Domain-ID/MH-ID Metric")
    raw = raw.replace("up        -", "up 21 2/22 9")
    command = "show lisp instance-id 102 ipv6 publisher 22:22:22::22"
    result = runtime.parse("iosxe", command, raw)
    prefixes = result["routers"]["0"]["102"]["vrfs"]["blue"]["IPv6"]["prefixes"]
    assert prefixes["2001:172:168:1::/64"]["locators"]["2001:2:2:2::2"] == {
        "priority": 50,
        "weight": 50,
        "state": "up",
        "encap_iid": "21",
        "domain_id": "2",
        "multihoming_id": "22",
        "metric": 9,
    }


@pytest.mark.parametrize(
    ("command", "case", "original", "replacement"),
    [
        (_PUBLICATION, "001_locator_metrics", "1/11      0", "1/11 broken"),
        (_SERVICE, "002_publisher_warning", "13.13.13.13", "unreadable publisher"),
        (_SERVICE, "002_publisher_warning", "13.13.13.13", "4.4.4.4"),
        (_SERVICE_V6, "002_source_locator", "Loopback0", "bad"),
    ],
)
def test_invalid_row(
    runtime: Muninn, command: str, case: str, original: str, replacement: str
) -> None:
    """Reject damaged rows and duplicate publishers with the offending text."""
    raw = _capture(command, case).replace(original, replacement, 1)
    with pytest.raises(ParseError) as error:
        runtime.parse("iosxe", command, raw)
    assert replacement in str(error.value)
