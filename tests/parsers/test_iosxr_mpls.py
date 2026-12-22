"""Exercise dual-stack variants of captured IOS-XR MPLS output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str, case: str = "001") -> str:
    directory = Path(__file__).parent / "cisco_iosxr" / command.replace(" ", "_")
    (path,) = directory.glob(f"{case}_*/input.txt")
    return path.read_text()


def test_label_attributes(runtime: Muninn) -> None:
    """Keep unfamiliar attributes with the correct label owner."""
    command = "show mpls label table detail"
    text = _capture(command, "002").replace(
        "IPv4, vers:0, default, 10.16.2.2/3", "IPv6, vers:0, blue, 2001:DB8::/128"
    )
    attributes = "pw-id=123,  remote=2001:db8::1, vc type=Ethernet"
    text = text.replace("IPv4, vers:0, , 10.106.10.10/15", f"PW, vers:2, {attributes}")
    labels = runtime.parse("ios-xr", command, text)["0"]
    assert labels["44"]["Static"]["prefix"] == "2001:DB8::/128"
    assert labels["44"]["Static"]["vrf"] == "blue"
    assert labels["16001"]["Static:lsd_test_ut"] == {
        "state": "InUse",
        "rewrite": "No",
        "kind": "PW",
        "version": 2,
        "attributes": attributes,
    }
    assert "attributes" not in labels["16001"]["LDP:lsd_test_ut"]
    assert labels["19999"]["Static"]["prefix"] == "10.4.1.3/24"


def test_ipv6_adjacency(runtime: Muninn) -> None:
    """Parse a link-local next hop alongside an IPv4 adjacency."""
    command = "show mpls label table detail"
    text = _capture(command).replace("Segment IPv4", "Segment IPv6", 1)
    text = text.replace("nh=10.1.3.1", "nh=fe80::A", 1)
    labels = runtime.parse("ios-xr", command, text)["0"]
    adj = labels["24000"]["ISIS(A):SR"]
    assert adj["next_hop"] == "fe80::A"
    assert adj["interface"] == "GigabitEthernet0/0/0/0"
    assert "attributes" not in adj
    assert labels["24001"]["ISIS(A):SR"]["next_hop"] == "10.1.3.1"


@pytest.mark.parametrize("prefix", ["2001:DB8::1/128", "::/0", "2001:db8:1::/64"])
def test_mixed_bindings(runtime: Muninn, prefix: str) -> None:
    """Separate label sets even when both prefixes have the same peers."""
    command = "show mpls ldp bindings"
    text = _capture(command).replace("10.145.95.95/32", prefix)
    text = text.replace("10.144.96.96:0", "2001:db8::6:0")
    result = runtime.parse("ios-xr", command, text)
    first = result["10.94.1.1/32"]
    assert first["local_label"] == "ImpNull"
    assert first["remote_bindings"]["2001:db8::6:0"] == "16001"
    assert result[prefix]["local_label"] == "24001"
    assert result[prefix]["remote_bindings"]["2001:db8::6:0"] == "16000"
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", command, text.replace(prefix, "2001:db8::1/129"))


def test_policy_endpoints(runtime: Muninn) -> None:
    """Keep two endpoints under one color and preserve both SID types."""
    command = "show segment-routing traffic-eng policy"
    text = _capture(command)
    ipv6 = text.replace("10.0.0.14", "2001:db8::14").replace(
        "10.0.0.11", "2001:db8::11"
    )
    ipv6 = ipv6.replace("26628", "FC00:1::A").replace("24000 [", "fc00:2::1 [")
    policies = runtime.parse("ios-xr", command, text + ipv6)["30"]
    assert policies["10.0.0.14"]["binding_sid"] == 26628
    policy = policies["2001:db8::14"]
    assert policy["binding_sid"] == "FC00:1::A"
    path = policy["candidates"]["100"]
    assert path["pce"] == "2001:db8::11"
    assert path["segments"][0].startswith("fc00:2::1 [")
    filtered = command + " color 30 endpoint ipv6 2001:db8::14"
    assert runtime.parse("ios-xr", filtered, ipv6)["30"] == {"2001:db8::14": policy}


def test_ipv6_pce_tunnel(runtime: Muninn) -> None:
    """Read IPv6 PCC, tunnel endpoints and binding SID."""
    command = "show pce lsp"
    text = _capture(command).replace("192.168.0.1", "2001:db8::1")
    text = text.replace("192.168.0.4", "2001:db8::4").replace("24013", "fc00::13")
    path = runtime.parse("ios-xr", command, text)["2001:db8::1"]["rtrA_t1"]["0"]
    assert path["source"] == "2001:db8::1"
    assert path["destination"] == "2001:db8::4"
    assert path["binding_sid"] == "fc00::13"


def test_ipv6_rsvp_hops(runtime: Muninn) -> None:
    """Keep explicit and recorded IPv6 hops in order."""
    command = "show rsvp session detail"
    text = (
        _capture(command).replace("IPv4", "IPv6").replace("17.17.17.17", "2001:db8::17")
    )
    text = text.replace("141.141.141.141", "2001:db8::141")
    text = text.replace("99.33.0.1/32", "2001:db8::1/128").replace(
        "99.33.0.1", "fe80::1"
    )
    text = text.replace("99.33.0.2", "2001:db8::2")
    result = runtime.parse("ios-xr", command, text)["IPv6-LSP"]["2001:db8::17"]
    path = result["15060"]["2001:db8::141"]["lsps"]["5"]["path"]
    assert path["incoming_address"] == "fe80::1"
    assert path["explicit_route"][0] == "Strict, 2001:db8::1/128"
    assert path["record_route"][0] == "IPv6 2001:db8::2, flags 0x0"


@pytest.mark.parametrize("brackets", [True, False])
def test_ipv6_neighbor(runtime: Muninn, brackets: bool) -> None:
    """Split ports from bracketed and unbracketed IPv6 TCP endpoints."""
    command = "show mpls ldp neighbor detail"
    text = _capture(command).replace("192.168.70.6", "2001:db8::6")
    text = text.replace("192.168.1.1", "2001:db8::1")
    text = text.replace("IPv4: (2)", "IPv6: (2)").replace("IPv6: (0)", "IPv4: (0)", 1)
    if brackets:
        text = text.replace("2001:db8::6:15332", "[2001:db8::6]:15332")
        text = text.replace("2001:db8::1:646", "[2001:db8::1]:646")
    peer = runtime.parse("ios-xr", "show mpls ldp neighbor 2001:db8::6 detail", text)[
        "2001:db8::6:0"
    ]
    assert peer["tcp_connection"] == {
        "peer_address": "2001:db8::6",
        "peer_port": 15332,
        "local_address": "2001:db8::1",
        "local_port": 646,
    }
    targeted = peer["discovery_sources"]["IPv6"]["targeted"]
    assert targeted["2001:db8::6"]["local_address"] == "2001:db8::1"


def test_ipv6_discovery(runtime: Muninn) -> None:
    """Preserve IPv6 transport addresses and targeted hellos."""
    command = "show mpls ldp discovery"
    text = _capture(command).replace("1.100.1.2", "2001:db8::2")
    text = text.replace("1.100.1.1", "2001:db8::1")
    result = runtime.parse("ios-xr", command + " 2001:db8::1", text)
    assert result["local_ldp_id"] == "2001:db8::2:0"
    target = result["targeted_hellos"]["2001:db8::2"]["2001:db8::1"]
    assert target["peers"]["2001:db8::1:0"]["hold_time_seconds"] == 90
    peers = result["vrfs"]["default"]["Bundle-Ether10"]["peers"]
    assert peers["2001:db8::1:0"]["transport_address"] == "2001:db8::1"


def test_ipv6_sync_and_restart(runtime: Muninn) -> None:
    """Keep both peer families and populated restart timers."""
    command = "show mpls ldp igp sync"
    text = _capture(command).replace("63.63.63.63", "2001:db8::63")
    peers = runtime.parse("ios-xr", command, text)["default"][
        "HundredGigabitEthernet0/0/0/0"
    ]["peers"]
    assert peers["2001:db8::63:0"] == peers["63.63.63.65:0"] == {"flags": "GR"}
    command = "show mpls ldp graceful-restart"
    address = "2001:db8:0:0:0:0:0:17"
    text = _capture(command).replace("17.17.17.17", address)
    text = text.replace("-                   -", "10 sec              1 min")
    neighbor = runtime.parse("ios-xr", command, text)["neighbors"][address]
    assert neighbor["liveness_timer"] == "10 sec"
    assert neighbor["recovery_timer"] == "1 min"


def test_discovery_address_ownership(runtime: Muninn) -> None:
    """Separate local and peer addresses on a dual-stack discovery interface."""
    command = "show mpls ldp discovery detail"
    text = _capture(command).replace("10.10.10.1;", "fe80::1;")
    text = text.replace("10.10.10.2;", "fe80::2;").replace(
        "Transport address: 141.141.141.141", "Transport address: 2001:db8::141"
    )
    result = runtime.parse("ios-xr", command, text)
    source = result["vrfs"]["default"]["HundredGigabitEthernet0/0/0/0"]
    assert source["source_address"] == "fe80::1"
    assert source["transport_address"] == "17.17.17.17"
    peer = source["peers"]["141.141.141.141:0"]
    assert peer["source_address"] == "fe80::2"
    assert peer["transport_address"] == "2001:db8::141"
