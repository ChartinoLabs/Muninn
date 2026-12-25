"""Edge cases based on IOS-XE multihoming and L2VPN SD-WAN captures."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError

_SUMMARY = "show l2vpn evpn all-active-mh summary"
_BINDINGS = "show l2vpn evpn all-active-mh mac ip"
_VLANS = "show l2vpn evpn esi-mlag vlan brief"
_SDWAN = "show l2vpn sdwan all"


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "row"),
    [(_SUMMARY, 12), (_BINDINGS, 3), (_VLANS, 3), (_SDWAN, 8)],
)
def test_invalid_and_duplicate_rows(runtime: Muninn, command: str, row: int) -> None:
    """Reject a damaged row or a repeated key in the middle of a table."""
    lines = _capture(command).splitlines()
    lines.insert(row, lines[row - 1])
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, "\n".join(lines))
    lines[row] = "unreadable row"
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, "\n".join(lines))


def test_down_neighbor(runtime: Muninn) -> None:
    """Keep a dotted ASN and a text state without inferring a prefix count."""
    output = _capture(_SUMMARY).replace("65034", "1.101").replace("2560", "Admin Down")
    output = output.replace(", Source Interface : Loopback1", "")
    bgp = runtime.parse("iosxe", _SUMMARY, output)["bgp"]
    assert bgp["asn"] == "1.101"
    assert bgp["neighbors"]["10.0.1.13"] == {
        "state": "Admin Down",
        "up_down": "00:22:25",
    }


def test_vlan_alias(runtime: Muninn) -> None:
    """Both VLAN commands preserve unfamiliar states and omit unavailable counts."""
    output = _capture(_VLANS).replace("21400", "N/A").replace("Established", "On hold")
    alias = "show l2vpn evpn all-active-mh vlan brief"
    result = runtime.parse("iosxe", _VLANS, output)
    assert result == runtime.parse("iosxe", alias, output)
    assert result["vlans"]["1400"] == {
        "local_mac": 2,
        "remote_mac": 0,
        "state": "On hold",
    }


def test_down_transport(runtime: Muninn) -> None:
    """An unavailable label does not remove the transport or its DF value."""
    output = _capture(_SDWAN).replace("UP ", "DOWN ").replace("1039   N/A", "-   Yes")
    instance = runtime.parse("iosxe", _SDWAN, output)["instances"]["1001"]
    sites = instance["virtual_circuits"]["1001"]["remote_sites"]
    assert sites["603"]["6.0.0.3"]["gold"] == {
        "status": "DOWN",
        "up_down": "2d04h",
        "encapsulation": "ipsec",
        "df": "Yes",
    }


def test_sparse_vlan(runtime: Muninn) -> None:
    """A blank local count and absent state must leave the remote count in place."""
    output = _capture(_VLANS).replace("2         0          Established", "          7")
    assert runtime.parse("iosxe", _VLANS, output)["vlans"]["1400"] == {
        "vni": 21400,
        "remote_mac": 7,
    }


@pytest.mark.parametrize(
    "tail",
    ["Port-channel1:99", "Port-channel1:99\n" + " " * 67],
)
def test_binding_interface(runtime: Muninn, tail: str) -> None:
    """Keep a full or wrapped interface separate from the optional neighbor."""
    output = _capture(_BINDINGS).replace("Po5:1400        ", tail, 1)
    output = output.replace("Po6:1400        10.0.1.14", "Po6:1400")
    vlan = runtime.parse("iosxe", _BINDINGS, output)["vlans"]["1400"]
    assert vlan["0020.0100.0001"]["103.10.0.97"] == {
        "interface": "Port-channel1:99",
        "neighbor_ip": "10.0.1.14",
    }
    assert vlan["0025.0100.0001"]["103.10.0.250"] == {"interface": "Port-channel6:1400"}


def test_partial_summary(runtime: Muninn) -> None:
    """Distinguish unprinted sections from the printed empty table in the idle case."""
    output = (
        _capture(_SUMMARY)
        .replace("2560,", "2560   ,")
        .replace(", Up/Down : 00:22:25", "")
    )
    summary = runtime.parse("iosxe", _SUMMARY, output.split("Interface       ")[0])
    assert "interfaces" not in summary
    assert summary["bgp"]["neighbors"]["10.0.1.13"] == {
        "prefixes_received": 2560,
        "source_interface": "Loopback1",
    }
    partial = "\n".join(output.splitlines()[2:])
    assert "bgp" not in runtime.parse("iosxe", _SUMMARY, partial)
    placeholder = "BGP is unknown\n" + partial
    assert "bgp" not in runtime.parse("iosxe", _SUMMARY, placeholder)


@pytest.mark.parametrize("separator", ["", "\n" + " " * 16])
def test_sparse_segments(runtime: Muninn, separator: str) -> None:
    """Handle a full interface column, a missing state, and a blank ESI."""
    output = _capture(_SUMMARY).replace(
        "Po6             ", "Port-channel1001" + separator
    )
    output = output.replace("0600 Ready", "0600").replace(
        "0170.1F53.9AB0.8000.0500", " " * 24
    )
    assert runtime.parse("iosxe", _SUMMARY, output)["interfaces"] == {
        "Port-channel1001": {"esi": "0150.F722.D491.0000.0600"},
        "Port-channel5": {"state": "Ready"},
    }


@pytest.mark.parametrize(
    ("command", "label"),
    [(_SUMMARY, "Total MAC Count"), (_SDWAN, "VPN Type")],
)
def test_duplicate_placeholder(runtime: Muninn, command: str, label: str) -> None:
    """Reject duplicate labels even when the first value is a placeholder."""
    output = _capture(command).replace(label, f"{label} : -\n{label}", 1)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output)


@pytest.mark.parametrize("df", ["N/A", ""])
def test_sparse_transports(runtime: Muninn, df: str) -> None:
    """A two-word status cannot occupy the blank timer or shift later fields."""
    output = _capture(_SDWAN).replace("UP           2d04h", "Admin Down        ")
    output = output.replace("1039   N/A", "       Yes", 1).replace("N/A", df)
    vc = runtime.parse("iosxe", _SDWAN, output)["instances"]["1001"]["virtual_circuits"]
    transports = vc["1001"]["remote_sites"]["603"]["6.0.0.3"]
    assert transports == {
        "gold": {"status": "Admin Down", "encapsulation": "ipsec", "df": "Yes"},
        "blue": {"status": "Admin Down", "encapsulation": "ipsec", "label": 1039},
    }


@pytest.mark.parametrize("separator", ["", "\n" + " " * 65])
def test_long_color(runtime: Muninn, separator: str) -> None:
    """Read encapsulation after a transport color fills its column or wraps."""
    output = _capture(_SDWAN).replace(
        "gold            ", "private-ethernet" + separator
    )
    vc = runtime.parse("iosxe", _SDWAN, output)["instances"]["1001"]["virtual_circuits"]
    transports = vc["1001"]["remote_sites"]["603"]["6.0.0.3"]
    assert transports["private-ethernet"]["encapsulation"] == "ipsec"


def test_partial_circuit(runtime: Muninn) -> None:
    """A missing status or pseudoport must not affect the following circuit."""
    output = _capture(_SDWAN).replace("1001 UP", "1001")
    output = output.replace("HundredGigE0/1/4 service instance 1001", "N/A")
    output = output.replace(" service instance 1002", "\n        service instance 1002")
    instances = runtime.parse("iosxe", _SDWAN, output)["instances"]
    first = instances["1001"]["virtual_circuits"]["1001"]
    assert "status" not in first and "local_pseudoports" not in first
    second = instances["1002"]["virtual_circuits"]["1002"]
    assert (
        second["local_pseudoports"]["HundredGigabitEthernet0/1/4"]["service_instance"]
        == 1002
    )


def test_empty_site_table(runtime: Muninn) -> None:
    """Keep the site when its transport table has no entries."""
    rows = _capture(_SDWAN).splitlines()
    del rows[7:9]
    instances = runtime.parse("iosxe", _SDWAN, "\n".join(rows))["instances"]
    assert instances["1001"]["virtual_circuits"]["1001"]["remote_sites"] == {"603": {}}
