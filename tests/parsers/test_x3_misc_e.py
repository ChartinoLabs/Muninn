"""Exercise IOS-XE DLEP, AP, and flow edge cases with edited captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_TABLE = "show flow monitor M1 cache sort highest counter bytes long top 5 format table"
_VPN = (
    "show flow monitor SDWAN cache filter interface input Hu0/1/2.5 "
    "ipv4 source address 121.0.5.2"
)


def _capture(command: str, case: str = "001_*") -> str:
    folder = command.replace(" ", "_").replace("/", "_")
    return next(
        (Path(__file__).parent / "iosxe" / folder).glob(f"{case}/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    ("cmd", "token"),
    [
        ("show dlep config TenGigabitEthernet0/0/0", "Discovery interval"),
        ("show dlep neighbors", "SID=2182"),
        ("show fabric ap summary", "78bc.1a49.9e34"),
        ("show fabric ap summary", "110.201.2.153"),
        ("show fips authorization-key", "Stored key"),
        (_VPN, "counter bytes drop long"),
        (_TABLE, "9144"),
        ("show flow monitor A1 cache sort application name top 2", "flow direction"),
    ],
)
def test_bad_row(runtime: Muninn, cmd: str, token: str) -> None:
    """Reject a malformed row even when the remaining data looks valid."""
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", cmd, _capture(cmd).replace(token, "unreadable", 1))


def test_dlep_interface(runtime: Muninn) -> None:
    """Allow partial neighbor details and reject a duplicate SID."""
    cmd = "show dlep neighbors Te0/0/0"
    raw = _capture("show dlep neighbors").replace("TenGigabitEthernet", "Te")
    result = runtime.parse("iosxe", cmd, raw.split("Supported Metrics:")[0])
    block = result["blocks"]["TenGigabitEthernet0/0/0"]
    assert block["socket"] == 0 and "RLQ RX Metric" not in block["neighbors"]["2181"]
    with pytest.raises(ParseError, match="2181"):
        runtime.parse("iosxe", cmd, raw.replace("2182", "2181"))


def test_ap_state(runtime: Muninn) -> None:
    """Keep new state text and omit an unavailable location."""
    cmd = "show fabric ap summary"
    raw = _capture(cmd).replace("Registered", "Down").replace("default location", "--")
    ap = runtime.parse("iosxe", cmd, raw)["aps"]["AP78BC.1A49.9E34"]
    assert ap["state"] == "Down" and "location" not in ap
    with pytest.raises(ParseError, match="AP78BC"):
        runtime.parse("iosxe", cmd, raw + "\n" + raw.splitlines()[4])


def test_vpn_identity(runtime: Muninn) -> None:
    """The same transport endpoints can appear in different VPNs."""
    raw = _capture(_VPN).replace("1026", "1025")
    with pytest.raises(ParseError, match="1025"):
        runtime.parse("iosxe", _VPN, raw)
    raw = raw.replace("IP VPN ID:                            5", "IP VPN ID: 6", 1)
    assert set(runtime.parse("iosxe", _VPN, raw)["vpn_flows"]) == {"5", "6"}


def test_sorted_flows(runtime: Muninn) -> None:
    """Keep later columns aligned when a counter is unavailable."""
    raw = _capture(_TABLE)
    row = raw.splitlines()[6]
    edited = raw.replace(row, row.replace("9144", "    ", 1))
    flow = runtime.parse("iosxe", _TABLE, edited)["flows"][0]
    assert "long_bytes" not in flow and flow["long_packets"] == 18
    with pytest.raises(ParseError, match="100.20.0.84"):
        runtime.parse("iosxe", _TABLE, raw + "\n" + row)
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", _TABLE + " | include Input", raw)


@pytest.mark.parametrize("order", ["", "lowest "])
@pytest.mark.parametrize(
    "key",
    [
        "counter bytes layer2 long",
        "counter packets long",
        "datalink dot1q priority",
        "datalink dot1q vlan input",
        "datalink ethertype",
        "flow direction",
        "ipv4 source address",
        "ipv4 ttl",
        "ipv6 destination address",
        "ipv6 protocol",
        "timestamp absolute last",
        "transport tcp flags",
        "transport source-port",
    ],
)
def test_table_variants(runtime: Muninn, order: str, key: str) -> None:
    """The monitor determines the columns independently of the sort key."""
    cmd = f"show flow monitor uplink cache sort {order}{key} top 5 format table"
    assert runtime.parse("iosxe", cmd, _capture(_TABLE))["top_flows"] == 5


def test_released_dlep(runtime: Muninn) -> None:
    """Both spellings still accept extra headings and partially populated fields."""
    cmd = "show dlep neighbor"
    raw = _capture(cmd)
    edited = "Preamble\n" + raw.replace("Addresses:", "Other heading:\n  Addresses:")
    edited = edited.replace(" Sock=0", "").replace(
        "250 microseconds", "-- microseconds"
    )
    edited = edited.replace("FE80::8AFC:5DFF:FE32:B00", "").replace(
        "100000000 bps", "bps"
    )
    result = runtime.parse("iosxe", cmd, edited)
    assert runtime.parse("iosxe", cmd + "s", edited) == result
    block = result["blocks"]["TenGigabitEthernet0/0/0"]
    assert block["local_ip"] == "21.21.21.119:22121" and "socket" not in block
    neighbor = block["neighbors"]["2181"]
    assert neighbor["dlep_remote_ip"] == "21.21.21.111"
    assert (
        not {"dlep_remote_ipv6_ll", "Latency Metric", "CDR RX Metric"} & neighbor.keys()
    )


@pytest.mark.parametrize("wrap", ["", "\n" + " " * 16])
def test_sparse_fabric_ap(runtime: Muninn, wrap: str) -> None:
    """A wrapped AP name and a blank country keep the location and IP intact."""
    cmd = "show fabric ap summary"
    name = "campus-north-building-4-floor-3-room-10"
    raw = _capture(cmd).replace("AP78BC.1A49.9E34", name + wrap)
    raw = raw.replace(": 2", ": --").replace("US", "  ")
    raw = raw.replace("default location", "Building 2  East")
    raw = raw.replace("110.201.2.153", "2001:db8:1111:2222::1234").replace(
        "Registered", ""
    )
    result = runtime.parse("iosxe", cmd, raw)
    ap = result["aps"][name]
    assert "number_of_fabric_ap" not in result and "country" not in ap
    assert ap["location"] == "Building 2  East" and "state" not in ap
    assert ap["ip_address"] == "2001:db8:1111:2222::1234"


def test_unfiltered_cache(runtime: Muninn) -> None:
    """Extra labels in a released cache capture do not select the filter parser."""
    cmd = "show flow monitor fnf cache"
    raw = _capture(cmd)
    extra = (
        "\nIP VPN ID: 2\nFLOW CTS SRC GROUP TAG: 1"
        "\nMatched 3 flows\nFlows not added: --"
    )
    assert runtime.parse("iosxe", cmd, raw + extra) == runtime.parse("iosxe", cmd, raw)


def test_filtered_rows(runtime: Muninn) -> None:
    """Check a blank packet count and identify bad data after a VPN total."""
    cmd = (
        "show flow monitor M1_output cache filter ipv4 source address "
        "100.1.1.123 ipv4 destination address 200.1.1.123 format table"
    )
    raw = (
        _capture(cmd).replace("Tw1/0/25", "GigabitEthernet1/0/25").replace("13978", "")
    )
    flows = runtime.parse("iosxe", cmd, raw)["cts_output_flows"]
    groups = flows["100.1.1.123"]["200.1.1.123"]["GigabitEthernet1/0/25"]
    assert groups["100"]["0"]["61"] == {"ip_version": 4, "ip_ttl": 64}
    with pytest.raises(ParseError, match="garbage"):
        runtime.parse("iosxe", _VPN, _capture(_VPN) + "\ngarbage row")


def test_blank_ethertype(runtime: Muninn) -> None:
    """A blank first column must not shift the VLANs or MAC addresses."""
    cmd = (
        "show flow monitor M1 cache sort highest datalink mac source address "
        "input top 15 format table"
    )
    raw = _capture(cmd).replace("0xFFFF", "      ", 1)
    flow = runtime.parse("iosxe", cmd, raw)["flows"][0]
    assert "ethertype" not in flow and flow["vlan_input"] == 509
    assert flow["mac_destination_input"] == "0000.0000.000F"
