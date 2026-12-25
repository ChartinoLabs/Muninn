"""Exercise IOS-XE multicast variations using the captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show ip igmp snooping groups vlan 103 227.1.1.1 sources",
        "show ip igmp snooping groups vlan 103 227.1.1.1 hosts",
        "show ip mrm status",
        "show ip mrm int",
        "show ip mrib route summary",
        "show ip mfib active",
        "show ip pim mdt receive",
        "show ip rpf vrf blue 10.1.1.100",
        "show mpls mldp root",
        "show ip wccp web-cache detail",
    ],
)
def test_damaged_row(runtime: Muninn, command: str) -> None:
    """An unreadable row after valid data must appear in the error."""
    with pytest.raises(ParseError, match="damaged row"):
        runtime.parse(
            "iosxe", command, _capture(command) + "\n" + " " * 81 + "damaged row"
        )


def test_down_interface(runtime: Muninn) -> None:
    """Keep an unfamiliar mode and omit an unassigned address."""
    command = "show ip mrm int"
    raw = _capture(command).replace("Up", "Down").replace("10.1.1.1", "N/A")
    raw = raw.replace("Test-Sender", "Pending")
    result = runtime.parse("iosxe", command, raw)
    assert result["interfaces"]["GigabitEthernet0/0/0"] == {
        "mode": "Pending",
        "status": "Down",
    }


def test_multiple_neighbors(runtime: Muninn) -> None:
    """Preserve distinct RPF neighbors and reject duplicate routes."""
    command = "show ip mroute vrf blue static"
    raw = _capture("show ip mroute static").replace("172.16.1.0/24", "172.16.0.0/16")
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, raw)
    data = runtime.parse("iosxe", command, raw.replace("10.13", "10.14", 1))
    assert set(data["routes"]["172.16.0.0/16"]) == {"172.30.10.13", "172.30.10.14"}


def test_ssm_mapping_vrf(runtime: Muninn) -> None:
    """A VRF in the command alone adds no identifier to the output."""
    raw = _capture("show ip igmp ssm-mapping 239.1.1.1").replace("Static", "unknown")
    result = runtime.parse("iosxe", "show ip igmp vrf blue ssm-mapping 239.1.1.1", raw)
    assert result == {
        "groups": {"239.1.1.1": {"source_list": ["10.4.1.1", "10.16.2.2"]}}
    }


def test_source_collision(runtime: Muninn) -> None:
    """A repeated source under one MFIB group must never replace its rates."""
    command = "show ip mfib active"
    raw = _capture(command).replace("4.4.4.4", "2.2.2.2", 1)
    with pytest.raises(ParseError, match="Duplicate.*2.2.2.2"):
        runtime.parse("iosxe", command, raw)


def test_released_snooping_groups(runtime: Muninn) -> None:
    """Keep the original treatment of annotations and printed group types."""
    command = "show ip igmp snooping groups"
    raw = _capture(command + " vlan 11 225.0.0.1").replace("igmp", "unknown")
    raw += "\nTotal groups displayed: 1"
    result = runtime.parse("iosxe", command, raw)
    assert result["vlans"]["11"]["225.0.0.1"]["type"] == "unknown"
    with pytest.raises(ParseError, match="damaged"):
        runtime.parse("iosxe", command, raw + "\n11 225.0.damaged")


def test_group_columns(runtime: Muninn) -> None:
    """A missing port list leaves the version in its column."""
    command = "show ip igmp snooping groups vlan 11 225.0.0.1"
    raw = _capture(command).replace("Po92", "")
    group = runtime.parse("iosxe", command, raw)["vlans"]["11"]["225.0.0.1"]
    assert group == {"version": "v3", "type": "igmp", "ports": []}


def test_igmp_sources(runtime: Muninn) -> None:
    """Keep wrapped ports and separate blank timers from host counts."""
    command = "show ip igmp snooping groups vlan 103 227.1.1.1 sources"
    raw = _capture(command).replace("Tu0", "Tu0,\n             Gi1,Gi2", 1)
    raw = raw.replace("00:00:36", " " * 8, 1).replace("1/0", "---", 1)
    group = runtime.parse("iosxe", command, raw)["vlans"]["103"]["227.1.1.1"]
    assert group["ports"] == ["Tunnel0", "GigabitEthernet1", "GigabitEthernet2"]
    assert group["sources"]["192.168.1.111"] == {
        "uptime": "00:01:24",
        "ports": ["Tunnel0"],
    }
    raw = raw.split("SourceIP")[0]
    assert (
        "sources"
        not in runtime.parse("iosxe", command, raw)["vlans"]["103"]["227.1.1.1"]
    )


def test_igmp_host_columns(runtime: Muninn) -> None:
    """Keep uptime when version, expiration, and source count are absent."""
    command = "show ip igmp snooping groups vlan 103 227.1.1.1 hosts"
    raw = _capture(command).replace("IGMPv3", "--").replace("stopped", " " * 7)
    group = runtime.parse("iosxe", command, raw.rstrip()[:-1])["groups"]["227.1.1.1"]
    assert group == {
        "hosts": {"20.0.101.3": {"filter_mode": "INCLUDE", "uptime": "00:00:50"}}
    }


def test_blank_mrm_columns(runtime: Muninn) -> None:
    """Do not shift a mode into a blank address or status column."""
    command = "show ip mrm int"
    raw = _capture(command).replace("10.1.1.1", " " * 8).replace("Up", "")
    assert runtime.parse("iosxe", command, raw)["interfaces"][
        "GigabitEthernet0/0/0"
    ] == {"mode": "Test-Sender"}
    command = "show ip mrm status"
    raw = _capture(command).replace("304", "")
    report = runtime.parse("iosxe", command, raw)["reports"]["Aug  2 08:52:48"]
    assert "ehsr" not in report["10.1.1.2"]["10.1.1.1"]["10.1.1.3"]


@pytest.mark.parametrize("space", ["", "\r\n" + " " * 25])
def test_full_mrm_interface(runtime: Muninn, space: str) -> None:
    """Read the address beside or below a full-width name."""
    command = "show ip mrm int"
    name = "TwentyFiveGigE1/0/1.12345"
    raw = _capture(command).replace("GigabitEthernet0/0/0     ", name + space)
    assert (
        runtime.parse("iosxe", command, raw)["interfaces"][name]["address"]
        == "10.1.1.1"
    )


@pytest.mark.parametrize("counts", ["", "--", "N/A/N/A"])
def test_pim_wrapped_interface(runtime: Muninn, counts: str) -> None:
    """An interface can lack both an address and packet counts."""
    command = "show ip pim interface count"
    name = "HundredGigabitEthernet1/0/12"
    raw = _capture(command).split("10.1.1.3")[0] + " " * 17 + name
    raw += "\n" + " " * 42 + "X   " + counts
    assert runtime.parse("iosxe", command, raw)["interfaces"][name] == {"fs": "X"}


def test_mpls_vif_columns(runtime: Muninn) -> None:
    """Keep flags attached to the right VRF across wrapped and sparse rows."""
    command = "show ip multicast mpls vif"
    raw = _capture(command).replace("N/A", "   ")
    row = raw.splitlines()[-1].replace("vrf3001", "blue").replace("0x1", "")
    raw = raw.replace(" 0x1", "\n" + " " * 81 + "0x1") + "\n" + row
    vrfs = runtime.parse("iosxe", command, raw)["vrfs"]
    assert vrfs["vrf3001"]["Lspvif1"]["flags"] == "0x1"
    assert vrfs["blue"]["Lspvif1"] == {
        "next_hop": "0.0.0.0",
        "application": "MDT",
        "table": "3",
    }


def test_placeholder_counts(runtime: Muninn) -> None:
    """Keep the VLAN and MFIB table without fabricating missing numbers."""
    command = "show ip igmp snooping groups vlan 100 count"
    raw = _capture(command).replace("16000", "--")
    assert runtime.parse("iosxe", command, raw) == {"vlans": {"100": {}}}
    command = "show ip mfib active"
    raw = _capture(command).replace("4 kbps", "N/A kbps", 1)
    assert "threshold_kbps" not in runtime.parse("iosxe", command, raw)


def test_mdt_missing_values(runtime: Muninn) -> None:
    """Keep router IDs and group mappings when their last fields are unset."""
    command = "show ip pim vrf vrf1 mdt bgp"
    raw = _capture(command).replace("next_hop:10.1.1.1", "next_hop:--")
    groups = runtime.parse("iosxe", command, raw)["mdt_default_groups"]
    assert groups["232.2.1.4"] == {"10.1.1.1": {}}
    command = "show ip pim vrf vrf1 mdt send"
    raw = _capture(command).replace("232.2.8.0 1", "232.2.8.0")
    group = runtime.parse("iosxe", command, raw)["groups"]["225.1.8.1"]
    assert group["10.100.8.10"] == {"mdt_data_group": "232.2.8.0"}


def test_wccp_hash(runtime: Muninn) -> None:
    """Omit individual placeholders and reject extra hex after the bitmap."""
    command = "show ip wccp web-cache detail"
    raw = _capture(command).replace("128 of 256 (50.00%)", "-- of 256 (N/A%)")
    clients = runtime.parse("iosxe", command, raw)["clients"]
    assert clients["192.0.2.11"]["hash_allotment"] == {"total": 256}
    with pytest.raises(ParseError, match="bad"):
        runtime.parse("iosxe", command, raw + "\nbad")


def test_ipv6_rpf(runtime: Muninn) -> None:
    """Preserve an IPv6 neighbor and omit an unavailable metric."""
    command = "show ipv6 rpf vrf blue 2001:99:99::99"
    raw = _capture("show ipv6 rpf source").replace("Metric: 0", "Metric: --")
    lookup = runtime.parse("iosxe", command, raw)["sources"]["2001:99:99::99"]
    assert lookup["rpf_neighbor"] == "2001:99:99::99"
    assert lookup["metric_preference"] == 128
    assert "metric" not in lookup


def test_ssm_continuation_after_placeholder(runtime: Muninn) -> None:
    """Keep the next source even if the first address is missing."""
    command = "show ip igmp ssm-mapping 239.1.1.1"
    raw = _capture(command).replace("Static", "").replace("10.4.1.1", "--")
    assert runtime.parse("iosxe", command, raw)["groups"]["239.1.1.1"] == {
        "source_list": ["10.16.2.2"]
    }
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, raw + "\nDatabase: Static")


def test_rpf_placeholders(runtime: Muninn) -> None:
    """A missing neighbor is optional and duplicate fields still fail."""
    command = "show ip rpf vrf blue 10.1.1.100"
    raw = _capture(command).replace("? (10.1.1.5)", "--")
    result = runtime.parse("iosxe", command, raw)
    assert "rpf_neighbor" not in result["vrfs"]["blue"]["10.1.1.100"]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, raw + "\n  RPF neighbor: ? (10.1.1.5)")


@pytest.mark.parametrize(
    ("command", "value"),
    [
        ("show ip mrm int", "10.1.1.1"),
        ("show ip mrm status", "304"),
        ("show ip mroute static", "distance: 1"),
        ("show ip multicast mpls vif", "N/A"),
        ("show ip pim interface count", "0/0"),
        ("show ip pim vrf vrf1 mdt send", "232.2.8.0"),
        ("show ip pim mdt receive", "00:01:25"),
        ("show ip mfib active", "1500"),
        ("show ip mrib route summary", "14"),
        ("show ip igmp snooping groups vlan 103 227.1.1.1 hosts", "stopped"),
        ("show ip igmp snooping groups vlan 103 227.1.1.1 sources", "1/0"),
    ],
)
def test_multiword_placeholder(runtime: Muninn, command: str, value: str) -> None:
    """A two-word placeholder occupies the same cell as a dash."""
    raw = _capture(command)
    prefix = "distance: " if value.startswith("distance:") else ""
    dash = raw.replace(value, prefix + "--", 1)
    edited = raw.replace(value, prefix + "not set", 1)
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", command, dash
    )
