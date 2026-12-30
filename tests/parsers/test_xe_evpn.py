"""Edge cases based on the IOS-XE EVPN captures."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError, ParserNotFoundError


def _capture(command: str, case: str = "001") -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "suffix",
    [
        "summary",
        "evi detail",
        "mac detail",
        "mac ip detail",
        "mac summary",
        "mac ip summary",
        "ethernet-segment",
        "ethernet-segment detail",
        "default-gateway",
        "capabilities",
    ],
)
def test_unreadable_row(runtime: Muninn, suffix: str) -> None:
    """A bad row after valid data must surface as an error."""
    command = f"show l2vpn evpn {suffix}"
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, _capture(command) + "\nbroken row")


def test_incomplete_evi(runtime: Muninn) -> None:
    """A down instance can end before the VLAN section."""
    command = "show l2vpn evpn evi detail"
    output = _capture(command).split("  Vlan:")[0].replace("Established", "Admin Down")
    entry = runtime.parse("iosxe", "show l2vpn evpn evi 1 detail", output)["evis"]["1"]
    assert entry["state"] == "Admin Down"
    assert "vlans" not in entry


def test_summary_asdot(runtime: Muninn) -> None:
    """Keep dotted AS numbers and unfamiliar states."""
    command = "show l2vpn evpn summary"
    output = _capture(command).replace("ASN 1,", "ASN 1.101,").replace("UP", "Down")
    result = runtime.parse("iosxe", command, output)
    assert result["bgp"]["asn"] == "1.101"
    assert result["connectivity_to_core"] == "Down"


def test_repeated_evi(runtime: Muninn) -> None:
    """Two VLANs in one EVI survive, and a duplicate VLAN raises."""
    command = "show l2vpn evpn mac summary"
    output = _capture(command).replace("2     12", "1     12")
    evis = runtime.parse("iosxe", command, output)["evis"]
    assert set(evis["1"]["vlans"]) == {"11", "12"}
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output.replace("1     12", "1     11"))


def test_filtered_binding(runtime: Muninn) -> None:
    """Only route filters supported by captures."""
    command = "show l2vpn evpn mac ip bridge-domain 11 remote summary"
    output = _capture("show l2vpn evpn mac ip summary", "003")
    result = runtime.parse("iosxe", command, output)
    assert result["evis"]["1"]["bridge_domains"]["11"]["remote"] == 4
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command.replace("remote", "address"), output)


def test_missing_wait_time(runtime: Muninn) -> None:
    """Omit an unavailable value even when its unit is printed."""
    command = "show l2vpn evpn ethernet-segment detail"
    output = _capture(command).replace("3 seconds", "- seconds")
    segments = runtime.parse("iosxe", command, output)["ethernet_segments"]
    assert all("df_election_wait_time_seconds" not in s for s in segments.values())


def test_invalid_continuation(runtime: Muninn) -> None:
    """Reject a malformed wrapped hop between two recognized fields."""
    command = "show l2vpn evpn mac ip detail"
    output = _capture(command).replace("V:20103 ABCD:1::3", "V:20103 broken")
    with pytest.raises(ParseError, match="V:20103 broken"):
        runtime.parse("iosxe", command, output)


def test_prompts(runtime: Muninn) -> None:
    """Only a final prompt can follow the data."""
    command = "show l2vpn evpn capabilities"
    output = _capture(command)
    wrapped = f"PE1# {command}\n{output}\nPE1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, output
    )
    with pytest.raises(ParseError, match="PE1#"):
        runtime.parse("iosxe", command, wrapped + "\nmore output")


def test_gateway_columns(runtime: Muninn) -> None:
    """Keep an empty status and VLAN separate from the identifying fields."""
    command = "show l2vpn evpn default-gateway"
    output = (
        _capture(command).replace("  Y   ", "      ").replace("201   a0", "      a0")
    )
    ip = "2001:db8:abcd:abcd:abcd:abcd:abcd:1234"
    output = output.replace("2001:DB8:201::201         ", ip + "\n" + " " * 32)
    entries = runtime.parse("iosxe", command, output)["evis"]["1"]
    assert entries["192.168.1.201"]["a0f8.4910.bccc"] == {"VLAN201": {}}
    assert entries[ip]["380e.4d9b.6a48"] == {"10.2.2.20": {"vlan": 201}}
    with pytest.raises(ParseError):
        runtime.parse("iosxe", command, output.replace("Vl201", ""))


def test_segment_columns(runtime: Muninn) -> None:
    """Handle blank DF time or SH label and a wrapped port."""
    command = "show l2vpn evpn ethernet-segment"
    output = (
        _capture(command).replace("3       16", "        16").replace("3       17", "3")
    )
    segments = runtime.parse("iosxe", command, output)["ethernet_segments"]
    older = output.replace("Redundancy", "Redundency")
    assert runtime.parse("iosxe", command, older)["ethernet_segments"] == segments
    first, second = segments.values()
    assert first["sh_label"] == 16 and "df_time" not in first
    assert second["df_time"] == 3 and "sh_label" not in second
    wrapped = _capture(command).replace(
        "Et0/2      ", "GigabitEthernet1/0/1\n" + " " * 36
    )
    first = next(
        iter(runtime.parse("iosxe", command, wrapped)["ethernet_segments"].values())
    )
    assert first["port"] == "GigabitEthernet1/0/1"


@pytest.mark.parametrize("suffix", ["mac summary", "mac ip summary"])
def test_sparse_counts(runtime: Muninn, suffix: str) -> None:
    """Preserve column alignment in both a row and the total."""
    command = f"show l2vpn evpn {suffix}"
    output = _capture(command).splitlines()
    for i in (2, 5):
        output[i] = output[i][:23] + " " * 11 + "7"
    result = runtime.parse("iosxe", command, "\n".join(output))
    assert result["total"] == {"local": 7}
    assert result["evis"]["1"]["vlans"]["11"] == {"ether_tag": 0, "local": 7}


def test_summary_placeholders(runtime: Muninn) -> None:
    """Omit individual placeholders in compound settings."""
    command = "show l2vpn evpn summary"
    output = (
        _capture(command)
        .replace("ASN 1,", "ASN -,")
        .replace("seconds 10 ", "seconds N/A ")
    )
    result = runtime.parse("iosxe", command, output)
    assert result["bgp"] == {"address_families": {"l2vpn evpn": "configured"}}
    assert result["mac_duplication"] == {"limit": 100}


def test_move_counts(runtime: Muninn) -> None:
    """Preserve remaining counters and reject unreadable ones."""
    command = "show l2vpn evpn mac detail"
    output = _capture(command, "004").replace("moves 3", "moves --")
    entry = runtime.parse("iosxe", command, output)["evis"]["1"]["aabb.0011.0020"]
    assert entry["mac_duplication_detection"] == {
        "limit": 5,
        "timer_expires_in": "09:56:34",
    }
    with pytest.raises(ParseError, match="moves broken"):
        runtime.parse("iosxe", command, output.replace("moves --", "moves broken"))


def test_irb_scopes(runtime: Muninn) -> None:
    """Keep each VRF's IRB fields under its own name."""
    command = "show l2vpn evpn evi detail"
    output = _capture(command).replace(
        "    Pseudoports:", "    VRF: blue\n    IPv4 IRB: Down\n    Pseudoports:"
    )
    vrfs = runtime.parse("iosxe", command, output)["evis"]["1"]["vlans"]["201"]["vrfs"]
    assert vrfs["green"]["ipv4_irb"] == "Enabled"
    assert vrfs["blue"] == {"ipv4_irb": "Down"}
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output.replace("blue", "green"))


def test_incomplete_pseudowire(runtime: Muninn) -> None:
    """Do not invent a type or VC on a partial pseudowire."""
    command = "show l2vpn evpn evi detail"
    output = (
        _capture(command)
        .replace("VLAN Based", "-")
        .replace(
            "GigabitEthernet1/0/1 service instance 201",
            "pseudowire100002\n        (Access VFI VFI10: Peer 5.5.5.5, VC -)",
        )
    )
    evi = runtime.parse("iosxe", command, output)["evis"]["1"]
    assert "type" not in evi
    wire = evi["vlans"]["201"]["pseudoports"]["pseudowire100002"]
    assert wire == {"access_vfi": "VFI10", "peer": "5.5.5.5"}


@pytest.mark.parametrize(
    ("suffix", "case", "token"),
    [
        ("ethernet-segment detail", "002", "pw100003"),
        ("mac ip detail", "002", "service instance"),
        ("evi detail", "001", "service instance"),
        ("evi detail", "001", "10:1"),
    ],
)
def test_wrapped_values(runtime: Muninn, suffix: str, case: str, token: str) -> None:
    """A wrapped value stays attached to its field."""
    command = f"show l2vpn evpn {suffix}"
    output = _capture(command, case)
    wrapped = output.replace(" " + token, "\n                          " + token)
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, output
    )


def test_mode_with_or_without_port(runtime: Muninn) -> None:
    """A multiword mode must not supply a missing port or absorb the timer."""
    command = "show l2vpn evpn ethernet-segment"
    output = (
        _capture(command)
        .replace("Et0/2     ", " " * 10)
        .replace("single-active", "state pending")
        .replace("all-active", "Idle")
    )
    first, second = runtime.parse("iosxe", command, output)[
        "ethernet_segments"
    ].values()
    assert first == {"redundancy_mode": "state pending", "df_time": 3, "sh_label": 16}
    assert second["redundancy_mode"] == "Idle" and second["df_time"] == 3


@pytest.mark.parametrize("row", ["123456789012", "--"])
def test_malformed_summary_row(runtime: Muninn, row: str) -> None:
    """Neither a single long number nor a placeholder is a complete data row."""
    command = "show l2vpn evpn mac summary"
    output = _capture(command).replace("Total", row + "\nTotal")
    with pytest.raises(ParseError, match=row):
        runtime.parse("iosxe", command, output)
