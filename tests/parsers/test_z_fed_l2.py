"""Exercise IOS-XE FED Layer 2 variants and damaged capture rows."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_PREFIX = "show platform software fed "
_ROOT = Path(__file__).parent / "iosxe"


def _capture(command: str) -> str:
    directory = _ROOT / (_PREFIX + command).replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "suffix",
    [
        "matm stats",
        "learning stats",
        "matm macTable vlan 3 mac 0011.2233.4455 detail",
        "matm adjacencies vlan 90",
        "matm adjacencies adjkey 0x100000059",
        "stp-vlan 42",
        "etherchannel 2 load-balance mac-addr 0011.2233.4455 00aa.bbcc.ddee",
    ],
)
def test_unique_lookup(runtime: Muninn, suffix: str) -> None:
    """All targets of each query resolve to one parser."""
    parsers = set()
    for target in ("active", "standby", "switch standby", "switch 4"):
        command = f"{_PREFIX}{target} {suffix}"
        (candidate,) = runtime.registry.get_parser_candidates("iosxe", command)
        parsers.add(candidate.parser_cls)
    assert len(parsers) == 1


def test_etherchannel_arguments(runtime: Muninn) -> None:
    """Check argument counts for the longest load-balance command."""
    command = (
        _PREFIX + "switch 2 etherchannel 30 load-balance mac-vlan-ip-fl-nh-port-v6 "
        "0011.2233.4455 10 2001:db8::1 2001:db8::2 4096 6 2000 80"
    )
    (candidate,) = runtime.registry.get_parser_candidates("iosxe", command)
    assert "dst_port" in candidate.command_spec.group_names
    for invalid in (command.rsplit(" ", 1)[0], command + "|count"):
        with pytest.raises(ParserNotFoundError):
            runtime.registry.get_parser_candidates("iosxe", invalid)


def test_mac_row_integrity(runtime: Muninn) -> None:
    """Duplicate rows, broken rows, and invalid flags must surface."""
    command = "active matm macTable"
    text = _capture(command)
    first = text.splitlines()[2]
    for row in (first, "broken row", first.replace("Yes", "perhaps")):
        with pytest.raises(ParseError) as error:
            runtime.parse(
                "iosxe", _PREFIX + command, text.replace(first, first + "\n" + row)
            )
        assert row.strip() in str(error.value)


def test_optional_state(runtime: Muninn) -> None:
    """Unknown state words survive alongside absent flags and hardware fields."""
    command = "active stp-vlan 1"
    text = _capture(command).replace("disabled", "listening").replace("No", "--")
    result = runtime.parse("iosxe", _PREFIX + command, text)
    port = result["interfaces"]["TenGigabitEthernet5/0/23"]
    assert port["stp_state"] == "listening"
    assert port["untagged"] is True
    assert "vtp_pruned" not in port and "stp_state_hw" not in port


def test_resource_integrity(runtime: Muninn) -> None:
    """Do not discard unexpected rows under a second ASIC heading."""
    command = "switch active matm adjacencies adjkey 0x100000f09"
    text = _capture(command).replace("ASIC#:1", "unreadable\nASIC#:1")
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", _PREFIX + command, text)


def test_stp_gaps(runtime: Muninn) -> None:
    """A right-aligned value can follow a gap or be the last reported cell."""
    command = "switch 1 stp-vlan 1"
    text = _capture(command).replace("blocking         blocking", " " * 17 + "blocking")
    port = next(
        iter(runtime.parse("iosxe", _PREFIX + command, text)["interfaces"].values())
    )
    assert "ingress" not in port and port["egress"] == "blocking"
    text = text.replace("blocking", "").replace("disabled", "idle")
    port = next(
        iter(runtime.parse("iosxe", _PREFIX + command, text)["interfaces"].values())
    )
    assert port["stp_state"] == "idle" and "egress" not in port
    with pytest.raises(ParseError, match="junk data"):
        runtime.parse(
            "iosxe",
            _PREFIX + command,
            text.replace("HW flood", "Gi1 junk data\nHW flood"),
        )


@pytest.mark.parametrize("separator", ["", "\n"])
def test_stp_long_name(runtime: Muninn, separator: str) -> None:
    """Keep STP fields aligned when a name fills the column or wraps."""
    command = "active stp-vlan 1"
    name = "FourHundredGigabitEthernet1/0/23"
    text = _capture(command).replace(
        "TenGigabitEthernet5/0/23         ", name + separator
    )
    text = text.replace(", GigabitEthernet", ",\n GigabitEthernet").replace(
        "disabled", "--"
    )
    result = runtime.parse("iosxe", _PREFIX + command, text)
    assert result["interfaces"][name] == {
        "vtp_pruned": False,
        "untagged": True,
        "gid": "123011",
    }
    assert "GigabitEthernet1/0/1" in result["hw_flood_list"]


def test_adjacency_columns(runtime: Muninn) -> None:
    """Keep handles in their printed columns and reject malformed keys."""
    command = "switch active matm adjacencies vlan 99"
    text = _capture(command).replace("0x7ffb0f451248", " " * 14).replace("No", "")
    row = runtime.parse("iosxe", _PREFIX + command, text)["vlans"]["99"]["798"]
    assert "ri_handle" not in row and row["l3mri_handle"] == "0x7ffb0f450bb8"
    assert row["obj_type"] == "IR" and "shared" not in row
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxe", _PREFIX + command, text.replace("0x3000003c6", "broken"))


def test_sparse_rewrite(runtime: Muninn) -> None:
    """Retain the cookie and destination when related fields are unavailable."""
    command = "switch active matm adjacencies adjkey 0x100000f09"
    text = _capture(command).replace("172.11.1.1", " " * 10, 1)
    text = text.replace("58 (1),", "N/A").replace(
        "Cookie length: 56", "Cookie length: -"
    )
    row = runtime.parse("iosxe", _PREFIX + command, text)["adjacencies"]["3849"]
    assert "source_ip" not in row and row["dest_ip"] == "172.11.1.22"
    ri = row["ri_details"]
    assert "features_sharing_resource" not in ri and "cookie_length" not in ri
    assert len(ri["cookie"].split()) == 56


def test_mac_columns_and_summary(runtime: Muninn) -> None:
    """Read sparse MAC rows and a summary without a total."""
    command = "active matm macTable"
    text = _capture(command).replace("0x721e24bd0e68", " " * 14).replace("Yes", "", 1)
    text = text.replace("Total Mac number of addresses:: 2", "")
    result = runtime.parse("iosxe", _PREFIX + command, text)
    row = result["vlans"]["1"]["4880.024d.810a"]
    assert "si_handle" not in row and row["ri_handle"] == "0x0"
    assert "con" not in row and row["interface"] == "TwentyFiveGigE1/0/1"
    assert (
        "total_mac_addresses" not in result and result["summary"]["drop_addresses"] == 0
    )


def test_mac_destinations(runtime: Muninn) -> None:
    """Keep wrapped interfaces and VTEPs with missing adjacency IDs."""
    command = "switch active matm macTable vlan 10"
    name = "FourHundredGigabitEthernet1/0/11"
    text = _capture(command).replace("TwentyFiveGigE1/0/11", "\n" + name)
    text = text.replace("adj_id 1", "adj_id --")
    rows = runtime.parse("iosxe", _PREFIX + command, text)["vlans"]["10"]
    assert rows["0000.6666.ffff"]["interface"] == name
    remote = rows["0000.1111.aaaa"]
    assert remote["vtep"] == "10.10.10.10" and "adj_id" not in remote


def test_optional_npl_interface(runtime: Muninn) -> None:
    """Accept an NPL entry without an interface and a blank ports column."""
    command = "active matm macTable vlan 300 mac 0030.8200.21e7 detail"
    text = _capture(command).split("Interface Details:")[0].replace("166464", "--")
    row = runtime.parse("iosxe", _PREFIX + command, text)["vlans"]["300"][
        "0030.8200.21e7"
    ]
    assert "seq" not in row and row["con"] is False
    assert "interface_details" not in row["npl_hardware"]


def test_mac_full_width_port(runtime: Muninn) -> None:
    """Separate the flag from a port that fills the compact column."""
    command = "active matm macTable vlan 100 mac 0011.2233.4455"
    name = "HundredGigabitEthernet1/0/12"
    text = _capture(command).replace("GigabitEthernet1/0/12  No", name + "No")
    row = runtime.parse("iosxe", _PREFIX + command, text)["vlans"]["100"][
        "0011.2233.4455"
    ]
    assert row["interface"] == name and row["con"] is False


def test_sparse_bitmap(runtime: Muninn) -> None:
    """Keep ASIC data separate when a bitmap or repeated DI is absent."""
    command = "switch active matm macTable vlan 1 mac 2200.0000.0001"
    text = _capture(command).replace("DI = 0x5415 pmap = 0x00000000 0x00000000", "", 1)
    text = text.replace("DI = 0x5415 pmap", "DI = -- pmap", 1)
    text = text.replace("[TwoGigabitEthernet1/0/13]", "[-]")
    row = runtime.parse("iosxe", _PREFIX + command, text)["vlans"]["1"][
        "2200.0000.0001"
    ]
    hardware = row["platform_hardware"]
    assert "pmap" not in hardware["0"] and hardware["1"]["di"] == "0x5415"
    assert "pmap_intf" not in hardware["2"]
