"""Exercise IOS-XE FED lookup variants and damaged rows."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError, ParserNotFoundError
from muninn.runtime import Muninn

_PREFIX = "show platform software fed "
_ROOT = Path(__file__).parent / "iosxe"


def _capture(command: str, prefix: str = _PREFIX) -> str:
    directory = _ROOT / (prefix + command).replace(" ", "_")
    return next(directory.glob("*/input.txt")).read_text()


@pytest.mark.parametrize(
    "suffix",
    [
        "ifm mappings",
        "ifm mappings lpn",
        "ifm mappings gpn",
        "ifm mappings l3if-le",
        "ifm mappings port-le",
        "ifm mappings etherchannel",
        "ifm if-id 0x532",
        "ifm 123",
        "vt if-id 123",
        "ifm interfaces tunnel",
        "ifm interface_name Tunnel23",
    ],
)
def test_unique_lookup(runtime: Muninn, suffix: str) -> None:
    """Specific and generic command patterns must never compete."""
    parsers = set()
    for target in ("active", "standby", "switch 4", "switch standby"):
        command = f"{_PREFIX}{target} {suffix}"
        (candidate,) = runtime.registry.get_parser_candidates("iosxe", command)
        parsers.add(candidate.parser_cls)
    assert len(parsers) == 1


@pytest.mark.parametrize("suffix", ["3 ifm mappings", "active ifm mappings | count"])
def test_invalid_forms(runtime: Muninn, suffix: str) -> None:
    """Switch numbers require the keyword and pipes are excluded."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", _PREFIX + suffix, _capture("active ifm mappings"))


def test_mapping_integrity(runtime: Muninn) -> None:
    """Reject corrupt and repeated rows even after a successful lookup."""
    command = "switch active ifm mappings gid 26"
    text = _capture(command)
    last = text.splitlines()[-1].strip()
    for row in (last, last.replace("0x5000000010001", "bad-id"), "broken row"):
        with pytest.raises(ParseError) as error:
            runtime.parse("iosxe", _PREFIX + command, text + "\n" + row)
        assert row in str(error.value)


def test_partial_port(runtime: Muninn) -> None:
    """A down link can lack speed and report a new port state."""
    command = "active port if_id 186"
    text = _capture(command).replace("2500", "N/A").replace("UP", "DOWN")
    text = text.replace("Fed PM port ready", "waiting for link")
    result = runtime.parse("iosxe", _PREFIX + command, text)
    assert "operational_speed" not in result
    assert result["link_state"] == "DOWN"
    assert result["port_state"] == "waiting for link"


def test_subblock_integrity(runtime: Muninn) -> None:
    """An unexpected label in a known port subblock must surface."""
    command = "active ifm 0x561"
    text = _capture(command).replace("Affinity", "Unreadable")
    with pytest.raises(ParseError, match="Unreadable"):
        runtime.parse("iosxe", _PREFIX + command, text)


def test_sparse_mapping(runtime: Muninn) -> None:
    """Gaps in the ASIC coordinates and the final flag keep their positions."""
    command = "active ifm mappings"
    text = _capture(command).replace("21   4", "     4", 1).replace("NIF  Y", "NIF", 1)
    row = runtime.parse("iosxe", _PREFIX + command, text)["interfaces"][
        "GigabitEthernet1/0/1"
    ]
    assert "mac" not in row and "active" not in row
    assert row["cntx"] == 4 and row["type"] == "NIF"


def test_sparse_summary(runtime: Muninn) -> None:
    """A missing right-aligned name or enable flag must not consume the next port."""
    command = "active port summary"
    text = _capture(command).replace("true", "", 1)
    name = "HundredGigE2/0/35/3"
    ports = runtime.parse(
        "iosxe", _PREFIX + command, text.replace(name, " " * len(name))
    )["ports"]
    assert ports["1285"] == {"if_name": "HundredGigabitEthernet2/0/35/4"}
    assert ports["1284"] == {"port_enable": True}


@pytest.mark.parametrize("gap", ["", "\n    "])
def test_full_interface_column(runtime: Muninn, gap: str) -> None:
    """Keep the IF_ID separate from a long name even if it wraps."""
    command = "active ifm mappings gpn"
    name = "FourHundredGigabitEthernet1/5/0/14.123"
    text = _capture(command).replace("FortyGigabitEthernet1/0/1         ", name + gap)
    assert (
        runtime.parse("iosxe", _PREFIX + command, text)["gpns"]["1"][name]["if_id"]
        == "0x00000009"
    )


def test_partial_translation(runtime: Muninn) -> None:
    """Preserve a source VLAN without inventing a target or reverse mapping."""
    command = "active vt hardware if-id 102"
    text = _capture(command).split("Reverse Mapping")[0].replace("30", "N/A")
    assert runtime.parse("iosxe", _PREFIX + command, text) == {
        "forward_mapping": {"40": {}}
    }


def test_hardware_values(runtime: Muninn) -> None:
    """Wrapped forwarding lists and partial register readings retain their values."""
    prefix = "show platform hardware fed "
    command = prefix + "active vlan 1 ingress"
    text = (
        _capture("active vlan 1 ingress", prefix)
        .replace(":: 1", ":: -")
        .replace(", Fo", ",\n Fo")
    )
    vlan = runtime.parse("iosxe", command, text)
    assert (
        "vlan_id" not in vlan
        and list(vlan["interfaces_in_forwarding_state"]) == vlan["flood_list"]
    )
    suffix = "switch active xcvr 1 phy read 1 0 1 2"
    text = _capture(suffix, prefix).replace("34817", "--")
    assert runtime.parse("iosxe", prefix + suffix, text) == {
        "phy_reg_value_hex": "8801"
    }


def test_missing_vp_and_policy_ids(runtime: Muninn) -> None:
    """Omit unavailable IDs while retaining the associated labels."""
    command = "switch active vp key 1445 18 detail"
    text = _capture(command).replace("vlan_id = 18", "vlan_id = not set")
    assert "vlan_id" not in runtime.parse("iosxe", _PREFIX + command, text)
    command = "switch active acl if-id 0x1a4bff14"
    text = (
        _capture(command)
        .replace("[3]", "[-]")
        .replace("Client MAC 00da.5516.1903", "Gi1/1")
    )
    result = runtime.parse("iosxe", _PREFIX + command, text)
    assert result["interface_info"]["interface"] == "GigabitEthernet1/1"
    assert (
        result["policy"]["protocol"] == "IPV4" and "protocol_id" not in result["policy"]
    )


def test_missing_ifm_fields(runtime: Muninn) -> None:
    """Skip placeholders even in fields that share a line."""
    command = "active ifm interface_name tunnel5"
    text = _capture(command).replace("Slot 0", "Slot -").replace("= 0x44f", "= --")
    result = runtime.parse("iosxe", _PREFIX + command, text)
    assert "bootup_breakout_config_done_slot" not in result
    assert "port_cts_null_if_id" not in result
    assert result["bootup_breakout_config_done_port"] == 0
    command = "switch active ifm if-id 0x13151BDB"
    text = "SW1#" + _capture(command).replace("Ref Count : 1", "Ref Count : N/A")
    feature = runtime.parse("iosxe", _PREFIX + command, text)["feature_ref_counts"][
        "98"
    ]
    assert feature == {"name": "AAL_FEATURE_L2_MULTICAST_IGMP"}


def test_partial_asic_objects(runtime: Muninn) -> None:
    """Each ASIC and address family can have an absent object."""
    command = "switch 1 ifm interface_name Vlan20"
    text = _capture(command).replace("0xa85(2693)", "-").replace("0(0x0):", "--:", 1)
    result = runtime.parse("iosxe", _PREFIX + command, text)
    assert result["port_l3"]["l3_srv_port_oid_by_asic"] == {"1": "0xa41(2625)"}
    assert result["l3_port_tcp_mss"]["acl_oid"]["0"] == {
        "ipv4": "0(0x0)",
        "ipv6": "0(0x0)",
    }


def test_duplicate_speed(runtime: Muninn) -> None:
    """The same label in different units still appears twice."""
    command = "active ifm 0x561"
    text = _capture(command).replace("[40GB]", "[40GB]\nSpeed ... [10MB]")
    with pytest.raises(ParseError, match="10MB"):
        runtime.parse("iosxe", _PREFIX + command, text)


def test_overflow_without_flag(runtime: Muninn) -> None:
    """A wide name shifts the SerDes columns even if Active is missing."""
    command = "switch active ifm mappings"
    name = "FourHundredGigabitEthernet1/5/0/14.123"
    text = _capture(command).replace("HundredGigE1/0/1 ", name + " ", 1)
    row = runtime.parse("iosxe", _PREFIX + command, text.replace("NIF    Y", "NIF", 1))[
        "interfaces"
    ][name]
    assert "active" not in row and row["if_id"] == "0x406" and row["last_serdes"] == 1


def test_garbage_after_missing_flag(runtime: Muninn) -> None:
    """A short port name and missing flag cannot justify joining another row."""
    command = "active port summary"
    text = _capture(command).replace("true", "\nGARBAGE", 1)
    with pytest.raises(ParseError, match="GARBAGE"):
        runtime.parse("iosxe", _PREFIX + command, text)
