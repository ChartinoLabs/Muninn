"""Edge cases for IOS-XE QFP feature reports."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError, ParserNotFoundError

_PREFIX = "show platform hardware qfp active feature "
_SCB = "firewall datapath scb any any any any any all any"


def _capture(command: str, case: str) -> str:
    folder = (_PREFIX + command).replace(" ", "_").replace("/", "_")
    return (Path(__file__).parent / "iosxe" / folder / case / "input.txt").read_text()


def test_down_bfd_session(runtime: Muninn) -> None:
    """Keep a down session even when the remote side has no discriminator."""
    command = "bfd datapath session"
    output = _capture(command, "001_sessions").replace("1      1", "1      N/A", 1)
    output = output.replace("Up", "Down", 1).replace("TenGigabitEthernet", "Te")
    session = runtime.parse("iosxe", _PREFIX + command, output)["sessions"]["1"]
    assert "rd" not in session
    assert session["state"] == "Down"
    assert session["interface"] == "TenGigabitEthernet0/0/4.2"


@pytest.mark.parametrize(
    ("command", "case", "old", "bad"),
    [
        ("firewall drop", "001_reasons", "774", "broken"),
        ("ipsec data drop", "001_nonzero", "67643", "broken"),
        ("firewall runtime", "001_action_blocks", "Lock upgrades", "broken"),
        (_SCB + " detail", "001_udp", "refcnt: 1", "refcnt: broken"),
        ("bfd datapath session", "001_sessions", "3      3", "1      3"),
        ("firewall zonepair", "001_classes", "0x8967f408", "0x8967f400"),
    ],
)
def test_bad_row(runtime: Muninn, command: str, case: str, old: str, bad: str) -> None:
    """Reject unreadable counters and duplicate identifiers."""
    output = _capture(command, case).replace(old, bad, 1)
    with pytest.raises(ParseError) as exc:
        runtime.parse("iosxe", _PREFIX + command, output)
    assert bad in str(exc.value)


def test_drop_clear_without_confirmation(runtime: Muninn) -> None:
    """Only a printed confirmation establishes that the counters were cleared."""
    output = _capture("firewall drop clear", "001_cleared")
    result = runtime.parse(
        "iosxe",
        _PREFIX + "firewall drop clear",
        output.replace("All drop counts cleared.", ""),
    )
    assert "counts_cleared" not in result


def test_scb_partial_details(runtime: Muninn) -> None:
    """Preserve an unfamiliar state without optional classification data."""
    command = _SCB + " detail"
    output = _capture(command, "001_udp").replace("state: active", "state: closing")
    output = output.replace(" NBAR verdict count 0", "")
    sessions = runtime.parse("iosxe", _PREFIX + command, output)["sessions"]
    details = sessions["0x00000001"]["details"]
    assert details["state"] == "closing"
    assert details["prev"] == "0x0"
    assert "nbar_verdict_count" not in details


def test_sparse_bfd(runtime: Muninn) -> None:
    """Keep counters aligned and avoid taking the next LD as an interface."""
    command = "bfd datapath session"
    output = _capture(command, "001_sessions").replace("session: 2", "session: --")
    output = output.replace("1      1", "1       ").replace("Up", "AdminDown", 1)
    output = output.replace("TenGigabitEthernet0/0/4.2", "")
    output = output.replace("TenGigabitEthernet", "\nTe")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert "total_sessions" not in result
    assert result["sessions"]["1"] == {
        "tx": 2099,
        "rx": 2098,
        "state": "AdminDown",
        "pfcadm": "001000",
    }
    assert result["sessions"]["3"]["interface"] == "TenGigabitEthernet0/0/4.1"


def test_sparse_ess(runtime: Muninn) -> None:
    """A missing segment type must not shift Feature and Other."""
    command = "ess session"
    output = _capture(command, "001_ppp").replace("flow: 0", "flow: N/A")
    output = output.replace("L2TPV3 -------", "       A------ active")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert "current_tc_flows" not in result
    session = result["sessions"]["4325392"]
    assert "segment_type2" not in session
    assert session["feature"] == "A------"
    assert session["other"] == "active"


def test_replication_placeholder(runtime: Muninn) -> None:
    """Retain the head pointer if the replication depth is missing."""
    command = "bridge-domain datapath 2450"
    output = _capture(command, "001_evpn").replace("0X3000001", "--")
    domain = runtime.parse("iosxe", _PREFIX + command, output)["bridge_domains"]["2450"]
    assert domain["replication_tree"]["global_replication"] == {"head": "0X49FF5828"}


def test_bind_target(runtime: Muninn) -> None:
    """A target type can still be present without its value."""
    command = "cef-mpls urpf Gi0/0/0 ipv4"
    output = _capture(command, "001_strict").replace("40.2", "not set")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert result["bind_target_type"] == "urpf-class"
    assert "bind_target" not in result


def test_wrapped_cts(runtime: Muninn) -> None:
    """Keep policy counters when the interface ID wraps and is unset."""
    command = "cts client interface"
    output = _capture(command, "001_interfaces").replace("(11)", "\n(-)", 1)
    clients = runtime.parse("iosxe", _PREFIX + command, output)["interfaces"]
    assert "interface_id" not in clients["GigabitEthernet0/1/1"]
    assert clients["GigabitEthernet0/1/2"]["interface_id"] == 11


def test_ucode_partial_key(runtime: Muninn) -> None:
    """Preserve the reported parts of a wrapped zone key and TCAM row."""
    command = "firewall ucode zonepair 1 1"
    output = _capture(command, "001_flags").replace(") key(1->1)", ")\n key(1->-)")
    output = output.replace("0xff7fc30", "--")
    pair = runtime.parse("iosxe", _PREFIX + command, output)["zone_pairs"]["z1z1"]
    assert pair["source_zone_id"] == 1 and "destination_zone_id" not in pair
    assert pair["tcam_cmd"] == "0x25800000" and "tcam_region" not in pair


def test_ipsec_names(runtime: Muninn) -> None:
    """Keep counts aligned with both wrapped and missing names."""
    command = "ipsec data drop"
    output = _capture(command, "001_nonzero").replace(
        "IN_US_V4_PKT_SA_NOT_FOUND_SPI", "N/A"
    )
    output = output.replace("IN_US_CL_V4_PKT_FAILED_POLICY", "LONG_" * 12 + "\n")
    name = "OUT_V4_PKT_HIT_INVALID_SA"
    output = output.replace(name, " " * len(name)).replace("3223664", "")
    drops = runtime.parse("iosxe", _PREFIX + command, output)["drops"]
    assert drops["32"] == {"packets": 28583}
    assert drops["44"] == {"name": "OUT_OCT_HARD_EXPIRY"}
    assert drops["4"] == {"packets": 67643}
    assert drops["8"] == {"name": "LONG_" * 12, "packets": 11019}


def test_verbose_wrap(runtime: Muninn) -> None:
    """A wrapped code belongs to the preceding reason."""
    command = "firewall drop verbose"
    output = _capture(command, "001_codes").replace(" [FW_DROP", "\n [FW_DROP")
    drops = runtime.parse("iosxe", _PREFIX + command, output)["drops"]
    assert drops["Firewall invalid zone"]["code"] == "FW_DROP_INVALID_ZONE_TYPE"


def test_drop_slots(runtime: Muninn) -> None:
    """Keep all packet counts under the same field even when a reason repeats."""
    command = "firewall drop all"
    rows = _capture(command, "001_all").splitlines()
    counts = iter("375")
    rows = [
        row[:-1] + next(counts) if row.startswith("Invalid drop event") else row
        for row in rows
    ]
    drops = runtime.parse("iosxe", _PREFIX + command, "\n".join(rows))["drops"]
    assert drops["Invalid drop event"] == {"packets": [3, 7, 5]}
    assert drops["Firewall Create Session fail"] == {"packets": [205]}
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", _PREFIX + "firewall drop bogus", "\n".join(rows))


def test_scb_placeholders(runtime: Muninn) -> None:
    """Preserve unlabeled traffic pairs, domain order, and partial timer data."""
    command = _SCB + " detail"
    output = _capture(command, "001_udp").replace("1000    packets", "--    packets")
    output = output.replace("func 1", "func -").replace("dst 65535", "dst N/A")
    output = output.replace("SGT: 0", "SGT: --").replace("(0x2:udp)", "(0x2:unknown)")
    output = output.replace("(1021), ", "(-),\n ").replace("UDP Alert", "UDP")
    session = runtime.parse("iosxe", _PREFIX + command, output)["sessions"][
        "0x00000000"
    ]
    assert "application" not in session
    details = session["details"]
    assert details["traffic"] == [{"packets": 10}, {"octets": 0, "packets": 0}]
    assert [row.get("dgt") for row in details["domains"]] == [0, 0]
    assert all("sgt" not in row for row in details["domains"])
    assert "func" not in details["timer_wheel"]
    assert details["egress_interface_id"] == 65525
    assert (
        not {"ingress_interface_id", "protocol_flags", "dest_vpn_id"} & details.keys()
    )


def test_partial_runtime(runtime: Muninn) -> None:
    """Keep the next VRF separate when one has no hash row."""
    command = "firewall runtime"
    output = _capture(command, "001_action_blocks").replace("limit(5)", "limit(-)")
    output = output.replace("backpressure: 0x0", "backpressure: --").replace(
        "size 128", "size -"
    )
    output = output.replace("vrf_namehash 712b9b92383e5f4 ipv4 1, ipv6 65535", "")
    output = output.replace("ipv6 65535", "ipv6 N/A")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert result["vrfs"]["Mgmt-intf"] == {"id": 1}
    assert "ipv6" not in result["vrfs"]["__Platform_iVRF:_ID00_"]
    assert result["segment_limits"]["ACK"] == {"exceeds": 0}
    assert result["rii_hash_table"] == {"address": "0xc7335810"}
    assert "backpressure" not in result


def test_partial_zonepair(runtime: Muninn) -> None:
    """Retain the zone and its class when IDs or block pointers are unset."""
    command = "firewall zonepair"
    output = _capture(command, "001_classes").replace(
        "ge0-0-0 | id:2", "ge0-0-0\n | id:-"
    )
    output = output.replace("1, 2, 4, 18", "--").replace("0x8d70f400,", "N/A,")
    pair = runtime.parse("iosxe", _PREFIX + command, output)["zone_pairs"][
        "zp-ge000-ge003"
    ]
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", _PREFIX + command + " 1", output)
    assert "source_zone_id" not in pair
    assert pair["source_zone"] == "ge0-0-0"
    block = pair["classes"]["c-ftp-tcp"]["0x8967f400"]
    assert "protocols" not in block and "action_block_address" not in block


def test_runtime_section_boundary(runtime: Muninn) -> None:
    """Do not take a global counter for an L2 count if action blocks are absent."""
    command = "firewall runtime"
    output = _capture(command, "001_action_blocks")
    output = (
        output[: output.index("VRF Global Action Block:")]
        + output[output.index("Invalid RG (") :]
    )
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert result["invalid_ha_message_version"] == 0
    assert "action_blocks" not in result
