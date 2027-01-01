"""IOS-XE pseudowire edge cases using edited CLI captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    "case",
    [
        "show_l2vpn_atom_vc/001_standby",
        "show_l2vpn_atom_preferred-path/001_tunnels",
        "show_l2vpn_service_all/003_incomplete",
        "show_l2vpn_vfi/003_labels",
        "show_vfi_name_vpls/001_neighbors",
        "show_mpls_l2transport_summary/001_states",
        "show_mpls_forwarding-table_detail/001_repeated_header",
        "show_ethernet_service_instance_summary/001_system",
        "show_ethernet_service_instance_detail/001_admin_down",
        "show_ethernet_service_instance_stats/001_system",
    ],
)
def test_unreadable_row(runtime: Muninn, case: str) -> None:
    """A bad last row must not silently truncate the result."""
    command = case.split("/")[0].replace("_", " ")
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, _capture(case) + "\nunreadable row")


def test_unreadable_vc_statistics(runtime: Muninn) -> None:
    """A malformed final counter row must not leave partial statistics."""
    raw = _capture("show_mpls_l2transport_vc_detail/001_vfi")
    broken = raw.replace("packet drops:  receive 0", "packet drops:  receive bad")
    with pytest.raises(ParseError, match="packet drops:  receive bad"):
        runtime.parse("iosxe", "show mpls l2transport vc detail", broken)


def test_down_vc_without_signaling(runtime: Muninn) -> None:
    """A short VC block can have neither a peer nor statistics."""
    text = _capture("show_mpls_l2transport_vc_1_detail/001_down")
    output = text.split("Signaling protocol:")[0].replace(
        "VC status: down", "VC status: admin down"
    )
    vc = runtime.parse("iosxe", "show mpls l2transport vc 1 detail", output)[
        "virtual_circuits"
    ]["1"]["4.4.4.4"]
    assert vc["status"] == "admin down"
    assert "signaling" not in vc and "output_interface" not in vc
    assert vc["imposed_label_stack"] == []


def test_duplicate_preferred_path(runtime: Muninn) -> None:
    """An exact duplicate cannot replace a reported bandwidth."""
    output = _capture("show_l2vpn_atom_preferred-path/001_tunnels")
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(
            "iosxe",
            "show l2vpn atom preferred-path",
            output.replace("20.20.20.20     2", "1.1.1.1         1"),
        )


def test_interface_scopes_instances(runtime: Muninn) -> None:
    """The same ID on another interface has independent counters."""
    output = _capture("show_ethernet_service_instance_stats/001_system")
    output = output.replace(
        "Instance 2052, Interface GigabitEthernet0/0/3",
        "Instance 2051, Interface Gi0/0/4",
    ).replace("         0", "       214", 1)
    result = runtime.parse("iosxe", "show ethernet service instance stats", output)
    assert result["interfaces"]["GigabitEthernet0/0/3"]["2051"]["packets_in"] == 214
    assert result["interfaces"]["GigabitEthernet0/0/4"]["2051"]["packets_in"] == 0


def test_partial_atom_circuit(runtime: Muninn) -> None:
    """Omit unreported peer values and retain an unfamiliar state."""
    output = _capture("show_l2vpn_atom_vc/001_standby")
    output = output.replace("172.16.255.1    11", "unknown    -").replace(
        "STANDBY", "RECOVERING"
    )
    circuit = runtime.parse("iosxe", "show l2vpn atom vc", output)["interfaces"][
        "pw100002"
    ]
    assert circuit == {
        "service_type": "vfi",
        "service_name": "VFI11",
        "status": "RECOVERING",
    }


def test_atom_name_and_status_columns(runtime: Muninn) -> None:
    """Use the status column even when the preceding name fills its width."""
    output = _capture("show_l2vpn_atom_vc/001_standby")
    full = "A" * 25
    output = output.replace("VFI11                    STANDBY", full + "IDLE")
    output = output.replace("VFI11                    UP", " " * 25 + "DOWN")
    rows = runtime.parse("iosxe", "show l2vpn atom vc", output + "\r\nPE#")[
        "interfaces"
    ]
    assert rows["pw100002"]["service_name"] == full
    assert rows["pw100002"]["status"] == "IDLE"
    assert "service_name" not in rows["pw100003"]
    assert rows["pw100003"]["status"] == "DOWN"


def test_preferred_bandwidth_placeholder(runtime: Muninn) -> None:
    """Keep both peers when bandwidth is blank or a placeholder."""
    output = _capture("show_l2vpn_atom_preferred-path/001_tunnels")
    output = output.replace("500/100/400", "--").replace("     2\n", "     1\n")
    paths = runtime.parse("iosxe", "show l2vpn atom preferred-path", output + "PE#")
    assert paths["virtual_circuits"]["1"] == {
        "1.1.1.1": {"tunnel_interface": "Tunnel1"},
        "20.20.20.20": {"tunnel_interface": "Tunnel65536"},
    }


def test_sparse_service_members(runtime: Muninn) -> None:
    """Read a wrapped interface and distinguish the two state columns."""
    output = _capture("show_l2vpn_service_all/003_incomplete")
    output = output.replace("Te0/3/0 ", "TenGigabitEthernet0/3/0\n   ")
    output = output.replace("1     UP  UP", "1         DN").replace(
        "2     SB  IA", "2     SB"
    )
    output = output.replace("10.67.120.222:670055516(MPLS)", " " * 29)
    result = runtime.parse("iosxe", "show l2vpn service all", output + "\nPE#")
    members = result["services"]["TEST"]["interfaces"]
    assert "TenGigabitEthernet0/3/0" in members
    assert members["pw100039"] == {"group": "CA", "priority": 1, "xc_state": "DN"}
    assert members["pw100040"]["state"] == "SB"
    assert "xc_state" not in members["pw100040"]


def test_sparse_vfi(runtime: Muninn) -> None:
    """Omit blank VFI fields without shifting labels or the split-horizon flag."""
    output = _capture("show_l2vpn_vfi/003_labels").replace("#show", "> show")
    output = output.replace("30 attachment", "-- attachment").replace("24015", "     ")
    output = output.replace("10.36.3.3", " " * 9).replace("24              Y", "24")
    output = output.replace("RT: 100:2000, 100:100,", "RT: N/A")
    output = output.replace("type: multipoint", "type: --")
    vfi = runtime.parse("iosxe", "show l2vpn vfi", output)["vfis"]["vfi-sample"]
    assert {"bridge_domain", "route_targets", "type"}.isdisjoint(vfi)
    peers = vfi["interfaces"]
    assert "remote_label" not in peers["pseudowire100007"]
    assert peers["pseudowire100007"]["split_horizon"] is True
    assert "peer_address" not in peers["pseudowire100006"]
    assert "split_horizon" not in peers["pseudowire100005"]


def test_named_vfi_echo(runtime: Muninn) -> None:
    """Handle a command echo and trailing prompt around a named VFI."""
    output = _capture("show_vfi_name_vpls/001_neighbors")
    cmd = "show vfi name vpls"
    assert runtime.parse(
        "iosxe", cmd, f"PE# {cmd}\r\n{output}\r\nPE#"
    ) == runtime.parse("iosxe", cmd, output)


def test_idle_vc(runtime: Muninn) -> None:
    """Keep the peer state and separate slash-delimited placeholders."""
    output = _capture("show_mpls_l2transport_vc_1_detail/001_down")
    output = output.replace("1000 down", "1000 admin down").replace(
        "peer unknown", "peer unknown idle"
    )
    output = output.replace("enabled/None (no remote binding", "n/a/supported")
    output = output.replace("0/0 (used), PWID: 2", "-/0 (unused), PWID: N/A")
    output = output.replace("receive disabled", "receive not set")
    output = output.replace("Preferred path: not configured", "Preferred path: idle")
    output = output.replace("protocol: LDP,", "protocol: -,")
    vc = runtime.parse("iosxe", "show mpls l2transport vc 1 detail", output)[
        "virtual_circuits"
    ]["1"]["4.4.4.4"]
    assert (vc["local_circuit"], vc["local_circuit_state"]) == (
        "Eth VLAN 1000",
        "admin down",
    )
    assert "local_status_tlv_support" not in vc["signaling"]
    assert vc["signaling"]["remote_status_tlv_support"] == "supported"
    assert vc["signaling"]["peer_state"] == "idle"
    assert vc["dataplane"] == {"ssm_switch_id": 0, "status": "unused"}
    assert "sequencing_receive" not in vc
    assert "protocol" not in vc["signaling"]
    assert vc["preferred_path_state"] == "idle"


def test_missing_state_counts(runtime: Muninn) -> None:
    """Keep active interface counts out of the optional state breakdown."""
    lines = _capture("show_mpls_l2transport_summary/001_states").splitlines()
    del lines[1]
    result = runtime.parse("iosxe", "show mpls l2transport summary", "\n".join(lines))
    assert result["destinations"]["2.2.2.2"] == {
        "total_vcs": 3,
        "active_vcs": {"Tp1": 3},
    }


def test_wrapped_forwarding_path(runtime: Muninn) -> None:
    """Keep a wrapped next hop with its path when the byte count is blank."""
    output = _capture("show_mpls_forwarding-table_detail/001_repeated_header")
    output = output.replace(
        "0             Et1/0      ",
        "              TenGigabitEthernet0/1/2\n" + " " * 64,
    )
    result = runtime.parse("iosxe", "show mpls forwarding-table detail", output)
    path = result["labels"]["16"]["paths"][0]
    assert "bytes_switched" not in path
    assert path["next_hop"] == "10.0.1.30"
    assert path["prefix_or_id"] == "10.0.0.1 1 [19]"


def test_short_counter_rows(runtime: Muninn) -> None:
    """Honor gaps and a blank final column in a counter row."""
    output = _capture("show_ethernet_service_instance_stats/001_system")
    output = output.replace("Router#", "PE> ").replace("32768", "N/A")
    output = output.replace(
        "0          0          0          0", "1                     3", 1
    )
    result = runtime.parse("iosxe", "show ethernet service instance stats", output)
    assert "system_maximum_service_instances" not in result
    assert result["interfaces"]["GigabitEthernet0/0/3"]["2051"] == {
        "packets_in": 1,
        "packets_out": 3,
    }


def test_blank_summary_count(runtime: Muninn) -> None:
    """Preserve the position of counters after a blank summary cell."""
    output = _capture("show_ethernet_service_instance_summary/001_system")
    output = output.replace("201      201        0", "201                 7", 1)
    result = runtime.parse("iosxe", "show ethernet service instance summary", output)
    row = result["system_summary"]["bdomain"]
    assert "up" not in row and row["admin_down"] == 7


def test_no_l2protocol(runtime: Muninn) -> None:
    """Omit a placeholder in the L2 protocol field."""
    output = _capture("show_ethernet_service_instance_detail/001_admin_down")
    output = output.replace("L2protocol drop", "L2protocol --")
    result = runtime.parse("iosxe", "show ethernet service instance detail", output)
    assert "l2protocol" not in result["interfaces"]["GigabitEthernet0/0/3"]["2051"]
