"""Edge cases based on IOS-XE switching and discovery captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case", "token"),
    [
        ("show ip arp inspection log", "001_events", "Gi1/0/38"),
        ("show ethernet service instance", "001_shared_id", "502"),
        ("show ethernet cfm efd meps", "001_triggered", "61 Gi1/3"),
        ("show hsr ring detail", "001_two_rings", "Pause Time"),
        ("show l2protocol-tunnel summary", "001_protocols", "stp         tunnel"),
        ("show mrp ports", "002_forwarding", "Gi1/0/4"),
        ("show glbp brief", "001_forwarders", "Vl223"),
    ],
)
def test_bad_row(runtime: Muninn, command: str, case: str, token: str) -> None:
    """One unreadable row invalidates a report with other valid rows."""
    text = _capture(command.replace(" ", "_") + "/" + case)
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", command, text.replace(token, "unreadable", 1))


def test_duplicate_instance(runtime: Muninn) -> None:
    """Only the same ID on the same interface is a duplicate."""
    text = _capture("show_ethernet_service_instance/001_shared_id")
    with pytest.raises(ParseError, match="501"):
        runtime.parse(
            "iosxe", "show ethernet service instance", text.replace("502", "501")
        )


def test_down_port_without_peer(runtime: Muninn) -> None:
    """A multiword port state can appear without the peer section."""
    command = "show lacp multi-chassis load-balance port-channel 1"
    text = _capture(command.replace(" ", "_") + "/001_down")
    text = text.partition("Peer Interface State:")[0].replace("Down", "Admin Down")
    channel = runtime.parse("iosxe", command, text)["port_channels"]["Port-channel1"]
    assert channel["local_interface_state"]["port_state"] == "Admin Down"
    assert "peer_interface_state" not in channel


def test_lldp_peer_identity(runtime: Muninn) -> None:
    """A peer MAC can identify a neighbor without a chassis ID."""
    text = _capture("show_lldp_entry_all/002_switch")
    text = text.replace("Chassis id:", "Peer Source MAC:", 1)
    data = runtime.parse("iosxe", "show lldp entry R5", text)
    ports = data["neighbors"]["GigabitEthernet2/0/15"]["843d.c6ff.f1b8"]
    assert "chassis_id" not in ports["GigabitEthernet1/0/4"]
    assert ports["GigabitEthernet1/0/4"]["peer_source_mac"] == "843d.c6ff.f1b8"


def test_tunnel_continuation(runtime: Muninn) -> None:
    """Omit an unset threshold and keep counters on an unfamiliar protocol."""
    text = _capture("show_l2protocol-tunnel_interface_Gi1_0_20/001_counters")
    data = runtime.parse(
        "iosxe",
        "show l2protocol-tunnel interface Gi1/0/20",
        text.replace("lldp", "other-long-protocol"),
    )
    entry = data["interfaces"]["GigabitEthernet1/0/20"]["protocols"][
        "other-long-protocol"
    ]
    assert "shutdown_threshold" not in entry
    assert entry["drop_threshold"] == 20
    assert entry["decaps_counter"] == 3


def test_inspection_limits(runtime: Muninn) -> None:
    """A text rate and an unset burst interval occupy separate cells."""
    text = _capture("show_ip_arp_inspection_interfaces_Gi1_0_1/001_untrusted")
    text = text.replace("15                 1", "unlimited       not set")
    data = runtime.parse("iosxe", "show ip arp inspection interfaces Gi1/0/1", text)
    assert data["interfaces"]["GigabitEthernet1/0/1"] == {
        "trust_state": "Untrusted",
        "rate_pps": "unlimited",
    }


@pytest.mark.parametrize(
    ("command", "case"),
    [
        (
            "show spanning-tree summary totals",
            "show_spanning-tree_summary_totals/001_edge_defaults",
        ),
        (
            "show mac address-table address 0017.0100.0001 vlan 10",
            "show_mac_address-table_address_0017.0100.0001_vlan_10/001_dynamic",
        ),
        ("show lldp entry *", "show_lldp_entry_all/002_switch"),
        ("show etherchannel summary", "show_etherchannel_summary/001_tac_r2_no_groups"),
        ("show etherchannel auto", "show_etherchannel_auto/001_basic"),
    ],
)
def test_released_parser_framing(runtime: Muninn, command: str, case: str) -> None:
    """Keep accepting terminal framing and extra lines on released parsers."""
    text = _capture(case)
    framed = f"SW1#{command}\n{text}\nSW1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, framed) == runtime.parse(
        "iosxe", command, text
    )


def test_cdp_optional_peer(runtime: Muninn) -> None:
    """A missing MAC or an incomplete neighbor must not invalidate other links."""
    text = _capture("show_cdp_entry_9300-24UX-1/001_links")
    text = text.replace("a03d.6ea4.6f04", "N/A") + "\nDevice ID: incomplete"
    data = runtime.parse("iosxe", "show cdp neighbors detail", text)
    assert len(data["neighbors"]) == 4


def test_cdp_peer_after_management(runtime: Muninn) -> None:
    """The management address heading ends the entry scopes, not the peer fields."""
    text = _capture("show_cdp_entry_all/001_addresses")
    mac = "Peer Source MAC: 0c30.8047.0000"
    text = text.replace(mac, "") + "\n" + mac
    peers = runtime.parse("iosxe", "show cdp entry *", text)["neighbors"]
    link = peers["GigabitEthernet0/0"]["javelin-morph-mini2-dut3"]["GigabitEthernet0/0"]
    assert link["peer_source_mac"] == "0c30.8047.0000"


def test_blank_inspection_rate(runtime: Muninn) -> None:
    """A burst interval cannot move into the rate column."""
    text = _capture("show_ip_arp_inspection_interfaces_Gi1_0_1/001_untrusted")
    data = runtime.parse(
        "iosxe", "show ip arp inspection interfaces Gi1/0/1", text.replace("15", "  ")
    )
    assert data["interfaces"]["GigabitEthernet1/0/1"] == {
        "trust_state": "Untrusted",
        "burst_interval": 1,
    }


def test_sparse_log(runtime: Muninn) -> None:
    """Read events without Smartlog, a packet count, or a timestamp."""
    text = _capture("show_ip_arp_inspection_log/001_events")
    text = text.replace("Smartlog is not enabled", "").replace("1  DHCP", "-  DHCP")
    text = text.replace("16:35:37 UTC Fri Aug 26 2022", "", 1)
    text = text.replace("10    5006.0484.c213", "-     " + " " * 14, 1)
    data = runtime.parse("iosxe", "show ip arp inspection log", text)
    first, second = data["entries"]
    assert "smartlog" not in data and "num_packets" not in first
    assert "vlan" not in first and "sender_mac" not in first
    assert first["sender_ip"] == "10.1.1.60"
    assert first["reason"] == "DHCP Permit" and "time" not in first
    assert second["time"].startswith("16:35:37")


def test_sparse_mac_traps(runtime: Muninn) -> None:
    """Read just the removed trap with an unset global state."""
    command = "show mac address-table notification change interface HundredGigE 2/0/27"
    text = _capture(command.replace(" ", "_").replace("/", "_") + "/001_disabled")
    text = text.replace("Disabled on", "- on").replace(
        "Disabled       Disabled", "               Enabled"
    )
    data = runtime.parse("iosxe", command, text)
    assert "notification_feature" not in data
    assert data["interfaces"]["HundredGigabitEthernet2/0/27"] == {
        "mac_removed_trap": "Enabled"
    }


def test_sparse_glbp(runtime: Muninn) -> None:
    """Keep a standby address when the active router column is blank."""
    text = _capture("show_glbp_brief/001_forwarders")
    text = text.replace("local           122", "                122", 1)
    text = text.replace("local           -", "local", 1)
    data = runtime.parse("iosxe", "show glbp brief", text)
    group = data["interfaces"]["VLAN220"]["1"]
    assert group["gateway"]["standby_router"] == "122.1.1.2"
    assert "active_router" not in group["gateway"]
    assert group["forwarders"]["1"]["active_router"] == "local"


def test_sparse_cfm(runtime: Muninn) -> None:
    """A missing trigger and defect leave the threshold intact."""
    text = _capture("show_ethernet_cfm_efd_meps/001_triggered")
    text = text.replace("EFD triggered", "EFD -").replace(
        "None          DefMACstatus  No", "              DefMACstatus"
    )
    service = runtime.parse("iosxe", "show ethernet cfm efd meps", text)["domains"][
        "g8032_domain"
    ]["10"]
    assert "efd" not in service
    assert service["meps"]["52"] == {
        "interface": "GigabitEthernet1/4",
        "threshold": "DefMACstatus",
    }


def test_service_columns(runtime: Muninn) -> None:
    """Keep the CE VLANs separate from blank or multiword state cells."""
    text = _capture("show_ethernet_service_instance/001_shared_id")
    text = text.replace("Up", "          10,20", 1).replace("Up", "Admin Down")
    data = runtime.parse("iosxe", "show ethernet service instance", text)
    instances = data["interfaces"]["TenGigabitEthernet0/3/0"]
    assert instances["501"] == {"type": "Static", "ce_vlans": "10,20"}
    assert instances["502"]["state"] == "Admin Down"


def test_wrapped_tunnel(runtime: Muninn) -> None:
    """A wrapped port owns its protocol rows even with an unset threshold."""
    text = _capture("show_l2protocol-tunnel_summary/001_protocols")
    text = text.replace("Gi1/0/3", "TenGigabitEthernet1/0/3\n       ").replace(
        "up", "Admin Down"
    )
    text = text.replace("Packets: 0", "Packets: -")
    result = runtime.parse("iosxe", "show l2protocol-tunnel summary", text)
    assert "drop_threshold" not in result
    port = result["interfaces"]["TenGigabitEthernet1/0/3"]
    assert port["status"] == "Admin Down" and len(port["protocols"]) == 7


def test_sparse_counters(runtime: Muninn) -> None:
    """Keep the drop count in place when a middle counter is blank."""
    text = _capture("show_l2protocol-tunnel_interface_Gi1_0_20/001_counters")
    text = text.replace("7         1         0", "7                   0")
    result = runtime.parse("iosxe", "show l2protocol-tunnel interface Gi1/0/20", text)
    row = result["interfaces"]["GigabitEthernet1/0/20"]["protocols"]["cdp"]
    assert "decaps_counter" not in row and row["drop_counter"] == 0


def test_mrp_port_without_status(runtime: Muninn) -> None:
    """Keep the port when a status is blank or wraps onto the next line."""
    text = _capture("show_mrp_ports/001_disabled").replace("Disabled", "", 1)
    text = text.replace("Gi1/0/2", "FortyGigabitEthernet1/0/2\n       ")
    ports = runtime.parse("iosxe", "show mrp ports", text)["rings"]["1"]["ports"]
    assert ports["GigabitEthernet1/0/1"] == {}
    assert ports["FortyGigabitEthernet1/0/2"]["status"] == "Disabled"


def test_mlacp_sparse_peer(runtime: Muninn) -> None:
    """Peer VLAN states cannot move into empty local columns."""
    command = "show lacp multi-chassis load-balance group 4294967295"
    text = _capture(command.replace(" ", "_") + "/001_synchronized")
    data = runtime.parse("iosxe", command, text.replace("DN/DN", "     "))
    row = data["groups"]["4294967295"]["interfaces"]["1"]
    assert (
        "local_primary_vlan_state" not in row
        and row["peer_primary_vlan_state"] == "ACT"
    )


def test_unset_reverting_timer(runtime: Muninn) -> None:
    """An unavailable timer leaves just the state."""
    command = "show lacp multi-chassis load-balance port-channel 1"
    text = _capture(command.replace(" ", "_") + "/002_reverting")
    data = runtime.parse("iosxe", command, text.replace("19 seconds", "- seconds"))
    row = data["port_channels"]["Port-channel1"]["local_interface_state"]
    assert row["port_state"] == "Reverting" and "reverting_seconds" not in row


@pytest.mark.parametrize(
    ("command", "old", "new", "key"),
    [
        ("show ip arp summary", "0 of", "N/A of", "incomplete_entries"),
        ("show lacp sys-id", "32768", "-", "system_priority"),
        (
            "show hsr ring vlan-filter-drop-count",
            ": 0",
            ": -",
            "vlan_filter_drop_count",
        ),
        (
            "show hsr ring multicast-filter-drop",
            ": 0",
            ": N/A",
            "multicast_filter_drop_count",
        ),
        ("show hsr ring detail", "25 ms", "- ms", "pause_time_ms"),
        ("show hsr ring multicast-filter", "0000.0000.0000", "", "mask"),
    ],
)
def test_missing_values(
    runtime: Muninn, command: str, old: str, new: str, key: str
) -> None:
    """Omit unset numbers and missing filter masks without discarding other data."""
    case = "001_two_rings" if "hsr" in command else "001_basic"
    text = _capture(command.replace(" ", "_") + "/" + case)
    result = runtime.parse("iosxe", command, text.replace(old, new, 1))
    row = result["rings"]["HS1"] if "rings" in result else result
    if "parameters" in row:
        row = row["parameters"]
    if "filters" in row:
        row = row["filters"]["5"]
    assert key not in row


def test_wrapped_vlans(runtime: Muninn) -> None:
    """Keep both VLANs when the comma ends a line."""
    text = _capture("show_hsr_ring_allowed-vlan/001_two_rings")
    result = runtime.parse(
        "iosxe", "show hsr ring allowed-vlan", text.replace("10,20", "10,\n   20")
    )
    assert result["rings"]["HS1"]["allowed_vlans"] == ["10", "20"]


def test_mask_without_address(runtime: Muninn) -> None:
    """Keep an isolated mask in its own column."""
    text = _capture("show_hsr_ring_multicast-filter/001_two_rings")
    data = runtime.parse(
        "iosxe",
        "show hsr ring multicast-filter",
        text.replace("0100.5e00.0001", " " * 14),
    )
    assert data["rings"]["HS1"]["filters"]["5"] == {"mask": "0000.0000.0000"}


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show ip arp inspection interfaces Gi1/0/1", "001_untrusted"),
        ("show l2protocol-tunnel interface Gi1/0/20", "001_counters"),
        (
            "show mac address-table notification change interface HundredGigE 2/0/27",
            "001_disabled",
        ),
    ],
)
def test_interface_pipe(runtime: Muninn, command: str, case: str) -> None:
    """A pipe attached to the interface is not part of its name."""
    text = _capture(command.replace(" ", "_").replace("/", "_") + "/" + case)
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + "|count", text)


def test_glbp_full_interface(runtime: Muninn) -> None:
    """Read an adjacent numeric group and preserve a multiword state."""
    text = _capture("show_glbp_brief/001_forwarders")
    text = text.replace("Vl220       ", "Gi1/0/1.1001", 1)
    text = text.replace("255 Active", "255 Admin Down", 1).replace(
        "local           122.1.1.2", "local", 1
    )
    data = runtime.parse("iosxe", "show glbp brief", text)
    gateway = data["interfaces"]["GigabitEthernet1/0/1.1001"]["1"]["gateway"]
    assert gateway["state"] == "Admin Down" and gateway["active_router"] == "local"


def test_unexpected_mlacp_row(runtime: Muninn) -> None:
    """A pair of dashes outside the state legend cannot hide a bad peer row."""
    command = "show lacp multi-chassis load-balance group 4294967295"
    text = _capture(command.replace(" ", "_") + "/001_synchronized")
    text = text.replace(
        "Peer Information:", "Peer Information:\nUnreadable - a row - b"
    )
    with pytest.raises(ParseError, match="Unreadable"):
        runtime.parse("iosxe", command, text)
