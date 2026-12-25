"""Exercise IOS-XR Layer 2 command arguments and incomplete or damaged entries."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "cisco_iosxr"


def _capture(case: str) -> str:
    return (_ROOT / case / "input.txt").read_text()


def test_group_down(runtime: Muninn) -> None:
    """An access interface may be down and the group may lack core links."""
    text = _capture("show_evpn_group/001_ready")
    text = (
        text.split("Core Interfaces:")[0]
        + "Access Interfaces:"
        + text.split("Access Interfaces:")[1].replace(": up", ": down")
    )
    result = runtime.parse("iosxr", "show evpn group", text)
    assert result["groups"]["1"] == {
        "state": "Ready",
        "access_interfaces": {"Bundle-Ether1": {"state": "down"}},
    }


@pytest.mark.parametrize("detail", [False, True])
def test_internal_ids(runtime: Muninn, detail: bool) -> None:
    """The table keeps both segment IDs and rejects duplicate paths."""
    command = "show evpn internal-id" + (" detail" if detail else "")
    directory = "show_evpn_internal-id" + ("_detail" if detail else "")
    text = _capture(directory + "/001_srv6")
    assert len(runtime.parse("iosxr", command, text)["1"]) == 2
    with pytest.raises(ParseError, match="0x00000000"):
        runtime.parse("iosxr", command, text + "\n" + text.strip().splitlines()[-1])


@pytest.mark.parametrize(
    ("case", "original"),
    [
        ("show_evpn_internal-label_detail/001_legacy", "10.70.21.21"),
        ("show_evpn_ethernet-segment_private/003_filters", "API Timer Event"),
        ("show_ethernet_cfm_peer_meps/001_domains", "0001.02ff.0705"),
        ("show_spanning-tree_pvrst_a/001_ports", "Gi0/7/0/1"),
        ("show_vlan_interface/001_tags", "Gi0/0/0/0.20"),
        ("show_l2vpn_xconnect_mp2mp_detail/001_bgp", "Control word"),
    ],
)
def test_bad_row(runtime: Muninn, case: str, original: str) -> None:
    """An unreadable data row must be identified, even inside a nested table."""
    text = _capture(case)
    command = case.split("/")[0].replace("_", " ")
    row = next(line for line in text.splitlines() if original in line)
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxr", command, text.replace(row, "unreadable row", 1))


def test_mac_bindings(runtime: Muninn) -> None:
    """A second IP is valid, but a repeated binding is an error."""
    text = _capture("show_l2vpn_mac-learning_mac_all_location/001_addresses")
    with pytest.raises(ParseError, match=r"10\.1\.2\.91"):
        runtime.parse(
            "iosxr",
            "show l2vpn mac-learning mac all location 0/0/CPU0",
            text.replace("10.1.2.93", "10.1.2.91"),
        )


def test_partial_pseudowire(runtime: Muninn) -> None:
    """A down pseudowire can lack the negotiated parameters and state detail."""
    text = _capture("show_l2vpn_xconnect_mp2mp_detail/001_bgp")
    partial = text.split("PW class")[0].replace("up ( established )", "waiting")
    result = runtime.parse("iosxr", "show l2vpn xconnect mp2mp detail", partial)
    xc = result["groups"]["gr1"]["mp1"]["xconnects"]["mp1.1:2"]
    assert xc["segment_2"] == {
        "neighbor": "10.4.1.1",
        "pw_id": 65538,
        "state": "waiting",
    }


def test_group_prompt_and_blank_member(runtime: Muninn) -> None:
    """An unreported member state leaves the interface in its group."""
    text = _capture("show_evpn_group/001_ready").replace("Bundle-Ether2: up", "BE2:")
    prompt = "RP/0/RP0/CPU0:router#"
    output = f"{prompt}show evpn group\nMon Oct 22 10:43:37.980 EDT\n{text}\n{prompt}"
    result = runtime.parse("iosxr", "show evpn group", output.replace("\n", "\r\n"))
    assert result["groups"]["1"]["core_interfaces"]["Bundle-Ether2"] == {}


def test_vlan_blank_columns(runtime: Muninn) -> None:
    """Keep inner VLAN, MTU, and state in their own columns on wrapped rows."""
    text = _capture("show_vlan_interface/001_tags")
    text = text.replace("Gi0/0/0/0.10", "GigabitEthernet0/0/0/0.10\n")
    text = text.replace("10   10", "     10").replace("1608", "--")
    result = runtime.parse(
        "iosxr", "show vlan interface", text.replace("1604  admin-down", "1604")
    )
    first, second = result["interfaces"].values()
    assert first == {
        "second_vlan": 10,
        "encapsulation": "Double 802.1Q",
        "service": "L3",
        "line_protocol_state": "admin-down",
    }
    assert second["mtu"] == 1604 and "line_protocol_state" not in second


def test_peer_blank_counters(runtime: Muninn) -> None:
    """Blanks in a timed out peer row must not shift subsequent counters."""
    text = _capture("show_ethernet_cfm_peer_meps/001_domains")
    text = text.replace("V     10", "T     10").replace("Up      ", "        ", 1)
    text = text.replace("2      0     0     2", "2            4")
    result = runtime.parse("iosxr", "show ethernet cfm peer meps", text)
    peer = result["domains"]["dom3"]["ser3"]["meps"]["1"]["peers"]["10"]
    assert peer == {
        "status": "T",
        "mac_address": "0001.02ff.0706",
        "up_downtime": "00:01:35",
        "ccm_received": 2,
        "rdi": 4,
    }


def test_one_sided_parameters(runtime: Muninn) -> None:
    """A single signaled value can belong to either side of a pseudowire."""
    text = _capture("show_l2vpn_xconnect_mp2mp_detail/001_bgp")
    text = text.replace("16031", "     ").replace(
        "1                              2", "1"
    )
    text = text.replace("PW ID 65538", "PW ID -").replace(
        "Remote CE ID: 2", "Remote CE ID: N/A"
    )
    result = runtime.parse("iosxr", "show l2vpn xconnect mp2mp detail", text)
    xc = result["groups"]["gr1"]["mp1"]["xconnects"]["mp1.1:2"]
    pw = xc["segment_2"]
    assert "remote_ce_id" not in xc and "pw_id" not in pw
    assert pw["remote"]["label"] == 16045 and "label" not in pw["local"]
    assert pw["local"]["ce_id"] == 1 and "ce_id" not in pw["remote"]


def test_wrapped_mac(runtime: Muninn) -> None:
    """Keep the address following a long next hop."""
    command = "show l2vpn mac-learning mac all location 0/0/CPU0"
    text = _capture("show_l2vpn_mac-learning_mac_all_location/002_interfaces")
    wrapped = text.replace("Te0/0/0/24.2448", "TenGigabitEthernet0/0/0/24.2448\n")
    assert runtime.parse("iosxr", command, wrapped) == runtime.parse(
        "iosxr", command, text
    )


def test_partial_stp_ports(runtime: Muninn) -> None:
    """A wrapped port can lack its cost and designated port."""
    text = _capture("show_spanning-tree_pvrst_MSTP/001_local_root")
    text = text.replace(
        "Gi0/5/0/0 128.1 20000 DSGN FWD", "GigabitEthernet0/5/0/0\n 128.1 - DSGN idle"
    )
    text = text.replace("6588 128.1", "6588")
    result = runtime.parse("iosxr", "show spanning-tree pvrst MSTP", text)
    port = result["vlans"]["10"]["interfaces"]["GigabitEthernet0/5/0/0"]
    assert port["status"] == "idle" and "cost" not in port
    assert "designated_port_number" not in port


def test_partial_gateways(runtime: Muninn) -> None:
    """A wrapped VLAN list and optional counters stay in the right instance."""
    text = _capture("show_spanning-tree_mstag_A/001_roles")
    text = text.replace("1-9,32", "1-9,\n    32").replace(
        "Topology Changes: 123", "Topology Changes: --"
    )
    result = runtime.parse("iosxr", "show spanning-tree mstag A", text)
    instance = result["interfaces"]["GigabitEthernet0/0/0/1"]["instances"]["0"]
    assert instance["vlan_ids"] == ["1-9", "32-39", "41-4094"]
    assert "topology_changes" not in instance
    text = _capture("show_spanning-tree_pvstag_foo/001_bundle")
    text = text.replace("(Up)", "(Idle)").replace("BPDUs sent:       10", "")
    result = runtime.parse("iosxr", "show spanning-tree pvstag foo", text)
    gateway = result["interfaces"]["Bundle-Ether1000"]["2100"]
    assert gateway["state"] == "Idle" and "bpdus_sent" not in gateway


def test_segment_blocks(runtime: Muninn) -> None:
    """Omitted history and checkpoint peers must not change diagnostic scope."""
    text = _capture("show_evpn_ethernet-segment_private/003_filters")
    text = text[: text.index("Object:")] + text[text.index("Diagnostic ESI") :]
    text = text[: text.index("Nexthop Info")] + text[text.index("Forced State") :]
    text = text.replace("BE601                              10.99.99.3", "BE601")
    text = text.replace("24006", "--").replace("65000:10,", "1.101:10")
    command = "show evpn ethernet-segment private"
    segment = runtime.parse("iosxr", command, text)["Bundle-Ether601"]
    assert segment["nexthops"] == ["10.99.99.4"]
    assert segment["local_filters"] == {"srv6": "1:16"}
    assert segment["diagnostics"]["forced_state"] == "Up"
    assert segment["es_ead_update"]["route_distinguishers"]["10.99.99.3:1"][
        "route_targets"
    ] == ["1.101:10"]
    with pytest.raises(ParseError, match="Bogus"):
        runtime.parse("iosxr", command, text.replace("Ready", "Ready\nBogus: -", 1))


def test_segment_statistics(runtime: Muninn) -> None:
    """A withdrawal can be printed without an advertisement."""
    text = _capture("show_evpn_ethernet-segment_private/003_filters")
    text = text.replace("2 27/10 07:09:23.870 00000000|   1", "|   -", 1)
    result = runtime.parse("iosxr", "show evpn ethernet-segment private", text)
    stat = result["Bundle-Ether601"]["statistics"]["RT"]
    assert stat == {"wdw": {"last_time": "27/10 07:09:23.675", "last_arg": "00000000"}}


def test_blank_path_values(runtime: Muninn) -> None:
    """The next hop and role survive when the last column is empty."""
    text = _capture("show_evpn_internal-id_detail/001_srv6")
    text = text.replace("cafe:0:400:e000::", "")
    result = runtime.parse("iosxr", "show evpn internal-id detail", text)
    tag = result["1"]["0034.3434.3434.3434.3434"]["0"]
    assert tag["paths"]["4.4.4.4"]["0x00000000"] == {"role": "B"}
    assert tag["pathlists"]["EAD/EVI"]["4.4.4.4"] == {}
    text = _capture("show_evpn_internal-label_detail/001_legacy")
    result = runtime.parse(
        "iosxr", "show evpn internal-label detail", text.replace("24012", "")
    )
    paths = result["5"]["0012.12ff.0000.0000.0002"]["0"]["pathlists"]
    assert paths["Summary"]["10.10.10.10"] == {"role": "B"}


def test_mac_without_ip_after_binding(runtime: Muninn) -> None:
    """A MAC-only row can precede or follow an IP binding."""
    command = "show l2vpn mac-learning mac all location 0/0/CPU0"
    text = _capture("show_l2vpn_mac-learning_mac_all_location/001_addresses")
    row = next(line for line in text.splitlines() if "10.1.1.11" in line)
    bare = row.split("10.1.1.11")[0]
    expected = runtime.parse("iosxr", command, text)
    assert runtime.parse("iosxr", command, text + "\n" + bare) == expected
    assert (
        runtime.parse("iosxr", command, text.replace(row, bare + "\n" + row))
        == expected
    )
    with pytest.raises(ParseError, match="1000.00ff.0102"):
        runtime.parse("iosxr", command, text + "\n" + bare + "\n" + bare)


def test_legacy_mac_event(runtime: Muninn) -> None:
    """Sharing the event reader preserves the released MAC parser's spacing."""
    text = _capture("show_evpn_evi_mac_private/002_legacy_history")
    result = runtime.parse(
        "iosxr", "show evpn evi mac private", text.replace(" Create", "  Create")
    )
    assert (
        result["7"]["001b.01ff.0001"]["10.196.7.8"]["events"][0]["event"] == " Create"
    )
