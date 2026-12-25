"""Check malformed rows, duplicate keys, and partial IOS-XE reports."""

from pathlib import Path

import pytest

from muninn import ParseError
from muninn.os import OS
from muninn.runtime import Muninn

_FIXTURES = Path(__file__).parent / "iosxe"


def _capture(command: str, case: str) -> str:
    return (_FIXTURES / command.replace(" ", "_") / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case", "marker"),
    [
        ("show bgp l2vpn evpn evi 101", "001_evpn", "*mi"),
        ("show memory dead total", "001_pools", "Virtual Exec"),
        ("show call admission statistics detailed", "001_inactive", "dropped FSOL"),
        ("show mpls traffic-eng fast-reroute database detail", "002_p2p", "OutLabel"),
        ("show mpls tp tunnel-tp 1 lsps detail", "001_standby", "in label"),
        ("show xdr linecard", "001_peers", "IPC messages"),
    ],
)
def test_unreadable_row(command: str, case: str, marker: str) -> None:
    """Report the bad row even if other entries are valid."""
    output = _capture(command, case)
    row = next(line for line in output.splitlines() if marker in line)
    with pytest.raises(ParseError, match="ValueError: .*unreadable"):
        Muninn.parse(OS.CISCO_IOSXE, command, output.replace(row, "unreadable", 1))


def test_duplicate_allocation() -> None:
    """A repeated name is valid until the program counter also repeats."""
    command = "show memory dead total"
    output = _capture(command, "001_pools")
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse(OS.CISCO_IOSXE, command, output.replace("6C19CD6", "6C2D241"))


def test_down_path_without_labels() -> None:
    """An inactive path can omit the forwarding information."""
    command = "show mpls traffic-eng fast-reroute database detail"
    output = _capture(command, "002_p2p")
    prefix, _, rest = output.partition("ready")
    output = prefix + "down (signaling)\n\n" + rest.split("\n\n", 1)[1]
    data = Muninn.parse(OS.CISCO_IOSXE, command, output)
    path = data["p2p_lsps"]["1.1.1.1"]["13"]["2"]
    assert path == {"destination": "3.3.3.3", "state": "down (signaling)"}


def test_optional_bgp_metric() -> None:
    """A missing metric leaves the local preference and dotted AS path intact."""
    command = "show bgp neighbors 10.121.1.2 advertised-routes"
    output = _capture(command, "001_wrapped")
    output = output.replace("0    300", "-    300").replace("209 64520", "1.209 64520")
    result = Muninn.parse(OS.CISCO_IOSXE, command, output)
    path = result["routes"]["0.0.0.0"][0]
    assert "metric" not in path
    assert path["local_pref"] == 300
    assert path["path"] == "1.209 64520"
    alias = command.replace("show bgp", "show ip bgp")
    assert Muninn.parse(OS.CISCO_IOSXE, alias, output) == result


def test_adjacency_compatibility() -> None:
    """Keep ancillary lines and prompts compatible with the released command."""
    output = _capture("show adjacency vlan 3 prefix link ipv4 detail", "001_ipv4")
    output = output.replace("0 packets", "- packets").replace("epoch 0", "epoch --")
    output += "\nAdditional detail: enabled\nR1#"
    result = Muninn.parse(OS.CISCO_IOSXE, "show adjacency detail", output)
    entry = result["adjacencies"]["ABCD:2::2"]["Vlan3"]
    assert entry["source"] == "VXLAN Transport tunnel"
    assert "packets" not in entry and "epoch" not in entry


def test_full_width_preference() -> None:
    """Preserve a full preference and omit the blank path."""
    command = "show bgp l2vpn evpn evi 101"
    output = _capture(command, "001_evpn").replace(
        "0    100      0 ?", "0 123456      0"
    )
    data = Muninn.parse(OS.CISCO_IOSXE, command, output)
    rd = data["route_distinguishers"]["172.16.254.5:101"]
    path = next(iter(rd["routes"].values()))["paths"][1]
    assert (path["metric"], path["locprf"], path["weight"]) == (0, 123456, 0)
    assert "origin" not in path


def test_eigrp_vrfs() -> None:
    """Keep the same link-local address independent across two VRFs."""
    output = _capture(
        "show eigrp address-family ipv6 vrf test 200 neighbors gi", "001_wrapped"
    )
    other = (
        output.replace("VRF()", "VRF(red)").replace("1598", "-").replace("0  3", "0")
    )
    command = "show eigrp address-family ipv6 vrf test 200 neighbors Gi1/0/1"
    data = Muninn.parse(
        OS.CISCO_IOSXE, command, output.replace("VRF()", "VRF(blue)") + "\n" + other
    )
    vrfs = data["instances"]["test"]["vrfs"]
    peers = [
        v["autonomous_systems"]["200"]["neighbors"]["GigabitEthernet1/0/1"][
            "FE80::2A5:BFFF:FE53:D442"
        ]
        for v in vrfs.values()
    ]
    assert peers[0]["srtt_ms"] == 1598 and peers[0]["sequence_number"] == 3
    assert "srtt_ms" not in peers[1] and "sequence_number" not in peers[1]


def test_eigrp_blank_rto() -> None:
    """A blank timeout must not consume the queue or sequence number."""
    output = _capture(
        "show eigrp address-family ipv6 vrf test 200 neighbors gi", "001_wrapped"
    )
    command = "show eigrp address-family ipv6 vrf test 200 neighbors Gi1/0/1"
    result = Muninn.parse(OS.CISCO_IOSXE, command, output.replace("5000", "    "))
    table = result["instances"]["test"]["autonomous_systems"]["200"]
    peer = table["neighbors"]["GigabitEthernet1/0/1"]["FE80::2A5:BFFF:FE53:D442"]
    assert "rto" not in peer
    assert peer["queue_count"] == 0 and peer["sequence_number"] == 3


def test_cef_uid_echo_and_optional_client() -> None:
    """Accept a prompt before the short echo and a missing client section."""
    command = "show cef uid"
    output = _capture(command, "001_global").partition("CEF UID Client")[0]
    result = Muninn.parse(OS.CISCO_IOSXE, command, f"R1#{command}\r\n{output}\r\nR1#")
    assert result["groups"]["active"] == 1 and "client_key" not in result


def test_blank_traffic_columns() -> None:
    """Retain the reported counter in its own column."""
    output = _capture("show cef interface fastethernet policy-statistics", "001_input")
    output = output.replace("5             500", "              500").replace(
        "3             300", "3"
    )
    data = Muninn.parse(OS.CISCO_IOSXE, output.splitlines()[0], output)
    policy = data["interfaces"]["FastEthernet0/1/0"]["policy_accounting"]["input"]
    assert policy["indices"]["1"] == {"bytes": 500}
    assert policy["indices"]["2"] == {"packets": 3}


def test_sub_lsp_destinations() -> None:
    """Allow several destinations to share a multipoint path."""
    command = "show mpls traffic-eng fast-reroute database detail"
    output = _capture(command, "002_p2p")
    path = output.split("P2P LSPs:")[1].strip().split("\n\n")[0]
    output += "\n" + path + "\n" + path.replace("3.3.3.3", "4.4.4.4")
    data = Muninn.parse(
        OS.CISCO_IOSXE, command, output.replace("Te0/0/8:implicit-null", "Te0/0/8:")
    )
    paths = data["p2mp_sub_lsps"]["1.1.1.1"]["13"]["2"]
    assert set(paths) == {"3.3.3.3", "4.4.4.4"}
    assert "out_label" not in paths["3.3.3.3"]


def test_reservations_with_blanks() -> None:
    """Distinguish global and sub-pool reservations when one is absent."""
    command = "show mpls traffic-eng link-management advertisements"
    output = _capture(command, "001_downstream")
    output = output.replace("50000            0", "50000             ").replace(
        "40000", "     "
    )
    table = Muninn.parse(OS.CISCO_IOSXE, command, output)["links"]["2"]["downstream"]
    assert table["0"] == {"global_pool_kbps": 50000}
    assert table["7"] == {"sub_pool_kbps": 0}


@pytest.mark.parametrize(
    ("directory", "case", "printed", "replacement", "missing"),
    [
        (
            "show bgp wildcard all summary",
            "001_peak",
            "590279040",
            "-",
            "memory.network_entries.bytes",
        ),
        ("show bootflash", "001_paths", "489017344", "-", "used_bytes"),
        ("show bootflash", "001_paths", "4096", "-", "files./bootflash/.length"),
        (
            "show memory dead total",
            "001_pools",
            "3791419980",
            "-",
            "pools.Processor.total_bytes",
        ),
        ("show memory dead total", "001_pools", "3000", "-", "dynamic_heap_limit_mb"),
        (
            "show memory fragment",
            "001_processor",
            "1869340506",
            "N/A",
            "free_memory_size",
        ),
        (
            "show memory fragment",
            "001_processor",
            "525056",
            "--",
            "allocator_pc_summary.Processor.ACE command con."
            "5AAC619E5000+13D50888.total",
        ),
        ("show processes 89", "001_waiting", "TTY 0", "TTY -", "processes.89.tty"),
        (
            "show processes 89",
            "001_waiting",
            "21496",
            "N/A",
            "processes.89.memory_usage.stack_bytes",
        ),
        (
            "show processes 89",
            "001_waiting",
            "0.00%",
            "-",
            "processes.89.cpu_usage.cpu_five_sec",
        ),
        (
            "show processes 89",
            "001_waiting",
            "256,",
            "--,",
            "processes.89.cpu_usage.invoked",
        ),
        (
            "show call admission statistics",
            "001_active",
            "rejected 0",
            "rejected -",
            "calls_rejected",
        ),
        (
            "show mpls tp summary",
            "001_protection",
            "1000",
            "-",
            "timers.psc_fast_timer_ms",
        ),
        ("show mpls tp summary", "001_protection", "up: 500", "up: --", "endpoints.up"),
        (
            "show mpls tp tunnel-tp 1 lsps detail",
            "001_standby",
            "Te0/0/13",
            "-",
            "tunnels.1.lsps.working.interface",
        ),
        (
            "show mpls ldp nsr statistics",
            "001_peers",
            "msg sent: 0",
            "msg sent: -",
            "acknowledgments.Label Request.sent",
        ),
        (
            "show mgmt-traffic control ipv4",
            "001_protocols",
            "3.3.3.3",
            "N/A",
            "ip_address",
        ),
        ("show usbflash0 filesys", "001_usb", "/mnt/usb0", "-", "filesystem_path"),
        (
            "show file information bootflash",
            "001_package",
            "IOSXE_PACKAGE",
            "unknown",
            "type",
        ),
    ],
)
def test_placeholder(
    directory: str, case: str, printed: str, replacement: str, missing: str
) -> None:
    """Remove just the affected field, preserving all neighboring values."""
    source = _FIXTURES / directory.replace(" ", "_") / "command.txt"
    command = source.read_text().strip() if source.exists() else directory
    output = _capture(directory, case)
    assert printed in output
    expected = Muninn.parse(OS.CISCO_IOSXE, command, output)
    entry = expected
    *parents, field = missing.split(".")
    for parent in parents:
        entry = entry[parent]
    del entry[field]
    edited = output.replace(printed, replacement, 1)
    assert Muninn.parse(OS.CISCO_IOSXE, command, edited) == expected
