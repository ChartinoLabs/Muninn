"""Check additional command forms against existing captures and malformed rows."""

import json
import re
from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent


@pytest.mark.parametrize(
    ("os", "command", "source"),
    [
        ("nxos", "show bgp sessions vrf all", "show_bgp_sessions/001_multi_vrf"),
        ("nxos", "show track ip route brief", "show_track_brief/001_ip_route"),
        ("nxos", "show track ip sla brief", "show_track_brief/004_genie_golden2"),
        (
            "nxos",
            "show track list boolean and brief",
            "show_track_list_boolean_brief/001_never",
        ),
        (
            "nxos",
            "show ipv6 route vrf all",
            "show_ipv6_route/001_multi_vrf_mixed_protocols",
        ),
        ("nxos", "show ipv6 route vrf all", "show_ipv6_route/003_eigrp_subinterfaces"),
        (
            "nxos",
            "show bgp l2vpn evpn route-type 5 vrf blue",
            "show_bgp_l2vpn_evpn_route-type_5/001_imported",
        ),
        *(
            ("nxos", "show ip ospf interface vrf all", f"show_ip_ospf_interface/{case}")
            for case in (
                "001_broadcast_loopback_shamlink",
                "002_passive_bfd_md_auth",
                "003_combined_ip_process_line",
            )
        ),
        (
            "juniper_junos",
            "show route protocol ospf table inet.0",
            "show_route_protocol_ospf/001_multiple_tables",
        ),
        (
            "linux",
            "vim-cmd vmsvc/snapshot.get 42",
            "vim-cmd_vmsvc_snapshot.get_42/001_root",
        ),
        ("linux", "ls -al /tmp", "ls_-l/001_symlinks"),
        ("linux", "iwlist wlan2 scanning", "iwlist_wlan1_scanning/001_rates"),
    ],
)
def test_shared_capture(runtime: Muninn, os: str, command: str, source: str) -> None:
    """A selector changes the command, leaving all printed fields intact."""
    case = _ROOT / os / source
    raw = (case / "input.txt").read_text()
    if os == "linux":
        raw = f"root@host:~# {command}\n{raw}\nroot@host:~#".replace("\n", "\r\n")
    assert runtime.parse(os, command, raw) == json.loads(
        (case / "expected.json").read_text()
    )


def test_ipv4_prefix_detail(runtime: Muninn) -> None:
    """The detail view retains the SID, flags, and interface handle."""
    case = _ROOT / "cisco_iosxr/show_bgp_ipv4_unicast_101.0.0.2_32/001_update_groups"
    result = runtime.parse(
        "iosxr",
        "show bgp ipv4 unicast 101.0.0.2/32 detail",
        (case / "input.txt").read_text(),
    )
    assert result["srv6_vpn_sid"] == "fc00:c000:1002:e008::/64"
    assert result["paths"]["1"]["if_handle"] == "0x2000802c"
    assert result["paths"]["1"]["import_flags"] == "0x020"


@pytest.mark.parametrize(
    ("os", "command"),
    [
        ("iosxr", "show cdp interface detail"),
        ("iosxr", "show cdp interface detail 1"),
        ("iosxr", "show mpls interfaces all 1"),
        ("iosxr", "show mpls ldp neighbor vrf blue summary 1 detail"),
        ("junos", "show route protocol static"),
        ("junos", "show route protocol ospf 192.0.2.1"),
        ("junos", "show route protocol static table inet.0"),
        ("iosxr", "show mpls interfaces summary"),
        ("iosxr", "show route vrf all ipv4 local"),
        ("iosxr", "show bgp l2vpn evpn rd 2000:90:11:1::/64 detail"),
        ("iosxr", "show ospf vrf vrf all-inclusive neighbor"),
        ("junos", "show route protocol ospf table detail"),
        ("junos", "show interfaces vrf"),
        ("nxos", "show bgp l2vpn evpn route-type 5 vrf summary"),
        ("linux", "iwlist wlan0 scanning | head"),
    ],
)
def test_invalid_selectors(runtime: Muninn, os: str, command: str) -> None:
    """Reject reserved keywords and incomplete or piped commands."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse(os, command, "unrecognized")


@pytest.mark.parametrize(
    ("os", "command", "case", "old", "new"),
    [
        (
            "linux",
            "bluetoothctl show",
            "bluetoothctl_show/001_advertising",
            "Powered: no",
            "Powered: invalid",
        ),
        ("linux", "pct list", "pct_list/001_containers", "101 ", "100 "),
        (
            "nxos",
            "show vpc peer-keepalive",
            "show_vpc_peer-keepalive/001_alive",
            "1000 msec",
            "1000",
        ),
        (
            "linux",
            "iwlist wlan0 scanning",
            "iwlist_wlan1_scanning/001_rates",
            "Mode:Master",
            "invalid row",
        ),
        (
            "nxos",
            "show flogi database",
            "show_flogi_database/001_aliases",
            "fc1/33",
            "invalid",
        ),
    ],
)
def test_invalid_row(
    runtime: Muninn, os: str, command: str, case: str, old: str, new: str
) -> None:
    """A bad row must be identified even if the rest of the table parses."""
    raw = (_ROOT / os / case / "input.txt").read_text()
    assert old in raw
    with pytest.raises(ParseError) as error:
        runtime.parse(os, command, raw.replace(old, new, 1))
    assert new.strip() in str(error.value)


def test_peer_state(runtime: Muninn) -> None:
    """Preserve unfamiliar states without adding absent timestamps."""
    case = _ROOT / "nxos/show_vpc_peer-keepalive/002_disabled"
    raw = (case / "input.txt").read_text().replace("Disabled", "Down")
    raw = raw.replace("(-n-a-) seconds, (-n-a-) msec", "N/A")
    result = runtime.parse("nxos", "show vpc peer-keepalive", raw)
    assert "last_update_seconds" not in result
    assert result["keepalive_status"] == "Down"
    assert "last_receive_at" not in result


def _capture(directory: str) -> str:
    return next((_ROOT / directory).glob("*/input.txt")).read_text()


def test_legacy_prefix_extensions(runtime: Muninn) -> None:
    """Keep parsing previously ignored connector and advertisement lines."""
    raw = _capture("cisco_iosxr/show_bgp_vpnv4_unicast_vrf_VRF_1_200.1.1.0_24")
    raw = raw.replace("Connector: type: 1", "Connector: unsupported", 1)
    line = "Not advertised to any peer"
    result = runtime.parse(
        "iosxr", "show ip bgp 200.1.1.0/24", raw.replace(line, f"{line}\n{line}", 1)
    )
    assert "connector_type" not in result["paths"]["2"]
    assert result["paths"]["2"]["source_rd"] == "50.1.1.5:0"


def test_local_sid_columns_and_scopes(runtime: Muninn) -> None:
    """Separate repeated networks and preserve gaps in the SID columns."""
    raw = _capture("cisco_iosxr/show_bgp_vrf_SRV6_L3VPN_BE_ipv4_unicast_local-sids")
    raw = raw.replace("*> 1.1.", "   1.1.").replace("per-vrf", "       ", 1)
    second = (
        raw[raw.index("BGP VRF ") :]
        .replace("SRV6_L3VPN_BE", "blue")
        .replace("MAIN", "")
    )
    vrfs = runtime.parse("iosxr", raw.splitlines()[0], raw + "\n" + second)["vrfs"]
    first = vrfs["SRV6_L3VPN_BE"]["route_distinguishers"]["100:1"]["routes"][
        "1.1.1.1/32"
    ][0]
    assert first == {"local_sid": "fc00:c000:1001:e000::", "locator": "MAIN"}
    other = vrfs["blue"]["route_distinguishers"]["100:1"]["routes"]["100.0.0.1/32"][0]
    assert other["alloc_mode"] == "per-vrf" and "locator" not in other


def test_partial_adjacency(runtime: Muninn) -> None:
    """Keep hyphenated states when counters and uptime are absent."""
    raw = _capture("cisco_iosxr/show_ospf_mpls1_vrf_all-inclusive_neighbor")
    raw = raw.replace("1     FULL/  -        00:00:38", "-     2-WAY/DROTHER   --", 1)
    raw = raw.replace("Neighbor is up for 2d18h", "").replace("count: 2", "count: --")
    result = runtime.parse("iosxr", "show ospf mpls1 vrf all-inclusive neighbor", raw)
    assert "total_neighbor_count" not in result
    assert result["neighbors"]["GigabitEthernet0/0/0/0"]["100.100.100.100"] == {
        "state": "2-WAY",
        "role": "DROTHER",
        "address": "100.10.0.2",
    }


def test_wrapped_unit(runtime: Muninn) -> None:
    """Attach the wrapped index to the correct logical unit."""
    raw = _capture("juniper_junos/show_interfaces_ge-0_0_1.0")
    raw = raw.replace("ge-0/0/1.0 ", "ge-0/0/1.1234\n     ")
    units = runtime.parse("junos", "show interfaces ge-0/0/1.1234", raw)[
        "logical_interfaces"
    ]
    assert units["ge-0/0/1.1234"]["index"] == 333


def test_sparse_flogi(runtime: Muninn) -> None:
    """Keep the alias on a wrapped interface with no node name."""
    raw = _capture("nxos/show_flogi_database").replace("fc1/33", "fc1/33\n  ")
    raw = raw.replace("aa:bb:cc:dd:ee:ff:00:00", "", 1).replace("= 21.", "= --.")
    result = runtime.parse("nxos", "show flogi database", raw)
    assert "total_flogi" not in result
    assert result["interfaces"]["fc1/33"]["10"]["aa:bb:cc:dd:ee:ff:00:11"] == {
        "fcid": "0x000000",
        "alias": "SAN_PORT_1",
    }


def test_guest_columns(runtime: Muninn) -> None:
    """Leave blank lock, address, and trailing columns in place."""
    raw = _capture("linux/pct_list").replace("             netmiko", "backup")
    assert runtime.parse("linux", "pct list", raw)["containers"]["100"] == {
        "status": "stopped",
        "lock": "backup",
    }
    raw = _capture("linux/qm_list").replace("1111111", "")
    assert "pid" not in runtime.parse("linux", "qm list", raw)["vms"]["100"]
    raw = _capture("linux/vzlist").replace("- ", "  ", 1)
    guest = runtime.parse("linux", "vzlist", raw)["containers"]["1110"]
    assert "ip_addr" not in guest and guest["hostname"] == "something"


def test_scan_placeholders(runtime: Muninn) -> None:
    """Retain adjacent channel, rate, and cipher data across placeholders."""
    raw = _capture("linux/iwlist_wlan0_scanning")
    for old in ("2.412", "-87", "69ms", "Pairwise Ciphers (1)", "Version 1", "1 Mb/s"):
        raw = raw.replace(old, re.sub(r"-?\d+(?:\.\d+)?", "--", old), 1)
    scan = runtime.parse("linux", "iwlist wlan0 scanning", raw)
    cell = scan["interfaces"]["wlx6245b4e66e1a"]["01"]
    assert not {"frequency_ghz", "last_beacon_ms_ago", "signal_level_dbm"} & cell.keys()
    assert cell["channel"] == 1 and cell["bit_rates_mbps"][0] == 2
    security = cell["security"]["IEEE 802.11i/WPA2"]
    assert "version" not in security and "pairwise_cipher_count" not in security
    assert security["pairwise_ciphers"] == ["CCMP"]


def test_missing_linux_values(runtime: Muninn) -> None:
    """Omit missing sizes and dates and retain an explicit zero total."""
    raw = _capture("linux/ls_-l").replace("7060381696", "--")
    files = runtime.parse("linux", "ls -l", raw)["files"]
    assert "size" not in files["aci-apic-dk9.5.1.2e.iso"]
    assert runtime.parse(
        "linux", "ls -l", raw.splitlines()[1].replace("6894908", "0")
    ) == {"files": {}, "total": 0}
    raw = (_ROOT / "linux/curl_-V/001_linux/input.txt").read_text()
    assert "release_date" not in runtime.parse(
        "linux", "curl -V", raw.replace("2022-08-31", "N/A")
    )


def test_snapshot_ids(runtime: Muninn) -> None:
    """Preserve each snapshot once under its own ID."""
    raw = _capture("linux/vim-cmd_vmsvc_snapshot.get_42")
    second = raw[raw.index("--Snapshot Name") :].replace(": 8", ": 9")
    cmd = "vim-cmd vmsvc/snapshot.get 42"
    assert set(runtime.parse("linux", cmd, raw + "\n" + second)["root"]) == {"8", "9"}
    with pytest.raises(ParseError):
        runtime.parse("linux", cmd, raw + "\n" + second.replace(": 9", ": 8"))


def test_bracketed_vm_name(runtime: Muninn) -> None:
    """Keep a bracketed label in the VM name before the datastore."""
    raw = _capture("linux/vim-cmd_vmsvc_getallvms").replace("P1-4 ", "P1-4 [dev] ", 1)
    vm = runtime.parse("linux", "vim-cmd vmsvc/getallvms", raw)["vms"]["42"]
    assert vm["name"] == "P1-4 [dev]"
    assert vm["datastore"] == "VM_storage"
    assert vm["file"] == "P1-4/P1-4.vmx"
