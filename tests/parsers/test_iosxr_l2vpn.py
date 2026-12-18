"""Check IOS-XR L2VPN column boundaries and interleaved CLI noise."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "cisco_iosxr"
_LOG = "Mar  1 05:03:30.449 UTC: %SYS-5-CONFIG_I: Configured from console"


def test_private_history(runtime: Muninn) -> None:
    """Noise must not start an event or separate a SID from its binding."""
    text = (_ROOT / "show_evpn_evi_mac_private/004_srv6_history/input.txt").read_text()
    command = "show evpn evi vpn-id 2 mac private"
    noisy = text.replace("Func  Arg\n", f"Func  Arg\n{_LOG}\n")
    assert noisy != text
    assert runtime.parse("ios-xr", command, noisy + "\n" + _LOG) == runtime.parse(
        "ios-xr", command, text
    )
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", command, text.replace("32     16    16    0", ""))
    events = runtime.parse("ios-xr", command, text.replace("M  -", "M  X"))["2"][
        "0012.0001.0002"
    ]["::"]["events"]
    assert events[-1]["extra_marker"] == "X"


def test_xconnect_counts(runtime: Muninn) -> None:
    """A padded day is not a count, and a missing count invalidates the row."""
    text = (
        _ROOT / "show_l2vpn_xconnect_brief/001_local_and_atom_totals/input.txt"
    ).read_text()
    command = "show l2vpn xconnect brief"
    assert runtime.parse("ios-xr", command, text + "\n" + _LOG) == runtime.parse(
        "ios-xr", command, text
    )
    head, _, rest = text.partition("    Invalid AC")
    assert runtime.parse("ios-xr", command, head)["sections"]["Locally Switching"] == {
        "like_to_like": {}
    }
    with pytest.raises(ParseError):
        runtime.parse(
            "ios-xr",
            command,
            head + "    Invalid AC" + rest.replace("0          1", "0", 1),
        )


def test_forwarding_columns(runtime: Muninn) -> None:
    """Keep populated columns on both sides of a compact age."""
    text = (
        _ROOT
        / "show_l2vpn_forwarding_bridge-domain_mac-address/001_dynamic_macs/input.txt"
    ).read_text()
    command = "show l2vpn forwarding bridge-domain blue mac-address location 0/0/CPU0"
    old = "N/A 0d 0h 0m 14s N/A"
    result = runtime.parse(
        "ios-xr", command, text.replace(old, "0/0/CPU0 00:00:14 BE1")
    )
    entry = result["0001.00ff.0002"]["TenGigabitEthernet0/0/1/0/3.3"]
    assert entry["age_or_last_change"] == "00:00:14"
    assert entry["mapped_to"] == "Bundle-Ether1"
    assert entry["lc_learned"] == "0/0/CPU0"
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", command, text.replace(old, "0d 0h 0m 14s N/A"))


def test_multicast_columns(runtime: Muninn) -> None:
    """Preserve populated SR-TE values in the VPN-specific view."""
    text = (
        _ROOT
        / "show_evpn_evi_inclusive-multicast_detail/001_local_and_remote_sids/input.txt"
    ).read_text()
    result = runtime.parse(
        "ios-xr",
        "show evpn evi vpn-id 1 inclusive-multicast detail",
        text.replace("SR-TE Info: N/A", "SR-TE Info: 42"),
    )
    assert result["1"]["0"]["1.1.1.1"]["sr_te_info"] == "42"


def test_segment_continuations(runtime: Muninn) -> None:
    """Each standalone hop belongs to the most recent interface."""
    text = (
        _ROOT / "show_evpn_ethernet-segment_detail/003_multihoming/input.txt"
    ).read_text()
    rows = [
        line
        for line in text.splitlines()
        if line.startswith("0021.") or line.strip() == "192.168.99.22"
    ]
    rows[-1] = rows[-1].replace("99.22", "99.23")
    result = runtime.parse("ios-xr", "show evpn ethernet-segment", "\n".join(rows))
    assert result["Bundle-Ether10"]["nexthops"] == ["192.168.99.21", "192.168.99.22"]
    assert result["Bundle-Ether11"]["nexthops"] == ["192.168.99.21", "192.168.99.23"]


def test_forwarding_interfaces(runtime: Muninn) -> None:
    """One MAC can be learned on different ports across bridge domains."""
    text = (
        _ROOT
        / "show_l2vpn_forwarding_bridge-domain_mac-address/001_dynamic_macs/input.txt"
    ).read_text()
    command = "show l2vpn forwarding bridge-domain mac-address location 0/0/CPU0"
    row = next(line for line in text.splitlines() if line.startswith("0001.00ff.0002"))
    other = row.replace("Te0/0/1/0/3.3", "BE2").replace("14s", "20s")
    entries = runtime.parse("ios-xr", command, text + "\n" + other)["0001.00ff.0002"]
    assert entries == {
        "TenGigabitEthernet0/0/1/0/3.3": {
            "type": "dynamic",
            "age_or_last_change": "0d 0h 0m 14s",
        },
        "Bundle-Ether2": {"type": "dynamic", "age_or_last_change": "0d 0h 0m 20s"},
    }
    with pytest.raises(ParseError):
        runtime.parse(
            "ios-xr", command, text + "\n" + row.replace("Te0", "TenGigabitEthernet0")
        )


@pytest.mark.parametrize("count", [2, 120])
def test_bounded_mac_history(runtime: Muninn, count: int) -> None:
    """Preserve both the device count and the events still visible."""
    text = (
        _ROOT / "show_evpn_evi_mac_private/002_legacy_history/input.txt"
    ).read_text()
    result = runtime.parse(
        "ios-xr",
        "show evpn evi mac private",
        text.replace("Num events: 12", f"Num events: {count}"),
    )
    entry = result["7"]["001b.01ff.0001"]["10.196.7.8"]
    assert entry["event_count"] == count
    assert len(entry["events"]) == 12


@pytest.mark.parametrize("view", ["mac", "mac-ip"])
def test_l2route_paths(runtime: Muninn, view: str) -> None:
    """Keep continued paths separate from another producer's routes."""
    ip = "10.1.0.250" if view == "mac-ip" else ""
    binding = f"0 0001.00ff.0307 {ip}"
    text = (
        f"{binding} L2VPN 172.16.2.89/100001/ME\n    172.16.2.90/100001/ME\n"
        f"{binding} L2VPN BE1\n{binding} LOCAL N/A"
    )
    entry = runtime.parse("ios-xr", f"show l2route evpn {view} all", text)["0"][
        "0001.00ff.0307"
    ]
    assert (entry[ip] if ip else entry) == {
        "L2VPN": ["172.16.2.89/100001/ME", "172.16.2.90/100001/ME", "Bundle-Ether1"],
        "LOCAL": [],
    }


def test_internal_label_paths(runtime: Muninn) -> None:
    """Two path IDs may share a next hop."""
    text = (
        _ROOT / "show_evpn_internal-label/002_primary_and_backup_paths/input.txt"
    ).read_text()
    result = runtime.parse(
        "ios-xr", "show evpn internal-label", text.replace("192.168.0.4", "192.168.0.3")
    )
    paths = result["1"]["0088.88ff.1111.8888.8888"]["2"]["paths"]["192.168.0.3"]
    assert paths == {
        "0xffffffff": {"role": "P", "label": 29216},
        "0x00000000": {"role": "B", "label": 29341},
    }
