"""Exercise omissions that complete device captures do not cover."""

from pathlib import Path

import pytest

from muninn import Muninn


def _capture(command: str, case: str = "001_basic") -> str:
    return (Path(__file__).parent / command / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "lines", "section", "field"),
    [
        ("show environment cooling", 3, (), "fans"),
        ("show inventory", 3, (), "totals"),
        ("show inventory", 3, (), "power_supplies"),
        ("show inventory", 3, (), "fan_modules"),
        ("show inventory", 3, (), "ports"),
        ("show inventory", 3, (), "transceivers"),
        ("show ip bgp", 2, ("vrfs", "default"), "routes"),
        ("show ip bgp summary", 1, ("vrfs", "default"), "neighbors"),
        ("show ipv6 bgp summary", 1, ("vrfs", "default"), "neighbors"),
        ("show ip ospf database", 1, (), "areas"),
        ("show ip ospf summary", 1, ("1",), "areas"),
    ],
)
def test_absent_table(
    runtime: Muninn, command: str, lines: int, section: tuple[str, ...], field: str
) -> None:
    """Metadata alone does not establish that a table is empty."""
    raw = _capture("arista_eos/" + command.replace(" ", "_"))
    result = runtime.parse("arista_eos", command, "\n".join(raw.splitlines()[:lines]))
    for key in section:
        result = result[key]
    assert field not in result


def test_partial_relay(runtime: Muninn) -> None:
    """Keep disabled options only where the device reports them."""
    lines = _capture("arista_eos/show_ip_helper_address").splitlines()
    assert runtime.parse("arista_eos", "show ip helper-address", lines[0]) == {
        "dhcp_relay": True
    }
    result = runtime.parse("arista_eos", "show ip helper-address", "\n".join(lines[:5]))
    assert result["dhcp_smart_relay"] is False
    assert result["interfaces"] == {"Vlan1": {}}


def test_mlag_zero(runtime: Muninn) -> None:
    """Only one port counter remains in this section."""
    raw = _capture("arista_eos/show_mlag").partition("Configured")[0]
    assert runtime.parse("arista_eos", "show mlag", raw)["ports"] == {"disabled": 0}


def test_partial_acl(runtime: Muninn) -> None:
    """An unfinished ACE has no implicit destination or port numbers."""
    raw = _capture("arista_eos/show_ip_access_lists").partition("bfd")[0]
    result = runtime.parse("arista_eos", "show ip access-lists", raw)
    entries = result["access_lists"]["default-control-plane-acl"]["entries"]
    assert entries["30"]["parsed"]["destination_port"] == {"operator": "eq"}
    raw = raw.partition("10.0.0.0/24")[0]
    result = runtime.parse("arista_eos", "show ip access-lists", raw)
    assert (
        "destination" not in result["access_lists"]["TEST_1"]["entries"]["10"]["parsed"]
    )


def test_partial_route(runtime: Muninn) -> None:
    """A prefix can appear without a VRF banner or next-hop data."""
    raw = _capture("arista_eos/show_ip_route", "001_bgp_connected_mixed")
    row = next(line for line in raw.splitlines() if " via " in line)
    result = runtime.parse("arista_eos", "show ip route", row.partition(" via ")[0])
    assert "vrf" not in result
    assert "next_hops" not in next(iter(result["routes"].values()))


def test_blank_columns(runtime: Muninn) -> None:
    """Omit absent fixed-width scalar columns."""
    raw = _capture("arista_eos/show_vlan").partition("default")[0]
    row = runtime.parse("arista_eos", "show vlan", raw)["vlans"]["1"]
    assert "name" not in row and "status" not in row
    raw = _capture("arista_eos/show_vrf").partition("10.125.253.15:1")[0]
    assert "rd" not in runtime.parse("arista_eos", "show vrf", raw)["vrfs"]["blue"]


@pytest.mark.parametrize("suffix", ["routes", "advertised-routes"])
def test_inactive_bgp(runtime: Muninn, suffix: str) -> None:
    """Without the printed total there is no zero or empty route table."""
    raw = _capture("cisco_ftd/show_bgp_neighbors_" + suffix, "002_bgp_inactive")
    command = "show bgp neighbors 172.16.1.1 " + suffix
    assert runtime.parse("cisco_ftd", command, raw.splitlines()[0]) == {
        "bgp_operational": False
    }


@pytest.mark.parametrize("command", ["show bgp neighbors", "show bgp summary"])
def test_idle_peers(runtime: Muninn, command: str) -> None:
    """Idle peers alone do not establish whether BGP is operational."""
    raw = _capture("cisco_ftd/" + command.replace(" ", "_"), "002_bgp_inactive")
    result = runtime.parse("cisco_ftd", command, raw.partition("\n")[2])
    assert "bgp_operational" not in result


def test_system_addresses_only(runtime: Muninn) -> None:
    """A missing Current IP Addresses section is distinct from an empty one."""
    raw = _capture("cisco_ftd/show_ip").partition("Current IP Addresses")[0]
    assert "current_addresses" not in runtime.parse("cisco_ftd", "show ip", raw)


def test_missing_origin(runtime: Muninn) -> None:
    """An empty trailing column does not supply an origin."""
    raw = _capture("arista_eos/show_ip_bgp").partition("i\n * >")[0]
    result = runtime.parse("arista_eos", "show ip bgp", raw)
    routes = result["vrfs"]["default"]["routes"]
    assert "origin" not in routes["10.103.1.0/24"]["paths"][0]


def test_missing_advertised_path(runtime: Muninn) -> None:
    """Preserve a printed weight when the advertised path is missing."""
    raw = _capture("cisco_ftd/show_bgp_neighbors_advertised-routes")
    raw = raw.replace("0  65003 100 i", "0", 1)
    result = runtime.parse(
        "cisco_ftd", "show bgp neighbors 172.16.1.1 advertised-routes", raw
    )
    entry = result["routes"]["0.0.0.0"]
    assert entry["weight"] == 0
    assert "path" not in entry


def test_bgp_total_without_table(runtime: Muninn) -> None:
    """A positive prefix count alone cannot establish an empty table."""
    lines = _capture("cisco_ftd/show_bgp_neighbors_routes").splitlines()
    raw = "\n".join(line for line in lines if line.startswith(("BGP table", "Total")))
    result = runtime.parse("cisco_ftd", "show bgp neighbors 172.16.1.1 routes", raw)
    assert result["total_prefixes"] == 5
    assert "routes" not in result


def test_explicit_established_state(runtime: Muninn) -> None:
    """The state itself also reports an established BGP session."""
    raw = _capture("cisco_ftd/show_bgp_summary", "002_bgp_inactive").partition("\n")[2]
    detail = _capture("cisco_ftd/show_bgp_neighbors")
    state = detail.split("BGP state = ")[1].split(",")[0]
    result = runtime.parse("cisco_ftd", "show bgp summary", raw.replace("Idle", state))
    assert result["bgp_operational"] is True


def test_blank_acl_body(runtime: Muninn) -> None:
    """An action alone supplies no parsed match fields."""
    raw = _capture("arista_eos/show_ip_access_lists").replace(
        "ip host 10.0.0.1 10.0.0.0/24", " ", 1
    )
    result = runtime.parse("arista_eos", "show ip access-lists", raw)
    assert "parsed" not in result["access_lists"]["TEST_1"]["entries"]["10"]
