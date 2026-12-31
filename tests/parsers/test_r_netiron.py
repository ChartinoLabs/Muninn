"""NetIron edge cases based on real CLI captures."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

_ROOT = Path(__file__).parent / "brocade_netiron"


def _capture(directory: str) -> str:
    return next((_ROOT / directory).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "directory", sorted(path.name for path in _ROOT.glob("show_*"))
)
def test_unreadable_row(runtime: Muninn, directory: str) -> None:
    """Accept terminal prompts and reject an unrecognized row after a record."""
    command_file = _ROOT / directory / "command.txt"
    command = (
        command_file.read_text().strip()
        if command_file.exists()
        else directory.replace("_", " ")
    )
    raw = _capture(directory)
    session = f"telnet@mlx1#{command}\n{raw}\nmlx1#".replace("\n", "\r\n")
    assert runtime.parse("netiron", command, session) == runtime.parse(
        "netiron", command, raw
    )
    with pytest.raises(ParseError, match="damaged row"):
        runtime.parse("netiron", command, _capture(directory) + "\ndamaged row")


def test_duplicate_neighbor(runtime: Muninn) -> None:
    """Keep a second router on the same port and reject a duplicate."""
    text = _capture("show_ip_ospf_neighbor")
    row = text.splitlines()[-1]
    down = row.replace("FULL/OTHER", "DOWN").replace("10.49.2.1", "10.49.2.2")
    result = runtime.parse("ironware", "show ip ospf neighbor", text + "\n" + down)
    assert result["neighbors"]["5/1"]["10.49.2.2"]["state"] == "DOWN"
    with pytest.raises(ParseError, match="duplicate"):
        runtime.parse("ironware", "show ip ospf neighbor", text + "\n" + row)


def test_missing_vll_peer_details(runtime: Muninn) -> None:
    """Preserve the circuit and state when the peer has no label block."""
    text = (
        _capture("show_mpls_vll_detail")
        .split("Remote VC type")[0]
        .replace(": UP", ": IDLE")
    )
    result = runtime.parse("netiron", "show mpls vll detail", text)
    assert result["vlls"]["MY-FIRST-VLL"]["peers"]["192.168.1.1"] == {"state": "IDLE"}


def test_tag_column(runtime: Muninn) -> None:
    """Keep touching name and type fields separate and require binary tags."""
    text = _capture("show_interfaces_brief")
    entry = runtime.parse("netiron", "show interfaces brief", text)["interfaces"]["1/5"]
    assert entry["name"] == "CLMA-JFCY LAG #"
    assert entry["type"] == "default-port"
    assert entry["tag"] is True
    with pytest.raises(ParseError, match="bad"):
        runtime.parse("netiron", "show interfaces brief", text.replace("Yes", "bad", 1))


def test_no_media(runtime: Muninn) -> None:
    """The ShowMediaInterface none capture contains only placeholders."""
    text = (
        "Type  : N/A\n"
        "Vendor:                       N/A, Version:              Unknown\n"
        "Part# :                   Unknown, Serial#:              Unknown"
    )
    with pytest.raises(EmptyOutputError):
        runtime.parse("ironware", "show media ethernet 3/4", text)
    with pytest.raises(EmptyOutputError):
        runtime.parse(
            "ironware",
            "show media ethernet 3/4",
            f"mlx#show media ethernet 3/4\n{text}\nmlx#",
        )


def test_topology_group(runtime: Muninn) -> None:
    """Use group 60 from the show topo transcript after its second prompt."""
    text = """Topology Group 60
Topo HW Index  7
==================
Master VLAN   : 60
L2 Protocol   : MRP
VPLS VLAN exist : FALSE
Member VLAN   : 2371
Member Group  : None
Control Ports : e 3/1 e 3/3 e 3/5 e 4/1 e 4/3
Free Ports :
VLAN: 2371  - e 1/4 e 1/7 e 2/4 e 2/7"""
    partial = text.replace("FALSE", "--").replace("Index  7", "Index  -")
    entry = runtime.parse("netiron", "show topo", partial)["groups"]["60"]
    assert "vpls_vlan_exists" not in entry and "hardware_index" not in entry
    with pytest.raises(ParseError, match="to 5"):
        runtime.parse("netiron", "show topo", text.replace("2371", "1 to 3 to 5", 1))
    group = runtime.parse("netiron", "show topo", text)["groups"]["60"]
    assert group["vpls_vlan_exists"] is False
    assert group["free_ports"]["2371"] == [
        "Ethernet1/4",
        "Ethernet1/7",
        "Ethernet2/4",
        "Ethernet2/7",
    ]
    with pytest.raises(ParseError, match="VLAN 2"):
        runtime.parse("netiron", "show topo", _capture("show_span"))
    with pytest.raises(ParseError, match="invalid"):
        runtime.parse("netiron", "show topo", text.replace("FALSE", "invalid"))


@pytest.mark.parametrize(
    ("directory", "value"),
    [
        ("show_ip_interface", "YES"),
        ("show_lag_brief", "Y"),
        ("show_lldp_neighbors_detail", "1000BaseT-HD, 1000BaseT-FD"),
    ],
)
def test_invalid_fields(runtime: Muninn, directory: str, value: str) -> None:
    """Reject damaged binary columns and broken capability continuations."""
    invalid = "bad value" if "BaseT" in value else "bad"
    text = _capture(directory).replace(value, invalid, 1)
    with pytest.raises(ParseError, match=invalid):
        runtime.parse("netiron", directory.replace("_", " "), text)


def test_route_paths(runtime: Muninn) -> None:
    """Reject duplicate paths and continuations under the wrong destination."""
    text = _capture("show_ip_route")
    expected = runtime.parse("netiron", "show ip route", text)
    shortened = text.replace("40d0h  -", "40d0h", 1)
    assert runtime.parse("netiron", "show ip route", shortened) == expected
    last = text.splitlines()[-1]
    for row in (last, last.replace("10.16.2.2/32", "10.4.1.1/32")):
        with pytest.raises(ParseError, match="10.254.251.108"):
            runtime.parse("netiron", "show ip route", text + "\n" + row)


@pytest.mark.parametrize(
    ("directory", "before", "after", "missing"),
    [
        (
            "show_interfaces",
            "235649647",
            "-",
            "interfaces GigabitEthernet1/1 input_rate bits_per_second",
        ),
        (
            "show_interfaces",
            "36 L2",
            "-- L2",
            "interfaces GigabitEthernet1/1 l2_vlan_count",
        ),
        ("show_interfaces_brief", "0024.38a5.1c00", "--", "interfaces 1/1 mac_address"),
        ("show_interfaces_brief", "default-port", "", "interfaces 1/1 type"),
        ("show_interfaces_brief", "None  Yes", "      Yes", "interfaces 1/1 trunk"),
        (
            "show_ip_interface",
            "NVRAM  up         up       default-vrf VS",
            "       up         up       default-vrf VS",
            "vrfs default-vrf Ve150 method",
        ),
        (
            "show_ip_ospf_neighbor",
            "  82  0",
            "      0",
            "neighbors 7/1 10.9.3.4 options",
        ),
        (
            "show_ip_ospf_neighbor",
            "  82  0",
            "  82",
            "neighbors 7/1 10.9.3.4 retransmitted_lsas",
        ),
        (
            "show_ip_ospf_neighbor",
            "10.254.32.22",
            "-",
            "neighbors 7/1 10.9.3.4 neighbor_address",
        ),
        ("show_ip_ospf_interface_brief", "down", "    ", "areas 0 Ethernet1/1 state"),
        (
            "show_ip_ospf_interface_brief",
            "0/0",
            "",
            "areas 0 Ethernet1/1 neighbors_count,neighbors_full",
        ),
        (
            "show_ip_ospf_interface_brief",
            "0/0",
            "N/A/0",
            "areas 0 Ethernet1/1 neighbors_full",
        ),
        (
            "show_ip_route",
            "O    40d0h",
            "     40d0h",
            "routes 10.200.0.12/30 gateways 10.254.248.10 Ethernet2/2 type",
        ),
        ("show_ip_route", "13\nType", "--\nType", "total_routes"),
        ("show_ip_route_summary", "446", "--", "protocols OSPF"),
        ("show_ip_route_summary", "/31: 242", "/31: -", "prefixes /31"),
        ("show_lag_brief", "e 3/3 to 3/4", "", "lags LAG5 ports"),
        ("show_lag_brief", "5      3/3", "       3/3", "lags LAG5 trunk"),
        (
            "show_lldp_neighbors_detail",
            "TTL 101",
            "TTL --",
            "neighbors 1/1 0012.f2f0.2377 ttl_seconds",
        ),
        ("show_metro", "126", "N/A", "rings 10 tc_received"),
        ("show_metro", "regular", "", "rings 10 interfaces Ethernet1/1 type"),
        ("show_monitor_actual", "to:  1/13", "to:  --", "monitored_ports 1/10 input"),
        ("show_mpls_lsp", "tnl0", "    ", "lsps mlx8.1_to_ces.2 tunnel_interface"),
        ("show_mpls_lsp", "0     --", "0", "lsps mlx8.1_to_ces.2 active_path"),
        (
            "show_mpls_vll_detail",
            "vlan 3043",
            "vlan --",
            "vlls MY-FIRST-VLL endpoint vlan",
        ),
        ("show_optic", "0.000 mA", "", "interfaces 1/1 tx_bias_current_ma"),
        ("show_optic", "Low-Warn", "", "interfaces 1/1 tx_bias_current_status"),
        ("show_optic", "Low-Alarm", "         ", "interfaces 1/1 tx_power_status"),
        ("show_optic", "30.9179", "--", "interfaces 1/1 temperature_c"),
        ("show_span", "2456092", "--", "vlans 2 0 bridge last_topology_change_seconds"),
    ],
)
def test_missing_cell(
    runtime: Muninn, directory: str, before: str, after: str, missing: str
) -> None:
    """Omit one missing cell and preserve all other columns."""
    command = directory.replace("_", " ")
    raw = _capture(directory)
    expected = runtime.parse("netiron", command, raw)
    entry = expected
    *path, field = missing.split()
    for key in path:
        entry = entry[key]
    for key in field.split(","):
        entry.pop(key, None)
    assert before in raw
    assert runtime.parse("netiron", command, raw.replace(before, after, 1)) == expected


@pytest.mark.parametrize("state", ["Idle", "NewStateLong1"])
def test_port_state_width(runtime: Muninn, state: str) -> None:
    """Keep adjacent cells intact when the state fills or shifts its column."""
    raw = _capture("show_interfaces_brief")
    entry = runtime.parse(
        "netiron",
        "show interfaces brief",
        raw.replace(
            "Forward      ", state if len(state) == 13 else state + "      ", 1
        ),
    )["interfaces"]["1/1"]
    assert entry["port_state"] == state
    assert entry["duplex"] == "Full"
    assert entry["name"] == "ATM1-G0-1"
    assert entry["type"] == "default-port"


def test_optional_blocks(runtime: Muninn) -> None:
    """Missing status, vendor and endpoint blocks do not hide adjacent data."""
    optic = _capture("show_optic").splitlines()
    with pytest.raises(ParseError, match="damaged"):
        runtime.parse("netiron", "show optic", optic[0] + "\ndamaged")
    optic.pop(1)
    ports = runtime.parse("netiron", "show optic", "\n".join(optic))["interfaces"]
    assert "temperature_status" not in ports["1/1"]
    assert ports["1/2"]["temperature_status"] == "Normal"
    media = _capture("show_media_ethernet_1_1").splitlines()
    media.pop(1)
    assert (
        runtime.parse("netiron", "show media ethernet 4/5", "\n".join(media))[
            "part_number"
        ]
        == "SFP-1GTX-1MA"
    )
    vll = _capture("show_mpls_vll-local_detail").split("End-point")[0]
    result = runtime.parse(
        "netiron", "show mpls vll-local detail", vll.replace("UP", "IDLE")
    )
    assert result["vlls"]["MY-NORMAL-VLL-LOCAL"] == {"vll_id": 3, "state": "IDLE"}


def test_wrapped_names(runtime: Muninn) -> None:
    """Join a long name to its indented data columns."""
    name = "interconnect-" * 5
    wide = _capture("show_interfaces_brief").replace("ATM1-G0-1", name)
    port = runtime.parse("netiron", "show interfaces brief", wide)["interfaces"]["1/1"]
    assert port["name"] == name and port["type"] == "default-port"
    for directory, table, old in (
        ("show_lag_brief", "lags", "LAG5"),
        ("show_mpls_lsp", "lsps", "mlx8.1_to_ces.2"),
    ):
        text = _capture(directory).replace(old, name + "\n  ")
        assert (
            name in runtime.parse("netiron", directory.replace("_", " "), text)[table]
        )


def test_interface_vrfs(runtime: Muninn) -> None:
    """An unassigned address in another VRF must not overwrite the same port."""
    raw = _capture("show_ip_interface")
    other = (
        raw.splitlines()[1]
        .replace("10.254.32.221", "unassigned")
        .replace("default-vrf", "isolated")
    )
    vrfs = runtime.parse("netiron", "show ip interface", raw + "\n" + other)["vrfs"]
    assert vrfs["default-vrf"]["Ethernet1/1"]["ip_address"] == "10.254.32.221"
    assert vrfs["isolated"]["Ethernet1/1"]["ip_address"] == "unassigned"
