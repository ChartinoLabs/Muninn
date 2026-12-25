"""NX-OS VRF selection, row validation, and abbreviated interface blocks."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(command: str, case: str = "001") -> str:
    root = Path(__file__).parent / "nxos" / command.replace(" ", "_")
    return next(root.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "interface"),
    [("show ip interface", "Vlan3"), ("show ipv6 interface", "Ethernet2/1")],
)
def test_short_status(runtime: Muninn, command: str, interface: str) -> None:
    """An interface can go down without any policy or counter lines."""
    raw = _capture(f"{command} vrf all")
    header = next(line for line in raw.splitlines() if ", Interface status:" in line)
    output = header.replace("protocol-up/link-up", "protocol-down/link-suspended")
    for vrf in ("all", "blue"):
        for selector in ("", f" {interface}"):
            result = runtime.parse("nxos", f"{command}{selector} vrf {vrf}", output)
            entry = result["interfaces"][interface]
            assert entry["protocol_status"] == "down"
            assert entry["link_status"] == "suspended"
            assert "multicast_groups" not in entry
            assert "vrfs" not in result


@pytest.mark.parametrize(
    "cmd",
    [
        "show install active",
        "show ip dhcp relay address",
        "show lldp all",
        "show vdc",
        "show vdc detail",
        "show vrrp summary",
        "show ip interface vrf all",
        "show ipv6 interface vrf all",
        "show lldp traffic",
        "show environment power detail",
        "show policy-map interface control-plane",
        "show vdc membership status",
        "show port-channel database",
    ],
)
def test_bad_row(runtime: Muninn, cmd: str) -> None:
    """Include an unreadable data row in the error."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("nxos", cmd, _capture(cmd) + "\nbroken row")


@pytest.mark.parametrize(
    ("command", "alias"),
    [
        ("show ip interface brief", "show ip interface brief vrf all"),
        ("show vrf detail", "show vrf all detail"),
        ("show vrf interface", "show vrf all interface"),
    ],
)
def test_released_alias(runtime: Muninn, command: str, alias: str) -> None:
    """Released commands still tolerate extra lines and keep their result shape."""
    raw = _capture(alias)
    expected = runtime.parse("nxos", command, raw)
    if command == "show vrf detail":
        assert expected["vrfs"]["VRF1"]["vpn_id"] == "unknown"
    if command == "show vrf interface":
        assert expected["interfaces"]["Vlan1199"]["vrf_name"] == "KVTC_TEST_SU_KLAIDA"
        raw = raw.replace("  --", "")
    for cmd in (command, alias):
        assert runtime.parse("nxos", cmd, raw + "\nextra text") == expected


def test_vrf_boundaries(runtime: Muninn) -> None:
    """Each VRF has its own interface table."""
    cmd = "show ip interface vrf all"
    block = _capture(cmd).split("  IP address:")[0].strip().split("\n", 1)[1]
    other = block.replace('"test"', '"blue"').replace("link-up", "link-idle")
    result = runtime.parse("nxos", cmd, f"{block}\n{other}")
    assert result["vrfs"]["test"]["interfaces"]["Vlan3"]["link_status"] == "up"
    assert result["vrfs"]["blue"]["interfaces"]["Vlan3"]["link_status"] == "idle"
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("nxos", cmd, f"{block}\n{block}")


def test_address_and_counters(runtime: Muninn) -> None:
    """N/A occupies one counter even though the delimiter is a slash."""
    cmd = "show ip interface"
    raw = _capture(cmd).replace("2244/1789802", "N/A/1789802")
    raw = raw.replace("iod: 94", "iod: --").replace("1500 bytes", "- bytes")
    raw = raw.replace("route-preference: 0, tag: 0", "route-preference: -, tag: 7")
    port = runtime.parse("nxos", cmd, raw)["interfaces"]["Vlan249"]
    assert "iod" not in port and "ip_mtu_bytes" not in port
    assert port["ip_addresses"]["172.16.170.194"] == {
        "subnet": "172.16.170.192/26",
        "tag": 7,
    }
    assert "primary_address_route_preference" not in port
    assert port["primary_address_tag"] == 7
    counters = port["software_stats"]["unicast_packets"]
    assert "sent" not in counters and counters["received"] == 1789802


def test_unnumbered(runtime: Muninn) -> None:
    """A missing first IOD does not discard the following interface list."""
    cmd = "show ip interface vrf all"
    raw = _capture(cmd, "002")
    raw = raw.replace("first iod 69", "first iod -").replace(
        "mti19: mti6:", "mti19:mti6:"
    )
    entry = runtime.parse("nxos", cmd, raw)["vrfs"]["default"]["interfaces"][
        "Loopback0"
    ]
    assert "first_iod" not in entry
    assert entry["unnumbered_interfaces"][:2] == ["mti19", "mti6"]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("nxos", cmd, raw.replace("mti6:", "mti19:"))


def test_vdc_columns(runtime: Muninn) -> None:
    """Full-width and wrapped names keep the next column intact."""
    cmd = "show vdc"
    raw = _capture(cmd).replace("not1.barr1".ljust(34), "x" * 34)
    raw = raw.replace("Admin       None", "Admin").replace("Ethernet", " " * 8)
    raw = raw.replace("foo1.bar1.bazz1", "long" * 10 + "\n")
    vdcs = runtime.parse("nxos", cmd, raw)["vdcs"]
    assert vdcs["1"]["name"] == "x" * 34 and vdcs["1"]["state"] == "active"
    assert "supported_linecards" not in vdcs["1"]
    assert vdcs["2"]["name"] == "long" * 10 and "type" not in vdcs["2"]
    assert "type" not in vdcs["3"] and vdcs["3"]["supported_linecards"] == ["f2e"]


@pytest.mark.parametrize("cmd", ["show vdc", "show vdc detail"])
def test_mode(runtime: Muninn, cmd: str) -> None:
    """A duplicate mode must not overwrite the first."""
    raw = _capture(cmd).replace("33%", "--%")
    if cmd == "show vdc detail":
        assert "cpu_share_percent" not in runtime.parse("nxos", cmd, raw)["vdcs"]["1"]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("nxos", cmd, raw + "\n" + raw.strip().splitlines()[0])


def test_wrapped_relay(runtime: Muninn) -> None:
    """The VRF belongs only to the relay on the continuation line."""
    cmd = "show ip dhcp relay address"
    name = "Ethernet101/1/1.1234"
    raw = _capture(cmd).replace("Vlan100", name + "\n", 1)
    result = runtime.parse("nxos", cmd, raw)
    assert result["vrfs"]["my_vrf"]["interfaces"][name] == ["10.40.15.152"]
    assert result["interfaces"]["Vlan100"] == ["10.40.10.162"]


def test_power_fields(runtime: Muninn) -> None:
    """Missing wattages do not change adjacent readings."""
    cmd = "show environment power detail"
    raw = _capture(cmd).replace("1129 W", " " * 6).replace("672.00 W", "--")
    raw = raw.replace("15899.00 W", "N/A").replace("637.35W", "-")
    raw = raw.replace("Voltage:54V", "Voltage:--").replace("209 W", "N/A W")
    result = runtime.parse("nxos", cmd, raw)
    ps = result["power_supplies"]["1"]
    assert "actual_output_watts" not in ps and ps["actual_input_watts"] == 1249
    assert "actual_draw_watts" not in result["modules"]["1"]
    assert "total_capacity_watts" not in result["power_summary"]
    assert "supervisor_watts" not in result["power_usage_details"]
    detail = result["power_supply_details"]["1"]
    assert "voltage_volts" not in detail and "pin_a_watts" not in detail
    assert detail["vin_volts"] == 207
    assert "power_usage_details" not in runtime.parse(
        "nxos", cmd, raw.split("Power Usage details:")[0]
    )
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("nxos", cmd, raw.replace("2863.00 W", "2863.00 W broken"))


def test_policy_peak(runtime: Muninn) -> None:
    """Keep a printed peak timestamp even when the rate is unavailable."""
    cmd = "show policy-map interface control-plane"
    raw = (
        _capture(cmd)
        .replace("conformed 23", "conformed N/A")
        .replace("400 kbps", "- kbps")
    )
    policy = runtime.parse("nxos", cmd, raw)["service_policies"]["input"]
    entry = policy["class_maps"]["class-default"]
    assert "police_cir_kbps" not in entry and entry["police_bc_bytes"] == 32000
    stats = entry["modules"]["23"]
    assert "conformed_peak_rate_bytes_per_second" not in stats
    assert stats["conformed_peak_at"] == "Sat Sep 05 11:17:39 2026"


@pytest.mark.parametrize(
    ("cmd", "before", "after", "key"),
    [
        ("show lldp all", "Y/Y/Y", "Y/Y/", "dcbx"),
        ("show lldp traffic", "349", "N/A", "frames_transmitted"),
        ("show vrrp summary", "Rx: 38", "Rx: --", "rx"),
        ("show port-channel database", "2 ports up", "- ports up", "ports_up"),
        ("show vdc membership status", "(b)   OK", "(b)", "status"),
    ],
)
def test_missing_cell(
    runtime: Muninn, cmd: str, before: str, after: str, key: str
) -> None:
    """Omit an empty cell while preserving the rest of the row."""
    raw = _capture(cmd)
    result = runtime.parse("nxos", cmd, raw.replace(before, after, 1))
    assert result != runtime.parse("nxos", cmd, raw)
    if cmd == "show lldp all":
        result = result["interfaces"]["Ethernet1/64"]
    elif cmd == "show vrrp summary":
        result = result["total_mts"]
    elif cmd == "show port-channel database":
        result = result["port_channels"]["Port-channel1"]
    elif cmd == "show vdc membership status":
        result = result["vdcs"]["3"]["interfaces"]["Ethernet4/2"]
    assert result and key not in result


def test_skip_pipe(runtime: Muninn) -> None:
    """A pipe-filtered command does not select the brief parser."""
    cmd = "show ip interface brief vrf all"
    with pytest.raises(ParserNotFoundError):
        runtime.parse("nxos", cmd + " | include mgmt0", _capture(cmd))
