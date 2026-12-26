"""Edge cases for IOS-XE configuration, monitoring and routing output."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


def _capture(directory: str) -> str:
    return (Path(__file__).parent / "iosxe" / directory / "input.txt").read_text()


@pytest.mark.parametrize(
    ("directory", "bad_row"),
    [
        ("show_otv_isis_neighbors/001_overlay", "broken adjacency"),
        ("show_otv_isis_neighbors/001_overlay", "There are a total 5 entries"),
        ("show_otv_route/001_overlays", "unexpected route after total"),
        ("show_otv_summary/002_groups", "invalid continuation"),
        ("show_monitor/002_local", "Unknown label: value"),
        ("show_pdm_steering_policy/001_rules", "3 broken rule"),
        ("show_meraki_config_updater/001_retry", "    invalid step detail"),
        ("show_meraki_config_updater/002_connecting", "unexpected operation"),
        ("show_nmsp_status/001_dual_stack", "1.1.1.2 missing counters"),
        ("show_nmsp_status/001_dual_stack", "dead Active 1 2 3 4 TLS"),
    ],
)
def test_invalid_row(runtime: Muninn, directory: str, bad_row: str) -> None:
    """One malformed row must fail even alongside useful output."""
    command = directory.split("/")[0].replace("_", " ")
    with pytest.raises(ParseError, match=bad_row.strip()):
        runtime.parse("iosxe", command, _capture(directory) + "\n" + bad_row)


def test_neighbor_down(runtime: Muninn) -> None:
    """Keep a down adjacency when its IP address is unavailable."""
    raw = _capture("show_otv_isis_neighbors/001_overlay")
    raw = raw.replace("209.165.201.22", "-").replace("UP", "DOWN")
    data = runtime.parse("iosxe", "show otv isis neighbors", raw)
    entry = data["neighbors"]["u1"]["interfaces"]["Ov1"]["adjacencies"]["L1"]
    assert entry == {"state": "DOWN", "holdtime": 22, "circuit_id": "u3.01"}


def test_malformed_next_hop(runtime: Muninn) -> None:
    """A broken interface and address pair cannot become a multiword owner."""
    raw = _capture("show_otv_route/001_overlays").replace("10.33.1.0", "broken")
    with pytest.raises(ParseError, match="Ov3, broken"):
        runtime.parse("iosxe", "show otv route", raw)


def test_policy_placeholders(runtime: Muninn) -> None:
    """Omit missing rule values while retaining the other fields."""
    raw = _capture("show_pdm_steering_policy/001_rules")
    raw = raw.replace("eq 15000", "not set").replace("0 match)", "- match)")
    data = runtime.parse("iosxe", "show pdm steering policy", raw)
    rule = data["policies"]["Contract2-01"]["rules"]["1"]
    assert rule["src_port"] == "any"
    assert "dst_port" not in rule and "matches" not in rule


def test_duplicate_session(runtime: Muninn) -> None:
    """A repeated type for the same session would overwrite a block."""
    raw = _capture("show_monitor_session_2/001_remote")
    with pytest.raises(ParseError, match="Session 2"):
        runtime.parse(
            "iosxe",
            "show monitor session 2",
            raw.replace("Destination Session", "Source Session"),
        )


def test_partial_service(runtime: Muninn) -> None:
    """Accept a new service state without any RLOC rows."""
    raw = _capture("show_pdm_steering_service_service_INFRA_VN_detail/001_locator")
    raw = raw.split("no.of rlocs")[0].replace("Received", "Waiting")
    data = runtime.parse(
        "iosxe", "show pdm steering service service_INFRA_VN detail", raw
    )
    service = data["services"]["service_INFRA_VN"]
    assert service["rloc_status"] == "Waiting"
    assert "rlocs" not in service


@pytest.mark.parametrize("component", ["monitor", "updater"])
@pytest.mark.parametrize("prompt", [False, True])
def test_meraki_disabled(runtime: Muninn, component: str, prompt: bool) -> None:
    """The disabled reply contains no configuration data."""
    command = f"show meraki config {component}"
    raw = "service meraki connect is disabled"
    if prompt:
        raw = f"Router# {command}\r\n{raw}\r\nRouter#"
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, raw)


def test_released_isis_neighbors(runtime: Muninn) -> None:
    """Extra text and repeated rows remain valid for the released parser."""
    raw = _capture("show_otv_isis_neighbors/001_overlay").replace("otv ", "")
    for os in ("ios", "iosxe"):
        expected = runtime.parse(os, "show isis neighbors", raw)
        edited = raw + "\nThere are a total 5 entries\n" + raw.splitlines()[-1]
        assert runtime.parse(os, "show isis neighbors", edited) == expected


def test_wrapped_neighbor(runtime: Muninn) -> None:
    """The second overlay must not replace the first adjacency."""
    raw = _capture("show_otv_isis_neighbors/001_overlay")
    raw += (
        raw[raw.index("Tag ") :].replace("Overlay1", "Overlay2").replace("Ov1", "Ov2")
    )
    raw = raw.replace("u1 ", "long-system-name \\\n ").replace("\n", "\r\n")
    data = runtime.parse("iosxe", "show otv isis neighbors", raw)
    interfaces = data["neighbors"]["long-system-name"]["interfaces"]
    assert {key: value["tag"] for key, value in interfaces.items()} == {
        "Ov1": "Overlay1",
        "Ov2": "Overlay2",
    }


def test_route_gaps(runtime: Muninn) -> None:
    """Keep multiword owners and adjacent values across empty cells."""
    raw = _capture("show_otv_route/001_overlays").replace("Gi0/0/1:SI67", "")
    raw = raw.replace("20    OTV", "      OTV", 1).replace(
        "40    BD Eng Et", "40           Et"
    )
    raw = (
        raw.replace("SI99", "SI-")
        .replace("8 unicast", "- unicast")
        .replace("14 Total", "N/A Total")
    )
    data = runtime.parse("iosxe", "show otv route", raw)
    assert "total_unicast_routes_displayed" not in data
    overlay = data["overlays"]["Overlay1"]
    assert "unicast_routes_displayed" not in overlay
    vlans = overlay["instances"]["0"]
    assert vlans["67"]["67"]["0102.0304.0506"] == {
        "owner": "BD Eng",
        "admin_distance": 40,
    }
    assert vlans["67"]["67"]["0007.0007.0009"] == {
        "owner": "OTV",
        "next_hop": "232.1.2.3",
    }
    assert vlans["99"]["99"]["0102.0304.0507"] == {
        "interface": "Ethernet0/1",
        "admin_distance": 40,
    }


def test_overlay_columns(runtime: Muninn) -> None:
    """Omit absent cells without shifting the join interface or state."""
    raw = _capture("show_otv_summary/001_basic")
    raw = raw.replace("Gi0/0/0", " " * 7).replace("DOWN", "")
    raw = raw.replace("Domain: 4", "Domain: -").replace("(s): 2", "(s): --")
    data = runtime.parse("iosxe", "show otv summary", raw)
    assert set(data) == {"overlays"}
    first, second = data["overlays"].values()
    assert "join_interface" not in first and first["state"] == "UP"
    assert "state" not in second and second["join_interface"] == "GigabitEthernet0/0/1"


@pytest.mark.parametrize("name", ["Northeast-region", "Northeast-region-east\n    "])
def test_long_vpn(runtime: Muninn, name: str) -> None:
    """Read the control group following a full or wrapped VPN name."""
    raw = _capture("show_otv_summary/001_basic").replace("Northeast       ", name)
    overlay = runtime.parse("iosxe", "show otv summary", raw)["overlays"]["1"]
    assert overlay["vpn_name"] == name.strip()
    assert overlay["control_group"] == "225.22.22.22"


@pytest.mark.parametrize("gap", ["", "\r\n    "])
def test_nmsp_columns(runtime: Muninn, gap: str) -> None:
    """Keep counter gaps and a wrapped IPv6 address on separate rows."""
    raw = _capture("show_nmsp_status/001_dual_stack")
    raw = raw.replace("1595", "    ").replace("HTTPS", "")
    peer = "2001:2002:2003:2004:2005:2006:2007:2008"
    raw = raw.replace("2001:bebe::1".ljust(39), peer + gap)
    servers = runtime.parse("iosxe", "show nmsp status", raw)["servers"]
    assert servers[peer]["transport"] == "TLS"
    assert servers["1.1.1.1"] == {
        "active": "Active",
        "tx_echo_resp": 14,
        "rx_echo_req": 14,
        "rx_data": 300,
    }


def test_sensor_columns(runtime: Muninn) -> None:
    """Distinguish an empty poll time from a missing reading."""
    directory = "show_plat_hard_slot_0_sen_consumer_all"
    raw = _capture(f"{directory}/001_sensors").replace("21:51:20", "", 1)
    raw = raw.replace("11980", "     ")
    sensors = runtime.parse("iosxe", directory.replace("_", " "), raw)["sensors"]
    assert sensors["70"] == {"name": "HotSwap: P_MB", "data": 344}
    assert sensors["71"] == {"name": "HotSwap: V_MB", "last_poll": "21:51:20"}


@pytest.mark.parametrize(
    "name", ["HotSwap: P_Main_MB", "HotSwap: Power_Main_MB\n" + " " * 18]
)
def test_long_sensor(runtime: Muninn, name: str) -> None:
    """A long sensor name must leave the numeric ID intact."""
    directory = "show_plat_hard_slot_0_sen_consumer_all"
    raw = _capture(f"{directory}/001_sensors").replace("HotSwap: P_MB     ", name)
    sensors = runtime.parse("iosxe", directory.replace("_", " "), raw)["sensors"]
    assert sensors["70"]["name"] == name.strip()


def test_wrapped_ports(runtime: Muninn) -> None:
    """Expand every port in a wrapped source list."""
    raw = _capture("show_monitor/001_erspan").replace(
        "Gi0/1/4", "Gi0/1/4,\n    Gi0/1/5"
    )
    data = runtime.parse("iosxe", "show monitor", raw)
    ports = data["sessions"]["1"]["ERSPAN Source Session"]["source_ports"]
    assert ports["TX Only"] == ["GigabitEthernet0/1/4", "GigabitEthernet0/1/5"]


def test_idle_session(runtime: Muninn) -> None:
    """An idle source can have no ports in either direction."""
    raw = _capture("show_monitor/001_erspan").replace("Admin Enabled", "Idle")
    raw = raw.replace(
        "Source Ports           : \n    TX Only            : Gi0/1/4",
        "Source Ports: None",
    )
    session = runtime.parse("iosxe", "show monitor", raw)["sessions"]["1"]
    assert session["ERSPAN Source Session"]["status"] == "Idle"
    assert "source_ports" not in session["ERSPAN Source Session"]


def test_meraki_history(runtime: Muninn) -> None:
    """Keep changes in CLI order even without a display count."""
    raw = _capture("show_meraki_config_monitor/001_history")
    raw = raw.replace("  Displaying only first 6 XPaths\n", "", 1)
    raw = raw.replace("2025-04-01 22:22:38", "2025-04-02 08:03:05")
    changes = runtime.parse("iosxe", "show meraki config monitor", raw)[
        "local_config_changes"
    ]
    assert changes[0]["index"] == 1 and "displayed_xpaths" not in changes[0]
    assert len(changes[0]["operations"]) == 6
    assert changes[1]["index"] == 2 and changes[1]["displayed_xpaths"] == 10


@pytest.mark.parametrize(
    ("retry", "missing"), [("-/3", "retry_count"), ("2/N/A", "retry_limit")]
)
def test_meraki_retry(runtime: Muninn, retry: str, missing: str) -> None:
    """A missing retry count or limit leaves the other number intact."""
    raw = _capture("show_meraki_config_updater/001_retry").replace("2/3", retry)
    data = runtime.parse("iosxe", "show meraki config updater", raw)
    step = data["latest_operation"]["steps"]["Get presigned url"]
    assert missing not in step
    assert step.get("retry_limit", step.get("retry_count")) == (
        3 if retry == "-/3" else 2
    )


def test_rloc_identity(runtime: Muninn) -> None:
    """Key locators by IP address and keep the printed index."""
    raw = _capture("show_pdm_steering_service_service_INFRA_VN_detail/001_locator")
    command = "show pdm steering service service_INFRA_VN detail"
    raw = raw.replace("*1.", "*3.")
    data = runtime.parse("iosxe", command, raw)
    rlocs = data["services"]["service_INFRA_VN"]["rlocs"]
    assert rlocs["60.60.60.62"]["index"] == 3
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxe", command, raw.replace("60.60.60.62", "broken"))
