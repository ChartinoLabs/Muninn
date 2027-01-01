"""Regression cases derived from captured IOS and IOS-XE reports."""

from pathlib import Path
from textwrap import indent

import pytest

from muninn import Muninn, ParseError

_CASES = Path(__file__).parent
_SENSOR = "iosxe/show_environment_all/008_c9500x"
_VERIFY = "ios/show_ip_interface/001_urpf"
_ROUTE = "iosxe/show_track_1/001_route"
_POLICY = "iosxe/show_policy-map_interface/003_child_policer"


def _capture(case: str) -> str:
    return (_CASES / case / "input.txt").read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show env all",
        "show environment all",
        "show env stack",
        "show environment stack",
    ],
)
def test_threshold_table(command: str) -> None:
    """The unit and all four limits belong to a single probe."""
    raw = _capture(_SENSOR).replace("Normal", "Warning", 1)
    result = Muninn.parse("iosxe", command, raw)
    sensors = result["switches"]["R0"]["sensors"]
    assert sensors["Temp: CPU board"] == {
        "reading": 35,
        "unit": "Celsius",
        "state": "warning",
        "thresholds": {"minor": 80, "major": 86, "critical": 92, "shutdown": 98},
    }
    assert "thresholds" not in sensors["PVCCKRHV"]
    assert "1" in result["power_supplies"]["PS1"]["fans"]


@pytest.mark.parametrize("os_name", ["ios", "iosxe"])
@pytest.mark.parametrize("command", ["show ip interface", "show ip interface Vlan20"])
def test_source_verification(os_name: str, command: str) -> None:
    """The optional ACL is a name. Counters stop at the next interface."""
    raw = _capture(_VERIFY).replace("via RX", "via RX, ACL 20")
    raw = raw.replace("0 verification drops", "10 verification drops").replace(
        "0 suppressed", "20 suppressed"
    )
    interfaces = Muninn.parse(os_name, command, raw)["interfaces"]
    assert interfaces["Vlan20"]["ip_verify_source"] == {
        "reachable_via": "RX",
        "acl": "20",
        "verification_drops": 10,
        "suppressed_verification_drops": 20,
        "verification_drop_rate": 0,
    }
    assert "ip_verify_source" not in interfaces["FastEthernet0"]


@pytest.mark.parametrize(
    "command", ["show track", "show track 1", "show track ipv6 route"]
)
def test_ipv6_tracking(command: str) -> None:
    """Preserve host bits and a nonstandard state alongside the route."""
    raw = _capture(_ROUTE).replace(
        "IP route 192.168.1.0 255.255.255.0", "IPv6 route 1:2:3::4/64"
    )
    raw = (
        raw.replace("Up (connected)", "Pending (static)")
        .replace("Loopback20", "Null0")
        .replace("VRF4", "VRF6")
        .replace("LEAK4", "LEAK6")
    )
    track = Muninn.parse("iosxe", command, raw)["tracks"]["1"]
    assert (track["track_type"], track["address"], track["parameter"]) == (
        "IPv6 route",
        "1:2:3::4/64",
        "reachability",
    )
    assert "mask" not in track and track["state"] == "Pending"
    assert track["vrf"] == "LAN-VRF6"
    assert track["tracked_by_route_maps"] == ["VPN-LEAK6"]
    hop = (
        "first_hop_interface"
        if command.endswith("route")
        else "first_hop_interface_state"
    )
    assert track[hop] == "Null0"
    with pytest.raises(ParseError, match="1:2:::4"):
        Muninn.parse("iosxe", command, raw.replace("1:2:3::4", "1:2:::4"))


@pytest.mark.parametrize("os_name", ["ios", "iosxe"])
@pytest.mark.parametrize("depth", [1, 2, 3])
def test_police_config(os_name: str, depth: int) -> None:
    """Repeat a captured policy level, then remove the leaf statistics."""
    raw = _capture(_POLICY)
    root, child = raw.split("      Service-policy :")
    level = "      Service-policy :" + child.split("          police:")[0]
    rate = child.split("              rate 50 %\n")[1].split("            conformed")[0]
    rate = rate.replace("500000000", "1000000000").replace("15625000", "31250000")
    raw = root + "".join(indent(level, "    " * n) for n in range(depth - 1))
    raw += indent("      police:\n" + rate[4:], "    " * (depth - 1))
    result = Muninn.parse(os_name, "show policy-map interface Gi1/0/1 input", raw)
    interface = result if os_name == "iosxe" else result["GigabitEthernet1/0/1"]
    policy = interface["service_policies"]["parent_set_dscp_child_policer"]
    entry = policy["classes"]["class-default"]
    for _ in range(depth - 1):
        assert "police_config" not in entry
        entry = entry["child_classes"]["cm-acl100"]
    assert "police" not in entry
    assert entry["police_config"] == {"rate_bps": 1000000000, "burst_bytes": 31250000}


@pytest.mark.parametrize(
    ("case", "command", "old", "new"),
    [
        (_SENSOR, "show environment all", "80, 86, 92, 98", "80, broken, 98"),
        (_SENSOR, "show environment all", "35    Celsius", "broken Celsius"),
        (_SENSOR, "show environment all", "CPUcore:0  R0", "CPUcore:0    "),
        (_SENSOR, "show environment all", "GB_local", "CPU board"),
        (_SENSOR, "show environment all", "1500 W", "broken W"),
        (_VERIFY, "show ip interface", "0 suppressed", "broken suppressed"),
        (_VERIFY, "show ip interface", "via RX", "via RX, ACL"),
        (_VERIFY, "show ip interface", "operation state is UP", "broken"),
        (_POLICY, "show policy-map interface", "15625000", "broken"),
        (_POLICY, "show policy-map interface", "rate 50 %", "rate 50 % extra"),
    ],
)
def test_bad_detail(case: str, command: str, old: str, new: str) -> None:
    """Invalid details cannot be skipped or attached to later entries."""
    raw = _capture(case).replace(old, new, 1)
    with pytest.raises(ParseError) as error:
        Muninn.parse("iosxe", command, raw)
    assert new in str(error.value)


def test_missing_police_action() -> None:
    """An unknown line cannot stand in for an action or steal the next one."""
    raw = _capture(_POLICY).replace("transmit", "unrecognized", 1)
    with pytest.raises(ParseError, match="Missing police action after conformed"):
        Muninn.parse("iosxe", "show policy-map interface", raw)


def test_directional_policy_without_port() -> None:
    """A directional result has no interface key to supply."""
    raw = _capture(_POLICY)
    command = "show policy-map interface Gi1/0/1 input"
    body = raw.split("\n", 1)[1]
    assert Muninn.parse("iosxe", command, body) == Muninn.parse("iosxe", command, raw)
    with pytest.raises(ParseError, match="Missing interface"):
        Muninn.parse("iosxe", "show policy-map interface", body)


def test_orphan_and_duplicate_counters() -> None:
    """An invalid counter cannot migrate to another interface."""
    raw = _capture(_VERIFY)
    counter = "0 verification drops"
    for edited in (
        raw.replace(counter, counter + "\n   " + counter),
        raw + "\n   " + counter,
    ):
        with pytest.raises(ParseError, match=counter):
            Muninn.parse("ios", "show ip interface", edited)


def test_inspection_actions() -> None:
    """A missing action does not inherit the previous class action."""
    raw = _capture("iosxe/show_policy-map_type_inspect_pmap/001_actions")
    raw = raw.replace("pmap", "generic-policy").replace("cmap", "class-with-action")
    raw = raw.replace("class-no-action", "class-without-action").replace(
        "    Class class-default\n      Drop log\n", ""
    )
    for command in (
        "show policy-map type inspect",
        "show policy-map type inspect pmap",
    ):
        result = Muninn.parse("iosxe", command, raw)
        assert result["policy_maps"]["generic-policy"]["classes"] == {
            "class-with-action": {"action": "Inspect"},
            "class-without-action": {},
        }


def test_sparse_sensors_and_wrapped_names() -> None:
    """A missing limit or final cell cannot displace another measurement."""
    raw = _capture(_SENSOR).replace("80, 86", "--, 86", 1)
    raw = raw.replace("Temp: CPU board  R0", "Temp: CPU boardx R0")
    raw = raw.replace(
        "Temp: GB_local   R0", "Temp: very-long-probe\n                  R0"
    )
    raw = raw.replace("( 80, 90,100,110)(Celsius)", "", 1)
    edited = raw.replace("very-long-probe\n", "very-long-probe\nWidget count: 5\n")
    result = Muninn.parse("iosxe", "show env all", edited)
    assert result == Muninn.parse("iosxe", "show env all", raw)
    sensors = result["switches"]["R0"]["sensors"]
    limits = sensors["Temp: CPU boardx"]["thresholds"]
    assert limits == {"minor": None, "major": 86, "critical": 92, "shutdown": 98}
    assert sensors["Temp: very-long-probe"] == {
        "reading": 42,
        "state": "normal",
        "unit": "Celsius",
    }


def test_optional_chassis_table() -> None:
    """Fan tray LEDs and power totals do not require a supply table."""
    raw = _capture("iosxe/show_environment_all/010_c9400")
    raw = raw.split("\nPower ")[0] + "\nPS Current" + raw.split("\nPS Current", 1)[1]
    report = Muninn.parse("iosxe", "show env all", raw)
    assert report["active_power_supplies"] == 1
    assert report["fantray"]["status_led"] == "green"


def test_sparse_status_tables() -> None:
    """Keep the printed fan number when its neighbor is blank."""
    raw = _capture("iosxe/show_environment_status/001_basic")
    raw = raw.replace("good  good", "      slow", 1)
    raw = raw.replace("1500 W", "      ").replace("good  n.a.", "good")
    member = Muninn.parse("iosxe", "show environment status", raw)["switches"]["1"]
    assert member["fan_trays"]["FT1"]["fans"] == {"1": {"status": "slow"}}
    supply = member["power_supplies"]["PS2"]
    assert "capacity_watts" not in supply and supply["status"] == "active"
    assert supply["fans"] == {"0": {"status": "good"}}


def test_invalid_status_entries() -> None:
    """Reject contradictory supply rows and duplicate trays, even if blank."""
    raw = _capture("iosxe/show_environment_status/002_multi_switch")
    for edited in (
        raw.replace("Not Present           N/A", "Not Present           AC ", 1),
        raw.replace("FM0     ok", "FM0     N/A", 1),
        raw.replace(
            "FM0     ok", "FM0     N/A         N/A   N/A   N/A   N/A\nFM0     ok", 1
        ),
    ):
        with pytest.raises(ParseError, match="PS1|FM0"):
            Muninn.parse("iosxe", "show environment status", edited)


def test_stack_missing_reading_and_invalid_fan() -> None:
    """Blank readings keep their units, and unreadable fans cannot disappear."""
    raw = _capture("iosxe/show_environment_all/011_c9300").replace("55998", "--")
    member = Muninn.parse("iosxe", "show env all", raw)["switches"]["1"]
    assert member["sensors"]["PS1 Vout"] == {"state": "good", "unit": "mV"}
    fan = next(line for line in raw.splitlines() if "NOT PRESENT or FAULTY" in line)
    for extra in (fan, fan.replace("\t0\t", "\tbroken\t")):
        with pytest.raises(ParseError, match=extra.strip()):
            Muninn.parse(
                "iosxe", "show env all", raw.replace(fan, fan + "\n" + extra, 1)
            )


def test_classic_ios_interface_details() -> None:
    """Keep policy and inspection rule names on their own interface."""
    raw = _capture(_VERIFY).replace("MTU is 9100", "MTU is --")
    raw = raw.replace(
        "Policy routing is disabled",
        "Policy routing is enabled, using route map TRAFFIC_GRE_TUNNEL\n"
        "  Outgoing inspection rule is VSO_FW\n  Inbound IPS rule is CUSTOMER_AUDIT",
        1,
    )
    rows = Muninn.parse("ios", "show ip interface", raw)["interfaces"]
    assert rows["Vlan20"]["policy_routing"] is True
    assert rows["Vlan20"]["policy_route_map"] == "TRAFFIC_GRE_TUNNEL"
    assert rows["Vlan20"]["outgoing_inspection_rule"] == "VSO_FW"
    assert rows["Vlan20"]["inbound_ips_rule"] == "CUSTOMER_AUDIT"
    assert "mtu" not in rows["Vlan20"]
    assert "policy_route_map" not in rows["FastEthernet0"]


def test_duplicate_ip_details() -> None:
    """A duplicate scalar or a repeated topology cannot overwrite its predecessor."""
    raw = _capture(_VERIFY)
    for line in (
        "IP fast switching on the same interface is disabled",
        'Topology "base", operation state is UP',
    ):
        edited = raw.replace(line, line.replace("UP", "--") + "\n  " + line, 1)
        with pytest.raises(ParseError, match=line):
            Muninn.parse("ios", "show ip interface", edited)


@pytest.mark.parametrize(
    ("case", "command", "marker"),
    [
        (_SENSOR, "show environment all", "Temp: GB_local"),
        ("iosxe/show_environment_all/001_basic", "show env all", "1     2 35840"),
        ("iosxe/show_environment_status/001_basic", "show environment status", "FT2"),
        (_VERIFY, "show ip interface", "111.222.189.253"),
        (_VERIFY, "show ip interface", 'Topology "base"'),
        (_VERIFY, "show ip interface", "0 suppressed"),
        (_ROUTE, "show track", "Route Map"),
        (_POLICY, "show policy-map interface", "transmit"),
        (_POLICY, "show policy-map interface Gi1/0/1 input", "Class-map: cm-acl100"),
    ],
)
def test_informational_text(case: str, command: str, marker: str) -> None:
    """An unfamiliar label or sentence must not end the surrounding section."""
    raw = _capture(case)
    assert marker in raw
    rows = raw.splitlines()
    index = next(i for i, row in enumerate(rows) if marker in row)
    rows[index:index] = ["Feature is active", "Widget count: 5"]
    edited = "\n".join(["New section:", *rows])
    assert Muninn.parse("iosxe", command, edited) == Muninn.parse("iosxe", command, raw)


def test_unfinished_interface_label() -> None:
    """The final interface can end with an empty downstream VRF label."""
    raw = _capture(_VERIFY).rstrip()
    edited = raw + "\n  Downstream VPN Routing/Forwarding"
    assert Muninn.parse("ios", "show ip interface", edited) == Muninn.parse(
        "ios", "show ip interface", raw
    )


def test_track_partial_delay() -> None:
    """Keep the delayed state even without a countdown."""
    raw = _capture("iosxe/show_track/002_multiple_track_types")
    raw = raw.replace("1 sec remaining", "-- sec remaining").replace("unknown", "--")
    entry = Muninn.parse("iosxe", "show track", raw)["tracks"]["2"]
    assert entry["delayed"] == {"delayed_state": "Up", "connection_state": "connected"}
    assert "first_hop_interface_state" not in entry


def test_optional_police_counters() -> None:
    """Spacing and unavailable counters do not detach a policer action."""
    raw = _capture(_POLICY).replace("500000000 bps", "500000000   bps")
    raw = raw.replace("1626118200 bytes", "-- bytes")
    policy = Muninn.parse("iosxe", "show policy-map interface Gi1/0/1 input", raw)
    root = policy["service_policies"]["parent_set_dscp_child_policer"]
    police = root["classes"]["class-default"]["child_classes"]["cm-acl100"]["police"]
    assert police["rate_bps"] == 500000000
    assert "exceeded_bytes" not in police and police["exceeded_action"] == "drop"
