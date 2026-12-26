"""Edge cases for IOS-XE analytics, telemetry, UTD, and UAC reports."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, FeatureNotEnabledError, Muninn, ParseError

_CONNECTION = "show telemetry internal connection"
_MANAGER = (
    "show telemetry internal protocol native manager 161.44.237.28 45000 "
    "source-vrf 0 172.16.0.6"
)
_SENSOR = "show telemetry internal sensor subscription 2147483648"
_KPI_REPORT = "show product-analytics kpi report 1665964800"


def _capture(command: str, case: str = "001") -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show preemption summary",
        _KPI_REPORT,
        "show product-analytics kpi summary",
        "show product-analytics report summary",
        "show sdwan utd dataplane config",
        "show sdwan utd engine",
        "show software authenticity running",
        "show standby capability",
        _CONNECTION,
        _MANAGER,
        _SENSOR,
        "show telemetry internal sensor stream yang-push",
        "show telemetry internal subscription all stats",
        "show uac active-port",
        "show uac active-vlan",
        "show uac uplink",
        "show uac uplink db",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Identify the bad row even after a complete entry."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, _capture(command) + "\nbroken row")


def test_connection_scope(runtime: Muninn) -> None:
    """An index can recur in a different VRF, even in a new state."""
    output = _capture(_CONNECTION)
    row = output.splitlines()[-1].replace("Active", "Down")
    other = row.replace(" 0 ", " 2 ")
    vrfs = runtime.parse("iosxe", _CONNECTION, output + "\n" + other)["vrfs"]
    assert vrfs["0"]["connections"]["7"]["state"] == "Active"
    assert vrfs["2"]["connections"]["7"]["state"] == "Down"
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", _CONNECTION, output + "\n" + row)


def test_duplicate_json_key(runtime: Muninn) -> None:
    """Reject duplicate keys inside a KPI before JSON decoding loses one."""
    output = _capture(_KPI_REPORT).replace('"epoch":3', '"epoch":3,"epoch":4')
    with pytest.raises(ParseError, match="KPI Value"):
        runtime.parse("iosxe", _KPI_REPORT, output)


def test_engine_down(runtime: Muninn) -> None:
    """Preserve a non-running instance and its full reason."""
    command = "show sdwan utd engine"
    output = _capture(command).replace(
        "true     utd-oper-status-green", "false  down  no memory"
    )
    entry = runtime.parse("iosxe", command, output)["instances"]["1"]
    assert entry == {"running": False, "status": "down", "reason": "no memory"}


@pytest.mark.parametrize("command", ["show uac active-port", "show uac active-vlan"])
@pytest.mark.parametrize("framed", [True, False])
def test_empty_active_table(runtime: Muninn, command: str, *, framed: bool) -> None:
    """Distinguish disabled autoconfiguration from a bare table heading."""
    status, heading = _capture(command).splitlines()[:2]
    if framed:
        status = f"R1#{command}\r\n{status}"
        heading += "\r\nR1#"
    with pytest.raises(FeatureNotEnabledError):
        runtime.parse("iosxe", command, status.replace("Enable", "Disable"))
    with pytest.raises(EmptyOutputError) as exc:
        runtime.parse("iosxe", command, f"{status}\n{heading}")
    assert type(exc.value) is EmptyOutputError


def test_preemption_columns(runtime: Muninn) -> None:
    """A full port name and a missing flag must not shift the other flags."""
    command = "show preemption summary"
    rows = _capture(command).splitlines()
    rows[3] = "Port-channel1234yes".ljust(68) + "no"
    rows[4] = rows[4][:44]
    ports = runtime.parse("iosxe", command, "\n".join(rows))["interfaces"]
    assert ports["Port-channel1234"] == {"supported": True, "operational": False}
    assert ports["GigabitEthernet1/2"] == {"supported": True, "configured": False}


def test_analytics_wrap_and_blank_version(runtime: Muninn) -> None:
    """Preserve wrapped JSON and keep reports with no policy version."""
    original = _capture(_KPI_REPORT)
    wrapped = original.replace("Dublin", "Dub\r\nlin")
    assert runtime.parse("iosxe", _KPI_REPORT, wrapped) == runtime.parse(
        "iosxe", _KPI_REPORT, original
    )
    command = "show product-analytics report summary"
    output = _capture(command).replace("17.11.1", "", 1)
    assert runtime.parse("iosxe", command, output)["reports"]["1665964800"] == {}


def test_sparse_engine(runtime: Muninn) -> None:
    """Keep a failure reason in its column when the status is blank."""
    command = "show sdwan utd engine"
    output = _capture(command).replace(
        "true     utd-oper-status-green", "false".ljust(32) + "no memory"
    )
    result = runtime.parse("iosxe", command, f"R1#{command}\n{output}\nR1#")
    assert result["instances"]["1"] == {"running": False, "reason": "no memory"}


def test_standby_columns(runtime: Muninn) -> None:
    """Handle an absent type, a blank limit, and a wrapped name."""
    command = "show standby capability"
    rows = _capture(command).splitlines()
    rows[3] = rows[3].replace("89 ", "-- ").replace("35 ", "   ")
    rows[4] = rows[4][:23] + " " * 23 + rows[4][46:]
    rows[11] = "GigabitEthernet1/0/9\n" + " " * 19 + "0   Tunnel"
    ports = runtime.parse("iosxe", command, "\n".join(rows))["interfaces"]
    first = ports["TenGigabitEthernet0/0/0"]
    assert set(first) == {"type_name", "hardware_may_support_hsrp", "addresses"}
    assert "type_name" not in ports["GigabitEthernet0/1/6"]
    assert ports["GigabitEthernet1/0/9"] == {"type_id": 0, "type_name": "Tunnel"}


def test_partial_connections(runtime: Muninn) -> None:
    """Handle missing port, source, and state without inventing a VRF."""
    output = _capture(_CONNECTION).replace("20830", "N/A").replace("Active", "")
    output = output.replace("10.64.47.177", "-", 1)
    vrfs = runtime.parse("iosxe", _CONNECTION, output)["vrfs"]
    assert vrfs["0"]["connections"]["6"] == {"peer_address": "10.10.76.186"}
    with pytest.raises(ParseError, match="VRF"):
        runtime.parse("iosxe", _CONNECTION, output.replace(" 0 ", " - ", 1))


def test_transport_columns(runtime: Muninn) -> None:
    """Keep profiles separate from missing states and full-width endpoints."""
    output = _capture(_CONNECTION, "002").replace("Active", " " * 6)
    peers = runtime.parse("iosxe", _CONNECTION, output)["vrfs"]["0"]["peers"]
    assert peers["10.37.174.7"]["25103"]["10.8.138.4"] == {
        "transport": "tls-native",
        "profile": "sdn-network-101-wan",
    }
    output = output.replace("10.37.174.7    ", "192.168.123.123")
    output = output.replace("101-wan", "101-\n" + " " * 66 + "wan")
    peers = runtime.parse("iosxe", _CONNECTION, output)["vrfs"]["0"]["peers"]
    endpoint = peers["192.168.123.123"]["25103"]["10.8.138.4"]
    assert endpoint == {"transport": "tls-native", "profile": "sdn-network-101-wan"}


def test_manager_address(runtime: Muninn) -> None:
    """A leading colon in an address belongs to the value."""
    output = _capture(_MANAGER).replace("172.16.0.6", "::1")
    assert runtime.parse("iosxe", _MANAGER, output)["source_ip"] == "::1"


def test_sensor_wrap_and_empty_filter(runtime: Muninn) -> None:
    """Retain a wrapped selector and a collector with a blank subfilter."""
    output = _capture(_SENSOR).split("SubFilter:")[0] + "SubFilter:"
    output = output.replace("GigabitEthernet", "GigabitEther\nnet")
    entry = runtime.parse("iosxe", _SENSOR, output)["subscriptions"]["2147483648"]
    assert "GigabitEthernet0/0" in entry["filter_selector"]
    assert entry["data_collectors"] == {"confd periodic": []}


def test_subscription_counters(runtime: Muninn) -> None:
    """A missing counter leaves its neighbors in place."""
    command = "show telemetry internal subscription all stats"
    output = _capture(command).replace("31492", " " * 5)
    subscriptions = runtime.parse("iosxe", command, output)["subscriptions"]
    assert subscriptions["2147483651"]["admin"] == {
        "msgs_drop": 0,
        "records_sent": 52507846,
    }
    with pytest.raises(ParseError, match="connection info"):
        runtime.parse("iosxe", command, output.replace("admin", "-"))


@pytest.mark.parametrize("command", ["show uac active-port", "show uac active-vlan"])
def test_uac_missing_cells(runtime: Muninn, command: str) -> None:
    """Preserve pair order and omit blank columns, including the last one."""
    rows = _capture(command).splitlines()
    rows[2] = rows[2].replace("No", "  ").replace("( 0   0)", "( -   0)")[:-5]
    result = runtime.parse("iosxe", command, "\n".join(rows))
    entry = (
        result["interfaces"]["Vlan1"]
        if "interfaces" in result
        else result["vlans"]["1"]
    )
    assert entry["ip_assign"] == [None, 0]
    assert entry["svi"] is True and "created" not in entry and "score" not in entry


def test_uac_wrapped_and_full_ports(runtime: Muninn) -> None:
    """A wrapped interface and an adjacent UID both retain their own values."""
    command = "show uac active-port"
    output = _capture(command).replace("Gi1/0/1     4158", "TenGigE1/0/14158")
    ports = runtime.parse("iosxe", command, output)["interfaces"]
    assert list(ports.values())[-1]["uid"] == "4158"
    output = output.replace("TenGigE1/0/14158", "GigabitEthernet1/0/1\n            N/A")
    ports = runtime.parse("iosxe", command, output)["interfaces"]
    assert "uid" not in ports["GigabitEthernet1/0/1"]


def test_uac_database_columns(runtime: Muninn) -> None:
    """Do not shift a probe handle into an adjacent blank column."""
    command = "show uac uplink db"
    output = _capture(command).replace("FCCF0DC", " " * 7, 1)
    output = output.replace(
        "Gi1/0/1         3", "GigabitEthernet1/0/1\n                3"
    )
    output = output.replace("E295C58       0", "E295C58")
    ports = runtime.parse("iosxe", command, output)["address_families"]["IPv4"][
        "interfaces"
    ]
    assert "gw_probe" not in ports["Vlan91"] and ports["Vlan91"]["ping"] == "10347E28"
    assert "rescore" not in ports["GigabitEthernet1/0/1"]


def test_uac_without_configuration(runtime: Muninn) -> None:
    """Keep a selected uplink without a configured one and reject duplicate labels."""
    command = "show uac uplink"
    output = _capture(command).replace(
        "Configured IPv4 Uplink interface: Vlan 1 (Default)\n", ""
    )
    result = runtime.parse(
        "iosxe", command, output.replace("Reachable: IPv6", "Reachable:")
    )
    ipv4 = result["address_families"]["IPv4"]
    assert (
        "configured_interface" not in ipv4
        and ipv4["interface"] == "GigabitEthernet1/0/1"
    )
    assert "uplink_reachable" not in result
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output.replace("Score:", "Score:\nScore:"))
