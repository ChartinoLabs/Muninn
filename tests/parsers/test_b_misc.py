"""Check shared IOS-XE command forms and ambiguous or malformed rows."""

import json
from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"
_CTS = "show cts role-based permissions"


@pytest.mark.parametrize(
    ("command", "case"),
    [
        (
            "show archive config differences flash:a flash:b",
            "show_archive_config_differences_file1.txt/001_hostname",
        ),
        (
            "show interfaces TwentyFiveGigE2/1/1 transceiver detail",
            "show_interfaces_transceiver_detail/002_unavailable_readings",
        ),
        ("show interface Gi 0/0/0 stats", "show_interfaces_stats/001_basic"),
        ("show interfaces Gi0/0 summary", "show_interfaces_summary/001_basic"),
        (
            "show mka sessions interface Hu2/6/0/39",
            "show_mka_sessions/003_secured_session_with_peer",
        ),
        ("show tacacs public", "show_tacacs/001_iol"),
        (
            "show telemetry connection 7087 brief",
            "show_telemetry_connection_all/001_connections",
        ),
        ("show storm-control Gi1/0/3", "show_storm-control/002_packets_per_second"),
        ("show storm-control Te1/0/3", "show_storm-control/001_shutdown"),
        (
            "show telemetry ietf subscription all",
            "show_telemetry_ietf_subscription_dynamic/001_types",
        ),
        (
            "show telemetry ietf subscription all",
            "show_telemetry_ietf_subscription_101/001_status",
        ),
        (
            "show telemetry ietf subscription all detail",
            "show_telemetry_ietf_subscription_dynamic_detail/001_policies",
        ),
        (
            "show flow monitor m6i cache sort highest counter packets long "
            "top 5 format table",
            "show_flow_monitor_M1_cache_sort_counter_bytes_layer2_long_"
            "top_5_format_table/001_ipv6",
        ),
    ],
)
def test_shared_table(runtime: Muninn, command: str, case: str) -> None:
    """Additional selectors keep the values and placement of the shared table."""
    output = (_ROOT / case / "input.txt").read_text()
    expected = json.loads((_ROOT / case / "expected.json").read_text())
    fixture_command = Path(case).parent.name.replace("_", " ")
    candidates = runtime.registry.get_parser_candidates
    assert (
        candidates("iosxe", command)[0].parser_cls
        is candidates("iosxe", fixture_command)[0].parser_cls
    )
    assert runtime.parse("iosxe", command, output) == expected


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
@pytest.mark.parametrize("selector", ["", "from 100 ", "from 100 to 6 "])
def test_permission_selectors(runtime: Muninn, selector: str, family: str) -> None:
    """Changing the selector leaves the printed policy identifiers intact."""
    case = _ROOT / "show_cts_role-based_permissions/003_group_pair"
    output = (case / "input.txt").read_text().replace("IPv4", "IPv" + family[-1])
    result = runtime.parse("iosxe", f"{_CTS} {selector}{family}", output)
    assert result == runtime.parse("iosxe", _CTS, output)


def test_tacacs_private(runtime: Muninn) -> None:
    """Expected replies are an optional counter in a server block."""
    path = _ROOT / "show_tacacs_public/001_public/input.txt"
    output = (
        path.read_text()
        .replace("public ", "private")
        .replace("Replies:          0", "Replies:          7   ")
    )
    result = runtime.parse("iosxe", "show tacacs private", output)
    assert result == runtime.parse("iosxe", "show tacacs", output)
    assert result["servers"]["11.15.24.213"]["49"]["expected_replies"] == 7


@pytest.mark.parametrize("os_name", ["ios", "iosxe"])
@pytest.mark.parametrize(
    ("case", "suffix"),
    [
        ("HundredGigE1_0_3_input_class_cm-dscp6", "Hu 1/0/3 input class cm-dscp6"),
        (
            "GigabitEthernet_0_1_1_output_class_class-default",
            "Gi 0/1/1 output class class-default",
        ),
        ("GigabitEthernet_0_0_1_input", "Gi 0/0/1 input"),
        ("TenGigabitEthernet_0_3_0.41_output", "Te 0/3/0.41 output"),
    ],
)
def test_policy_alias(runtime: Muninn, os_name: str, case: str, suffix: str) -> None:
    """Spacing and class selectors preserve the directional result for each OS."""
    directory = _ROOT / ("show_policy-map_interface_" + case)
    output = next(directory.glob("*/input.txt")).read_text()
    prefix = "show policy-map interface "
    compact = suffix.partition(" class ")[0].replace(" ", "", 1)
    assert runtime.parse(os_name, prefix + suffix, output) == runtime.parse(
        os_name, prefix + compact, output
    )


def test_unavailable_policing_percentages(runtime: Muninn) -> None:
    """A missing percentage leaves the bit rates and counters intact."""
    case = _ROOT / "show_policy-map_interface_HundredGigE1_0_3_input_class_cm-dscp6"
    output = (case / "001_two_rates/input.txt").read_text()
    command = output.splitlines()[0]
    expected = runtime.parse("iosxe", command, output)
    police = expected["service_policies"]["2r3c"]["classes"]["cm-dscp6"]["police"]
    del police["cir_percent"], police["pir_percent"]
    sparse = output.replace("5 %", "-- %").replace("10 %", "N/A %")
    assert runtime.parse("iosxe", command, sparse) == expected


def test_unheaded_queue(runtime: Muninn) -> None:
    """Keep queue statistics with no limit and preserve an existing queue."""
    case = _ROOT / "show_policy-map_interface_TenGigabitEthernet_0_3_0.41_output"
    output = (case / "001_subinterface/input.txt").read_text()
    command = "show policy-map interface Te 0/3/0.41 output"
    expected = runtime.parse("iosxe", command, output)
    repeated = output.replace(
        "police:",
        "queue limit 99 packets\n            "
        "(queue depth/total drops/no-buffer drops) 1/2/3\n            police:",
    )
    assert runtime.parse("iosxe", command, repeated) == expected
    classes = expected["service_policies"]["VLAN51_QoS"]["classes"]
    del classes["class-default"]["queueing"]["queue_limit_packets"]
    assert runtime.parse("iosxe", command, output.replace("41666", "--")) == expected


@pytest.mark.parametrize("os_name", ["iosxe", "ios"])
def test_mpls_columns(runtime: Muninn, os_name: str) -> None:
    """Keep a repeated interface in its own VRF and reject unreadable rows."""
    cmd = "show mpls interfaces all"
    output = (_ROOT / "show_mpls_interfaces_all/001_vrf/input.txt").read_text()
    row = output.strip().splitlines()[-1]
    output += "\nVRF blue:\n" + row.replace("No       Yes", "         Yes")
    vrfs = runtime.parse(os_name, cmd, output)["vrfs"]
    assert vrfs["vpn1"]["Ethernet3/1"]["tunnel"] is False
    assert vrfs["blue"]["Ethernet3/1"] == {"ip_enabled": False, "operational": True}
    with pytest.raises(ParseError, match="broken"):
        runtime.parse(os_name, cmd, output.replace("Yes", "broken", 1))


def test_mpls_long_interface(runtime: Muninn) -> None:
    """A full name and a wrapped name both preserve column positions."""
    output = (_ROOT / "show_mpls_interfaces_all/001_vrf/input.txt").read_text()
    full = "GigabitEthernet1/0/1.10"
    wrapped = "HundredGigabitEthernet1/3/0.1"
    output = output.replace("GigabitEthernet6/0     ", full).replace(
        "Ethernet3/1            No", wrapped + "\n" + " " * 25
    )
    result = runtime.parse("iosxe", "show mpls interfaces all", output)
    assert result["interfaces"][full]["ip_protocol"] == "ldp"
    assert result["vrfs"]["vpn1"][wrapped] == {"tunnel": False, "operational": True}


def test_daq_sections(runtime: Muninn) -> None:
    """ShowUtdEngineStandardStatisticsDaqAll includes an interrupted table."""
    output = """IOS-XE DAQ WCAPI Counters (Engine #1):
--------------------------------------
Socket unexpected new sipc msg messages received0
VPL Stats(Engine #1):
------------------------
encap gen packet API calls              0
pm9005#
encap nw packet API calls               0
IOS-XE DAQ CP Counters(Engine #2):
------------------------------------
Packets received                        :3488
RX ring full                            0"""
    cmd = "show utd engine standard statistics daq all"
    engines = runtime.parse("iosxe", cmd, output)["engines"]
    assert (
        engines["1"]["wcapi"]["Socket unexpected new sipc msg messages received"] == 0
    )
    assert engines["1"]["vpl"]["encap nw packet API calls"] == 0
    assert engines["2"]["cp"] == {"Packets received": 3488, "RX ring full": 0}
    sparse = output.replace("received0", "received--")
    assert runtime.parse("iosxe", cmd, sparse)["engines"]["1"]["wcapi"] == {}
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxe", cmd, output.replace("3488", "broken"))
    with pytest.raises(ParseError, match="RX ring full"):
        runtime.parse("iosxe", cmd, output + " 4")


@pytest.mark.parametrize(
    "command",
    [
        "show aaa dead-criteria radius 11.19.12.66",
        "show aaa dead-criteria radius server-name ISE",
        "show interfaces mtu module 1",
        "show mpls traffic-eng tunnels Tunnel100",
        "show policy-map interface Gi1 input class all",
        "show interfaces module 1 summary",
        "show interfaces detail 1 stats",
        "show interfaces status 1 summary",
        "show interfaces transceiver 1 stats",
        "show mka sessions interface details 1",
        "show policy-map interface interface 1 input",
        "show archive config differences a | include",
        "show mka sessions interface detail",
        "show storm-control summary",
        "show flow monitor m2i cache sort highest counter bytes True long "
        "top 15 format table",
        "ping mpls ip 4.4.4.4 255.255.255.255 repeat count",
    ],
)
def test_rejected_forms(runtime: Muninn, command: str) -> None:
    """Keywords, pipes, and template artifacts cannot fill an argument."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("iosxe", command)
