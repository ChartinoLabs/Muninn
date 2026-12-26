"""Check IOS-XE AppQoE record boundaries and optional values."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(command: str, case: str = "001") -> str:
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(folder.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "original", "broken"),
    [
        ("show sdwan appqoe flow all", "10.219.0.15:61303", "bad-endpoint"),
        ("show service-group traffic-stats", "22", "bad-bytes"),
        ("show sslproxy statistics", "OCSP Requests", "bad-counter"),
        ("show tcpproxy statistics", "32420", "bad-count"),
        ("show sdwan appqoe nat-statistics", "Insert Success", "bad-label"),
        ("show sdwan appqoe dreopt status", "  None", "  None\ngarbage"),
        ("show sdwan appqoe dreopt statistics", "0 MB", "999"),
        ("show sdwan appqoe status", "TCPPROXY", "APPQOE Status"),
        (
            "show service-insertion type appqoe service-node-group",
            "Cluster protocol incarnation number",
            "Cluster protocol Bitmap received",
        ),
    ],
)
def test_invalid_row(runtime: Muninn, command: str, original: str, broken: str) -> None:
    """Include the offending line when a row is unreadable."""
    output = _capture(command).replace(original, broken, 1)
    with pytest.raises(ParseError, match=broken.splitlines()[-1]):
        runtime.parse("iosxe", command, output)


def test_flow_key_scope(runtime: Muninn) -> None:
    """The same flow ID can appear in different VPNs."""
    command = "show sdwan appqoe flow all"
    output = _capture(command)
    row = output.splitlines()[-1]
    flow = row.split()[0]
    with pytest.raises(ParseError, match=flow):
        runtime.parse("iosxe", command, output + "\n" + row)
    second = row.replace(" 1 ", " 2 ", 1)
    vpns = runtime.parse("iosxe", command, output + "\n" + second)["vpns"]
    assert vpns["1"][flow] == vpns["2"][flow]


def test_down_node(runtime: Muninn) -> None:
    """Keep a short node record with an unfamiliar state and no protocol data."""
    command = "show service-insertion type appqoe service-node-group SNG-APPQOE"
    body = _capture(command).split("System IP")[0].replace("Alive", "Admin Down")
    output = f"R1# {command}\n{body}\nR1#".replace("\n", "\r\n")
    groups = runtime.parse("iosxe", command, output)["service_node_groups"]
    node = groups["SNG-APPQOE"]["service_nodes"]["192.168.2.2"]
    assert node["current_status_of_sn"] == "Admin Down"
    assert "cluster_protocol" not in node
    assert "system_ip" not in node


def test_group_filter(runtime: Muninn) -> None:
    """The group keyword is part of the captured filter."""
    command = "show service-group traffic-stats group 1"
    output = _capture(command).replace("10548", "     ").replace("18606", "")
    groups = runtime.parse("iosxe", command, output)["groups"]
    assert groups["1"] == {"packets_in": 78, "packets_out": 172}
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command.replace("group 1", "1"), output)


def test_missing_state(runtime: Muninn) -> None:
    """A missing state leaves the service visible and its name unique."""
    command = "show sdwan appqoe service-chain status"
    output = _capture(command).replace("DOWN", "--")
    assert (
        runtime.parse("iosxe", command, output)["services"]["HTTPOPT Connection"] == {}
    )
    with pytest.raises(ParseError, match="HTTPOPT"):
        runtime.parse("iosxe", command, output + "\n" + output.splitlines()[-1])


def test_segments(runtime: Muninn) -> None:
    """Keep the interface and timeslot range when their trailing values are missing."""
    command = "show connection name"
    output = _capture(command).replace("24 total", "-- total")
    entry = runtime.parse("iosxe", command, output)["connections"]["1"]
    assert "total_timeslots" not in entry["segments"]["1"]
    command += " p2p"
    output = _capture(command).replace("GigabitEthernet2 up", "Gi2")
    entry = runtime.parse("iosxe", command, output)["connections"]["2"]
    assert entry["segments"]["1"] == {"interface": "GigabitEthernet2"}


def test_ao_columns(runtime: Muninn) -> None:
    """Resolve wrapped names, blank versions, and missing flags by column."""
    command = "show sdwan appqoe aoim-statistics"
    output = (
        _capture(command)
        .replace("1.2", "   ", 1)
        .replace(
            "DRE             0.23       Y",
            "LONG_OPTIMIZER_NAME\n                 0.23",
            1,
        )
    )
    table = runtime.parse("iosxe", command, output)["local_ao_statistics"]["aos"]
    assert table == {
        "SSL": {"registered": True},
        "LONG_OPTIMIZER_NAME": {"version": "0.23"},
    }


@pytest.mark.parametrize(
    ("blank", "service"), [("-", ""), (" " * 17, ""), (" " * 17, "-")]
)
def test_sparse_flow(runtime: Muninn, blank: str, service: str) -> None:
    """A missing source or service must leave the destination in place."""
    command = "show sdwan appqoe flow all"
    output = (
        _capture(command).replace("10.219.0.15:61303", blank).replace("TDS", service, 1)
    )
    flows = runtime.parse("iosxe", command, output)["vpns"]["1"]
    assert flows["18561926600315"] == {
        "destination_ip": "172.16.76.254",
        "destination_port": 443,
    }


def test_idle_controller(runtime: Muninn) -> None:
    """Read a short health row and keep the site ID between empty IP columns."""
    command = "show sdwan appqoe service-controllers"
    output = (
        _capture(command, "002")
        .replace("25.0.0.25", " " * 9)
        .replace("192.168.2.2", "")
    )
    output = output.replace("Green (37%)", "Idle").replace(
        "Green (0%)", "Draining (-%)"
    )
    result = runtime.parse("iosxe", command, output)
    assert result["service_controllers"]["8.3.2.1"] == {"site_id": 25}
    assert result["service_health_status"]["DRE"] == {"status": "Idle"}
    assert result["service_health_status"]["SSL"] == {"status": "Draining"}
    assert "service_health_status" not in runtime.parse(
        "iosxe", command, output[output.index("Service controllers") :]
    )


def test_blank_status(runtime: Muninn) -> None:
    """Keep the error on the service whose status is blank."""
    command = "show sdwan appqoe status"
    output = _capture(command).replace("SSLPROXY : YELLOW", "SSLPROXY :")
    services = runtime.parse("iosxe", command, output)["service_status"]
    assert services["SSLPROXY"] == {"error": "CA trust point missing"}


def test_wrapped_state(runtime: Muninn) -> None:
    """Distinguish a blank state from one on a continuation line."""
    command = "show sdwan appqoe service-chain status"
    output = (
        _capture(command)
        .replace(
            "HTTPOPT   Connection    DOWN",
            "LongServiceOptimizer Connection\n                        Idle",
        )
        .replace("UP", "", 1)
    )
    services = runtime.parse("iosxe", command, output)["services"]
    assert services["SNORT Connection"] == {}
    assert services["LongServiceOptimizer Connection"] == {"state": "Idle"}


def test_notification_time(runtime: Muninn) -> None:
    """Keep a meaningful time sentinel."""
    command = "show sdwan appqoe dreopt status"
    output = _capture(command).replace("1 second", "never")
    result = runtime.parse("iosxe", command, output)
    assert result["last_health_status_notification_sent_time_seconds"] == "never"


def test_group_blanks(runtime: Muninn) -> None:
    """Omit only missing group readings."""
    command = "show service-group state"
    output = _capture(command).replace("98%", "N/A", 1).replace("Up", "")
    result = runtime.parse("iosxe", command, output)
    assert result["groups"]["1"] == {}
    assert "five_seconds_percent" not in result["load"]
    assert result["load"]["five_seconds_interrupt_percent"] == 0
    command = "show service-group stats"
    groups = runtime.parse("iosxe", command, _capture(command).replace("13000", ""))[
        "groups"
    ]
    assert "members_joined" not in groups["1"]


def test_controller_vrfs(runtime: Muninn) -> None:
    """A VRF survives a placeholder IP. A repeated VRF must still fail."""
    command = "show service-insertion type appqoe cluster-summary"
    output = _capture(command, "002")
    row = next(line for line in output.splitlines() if "VRF" in line)
    missing = row.replace("26.126.0.254", "--")
    with pytest.raises(ParseError, match="65500"):
        runtime.parse("iosxe", command, output.replace(row, missing + "\n" + row))
    output = output.replace(row, missing + "\n" + row.replace("65500", "20"))
    output = output.replace("SNG-APPQOE2 ID:", "A" * 70 + "\n ID:")
    context = runtime.parse("iosxe", command, output)["service_contexts"]["appqoe/1"]
    assert context["service_controller_groups"]["ACG-APPQOE"]["vrfs"] == {
        "65500": {},
        "20": {"ip": "26.126.0.254"},
    }
    assert context["service_node_groups"]["A" * 70]["id"] == "2"


def test_node_health(runtime: Muninn) -> None:
    """A partial protocol and a wrapped optimizer keep their independent fields."""
    command = "show service-insertion type appqoe service-node-group"
    output = _capture(command).replace(" (Bitmap recvd: 1)", "", 1)
    output = output.replace(
        "tcp          GREEN 43%",
        "LongOptimizerName\n                          Idle --%",
        1,
    )
    groups = runtime.parse("iosxe", command, output)["service_node_groups"]
    node = groups["SNG-APPQOE1"]["service_nodes"]["26.126.0.1"]
    assert "bitmap_received" not in node["cluster_protocol"]
    assert node["health_markers"]["LongOptimizerName"] == {"load_state": "Idle"}
