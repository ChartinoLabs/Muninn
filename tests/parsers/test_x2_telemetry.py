"""Exercise IOS-XE telemetry, licensing, and packet capture edge cases."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


def _output(command: str) -> str:
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show monitor capture test buffer",
        "show monitor capture test buffer detailed",
        "show monitor capture cap1 capture-statistics",
        "show ip nbar classification socket-cache 20",
        "show flow record mpls-bt",
        "show gnxi state detail",
        "show app-hosting detail appid guestshell",
        "show netconf-yang sessions detail",
        "show license rum id all",
        "show license rum id 1634211151 detail",
        "show license eventlog 2",
        "show license history message",
        "show yang sync status",
        "show telemetry ietf subscription dynamic detail",
        "show telemetry ietf subscription dynamic",
        "show telemetry ietf subscription all receivers",
        "show telemetry ietf subscription receiver",
        "show telemetry connection 0 detail",
        "show telemetry receiver name test0",
        "show telemetry receiver all",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Unexpected data must be reported, even following a valid entry."""
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, _output(command) + "\nunreadable row")


def test_receiver_indexes(runtime: Muninn) -> None:
    """Keep separate indexes but reject identical receiver keys."""
    command = "show telemetry ietf subscription all receivers"
    output = _output(command)
    last = output.splitlines()[-1]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output + "\n" + last)
    output += "\n" + last.replace("65535", "12345")
    entries = runtime.parse("iosxe", command, output)["subscriptions"]
    assert set(entries["102"]["grpc-tls"]) == {"65535", "12345"}


def test_dynamic_brief(runtime: Muninn) -> None:
    """Allow unfamiliar states and omit missing filter values."""
    command = "show telemetry ietf subscription dynamic"
    output = _output(command).replace("Valid", "Suspended").replace("xpath", "--")
    rows = runtime.parse("iosxe", command + " brief", output)["subscriptions"]
    assert rows["2147483659"] == {"type": "Dynamic", "state": "Suspended"}


def test_down_connection(runtime: Muninn) -> None:
    """A connection can be down before a session has been established."""
    command = "show telemetry connection 0 detail"
    output = (
        _output(command).partition("State Description")[0].replace("Active", "Down")
    )
    entry = runtime.parse("iosxe", command, output)["vrfs"]["0"]["0"]
    assert entry["state"] == "Down"
    assert "peer_id" not in entry


def test_empty_eventlog(runtime: Muninn) -> None:
    """The load and time preamble can precede an empty log reply."""
    command = "show license eventlog 2"
    preamble = _output(command).partition("****")[0]
    reply = preamble + " No EventLog Found."
    for output in (reply, f"R1#{command}\r\n{reply}\r\nR1#"):
        with pytest.raises(EmptyOutputError):
            runtime.parse("iosxe", command, output)


def test_quoted_filter(runtime: Muninn) -> None:
    """Spaces in a display filter belong to the capture command."""
    output = _output("show monitor capture test buffer detailed")
    command = 'show monitor capture test buffer display-filter "ip.ttl == 63" detailed'
    assert (
        runtime.parse("iosxe", command, output)["frames"]["1"]["ipv4"]["time_to_live"]
        == 63
    )


def test_named_flow_record(runtime: Muninn) -> None:
    """The name selects a record without changing the released schema."""
    command = "show flow record mpls-bt"
    output = _output(command)
    result = runtime.parse("iosxe", command, f"R1#{command}\n{output}")
    assert result == runtime.parse("iosxe", "show flow record", output)
    record = result["records"]["mpls-bt"]
    assert record["number_of_users"] == 1
    assert record["fields"][14:16] == [
        "match routing pw destination address",
        "collect ipv6 version",
    ]


@pytest.mark.parametrize(
    "command",
    [
        "monitor capture cap1 stop",
        "show ip nbar classification socket-cache 20",
        "show license eventlog 2",
    ],
)
def test_command_echo(runtime: Muninn, command: str) -> None:
    """Ignore command echoes and prompts around CRLF output."""
    output = _output(command)
    framed = f"R1#{command}\n{output}\nR1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, framed) == runtime.parse(
        "iosxe", command, output
    )


def test_legacy_eventlog(runtime: Muninn) -> None:
    """Keep accepting unstructured lines and quoted values in older logs."""
    command = "show license eventlog"
    output = _output(command).replace('exportAllowed="False"', 'exportAllowed="none"')
    result = runtime.parse("iosxe", command, "banner\n" + output + "\ntrailing text")
    assert result["events"][2]["attributes"] == {"exportAllowed": "none"}


def test_app_blank_fields(runtime: Muninn) -> None:
    """Keep devices without aliases and ignore blank interface properties."""
    command = "show app-hosting detail appid guestshell"
    output = (
        _output(command)
        .replace("serial0", "")
        .replace("Mirroring           : No", "Mirroring:")
    )
    app = runtime.parse("iosxe", command, output)["apps"]["guestshell"]
    assert app["attached_devices"]["iox_console_shell"] == {"type": "serial/shell"}
    assert "mirroring" not in app["network_interfaces"]["Ethernet0"]


def test_licensing_columns(runtime: Muninn) -> None:
    """Leave a feature in its column when the flag is blank."""
    command = "show license rum id all"
    output = _output(command).replace("N     network", "      network")
    report = runtime.parse("iosxe", command, output)["reports"]["1629870048"]
    assert report == {"state": "CLOSED", "feature_name": "network-premier_2.5G"}


def test_udi_placeholder(runtime: Muninn) -> None:
    """Omit a missing serial number without dropping the product ID."""
    command = "show license rum id 1634211151 detail"
    output = _output(command).replace("FCW2303D16Y", "--")
    report = runtime.parse("iosxe", command, output)["reports"]["1634211151"]
    assert report["udi"] == {"pid": "C9300-24UX"}


def test_subscription_columns(runtime: Muninn) -> None:
    """Keep filters aligned when type or state is blank."""
    command = "show telemetry ietf subscription dynamic"
    output = _output(command).replace("Valid", "     ").replace("Permanent", " " * 9)
    rows = runtime.parse("iosxe", command, output)["subscriptions"]
    assert rows["2147483659"] == {"type": "Dynamic", "filter_type": "xpath"}
    assert rows["4294967295"] == {"state": "Invalid", "filter_type": "xpath"}


def test_wrapped_receiver(runtime: Muninn) -> None:
    """Keep wrapped receiver names and omit unreported attempt counts."""
    command = "show telemetry ietf subscription all receivers"
    name = "grpc-tcp://[2001:db8:ffff:abcd::1]:20006"
    output = (
        _output(command)
        .replace("grpc-tcp                       ", name + "\n" + " " * 48, 1)
        .replace("335", "--")
    )
    entries = runtime.parse("iosxe", command, output)["subscriptions"]
    assert entries["101"][name]["65535"] == {
        "state": "Timeout backoff",
        "status": "Receiver active",
    }


def test_short_receiver_state(runtime: Muninn) -> None:
    """Separate a short state from its status message."""
    command = "show telemetry ietf subscription 101 detail"
    output = _output(command).replace("Disconnected", "Idle")
    row = runtime.parse("iosxe", command, output)["subscriptions"]["101"]
    receiver = row["named_receivers"]["grpc-tcp://169.254.0.1:20006"]
    assert receiver["state"] == "Idle"
    assert receiver["status"] == "Subscription invalid"


def test_socket_expiry(runtime: Muninn) -> None:
    """Preserve a nonexpiring socket with an empty hit count."""
    command = "show ip nbar classification socket-cache 20"
    output = _output(command).replace("633      |Infra|1", "never    |Infra| ")
    entry = runtime.parse("iosxe", command, output)["vrfs"]["2"]["10.169.188.209"][
        "443"
    ]["TCP"]
    assert entry["max_time_to_expiry_seconds"] == "never"
    assert "hit_count" not in entry


@pytest.mark.parametrize(
    ("command", "value", "replacement", "key"),
    [
        ("monitor capture cap1 stop", "56 seconds", "--", "capture_duration_seconds"),
        (
            "show netconf-yang sessions detail",
            "sessions     : 1",
            "sessions     : --",
            "session_count",
        ),
    ],
)
def test_missing_counter(
    runtime: Muninn, command: str, value: str, replacement: str, key: str
) -> None:
    """Omit unavailable counts and durations."""
    output = _output(command).replace(value, replacement)
    assert key not in runtime.parse("iosxe", command, output)


def test_packet_placeholders(runtime: Muninn) -> None:
    """Keep summary text when timing and length are unavailable."""
    command = "show monitor capture test buffer"
    output = _output(command).replace("0.000000", "--").replace("114", "-")
    packet = runtime.parse("iosxe", command, output)["packets"]["1"]
    assert "time" not in packet and "length" not in packet
    assert packet["info"].startswith("Echo")


def test_optional_packet_details(runtime: Muninn) -> None:
    """Allow missing metadata and checksum details."""
    command = "show monitor capture test buffer detailed"
    output = (
        _output(command)
        .replace("SGT: 50", "SGT: --")
        .replace("live: 63", "live: --")
        .replace("[Header checksum status: Unverified]", "")
    )
    frame = runtime.parse("iosxe", command, output)["frames"]["1"]
    assert "sgt" not in frame["cisco_metadata"]
    assert "time_to_live" not in frame["ipv4"]
    assert "header_checksum_status" not in frame["ipv4"]


def test_optional_udp_details(runtime: Muninn) -> None:
    """Decode RADIUS even when UDP stream details are absent."""
    output = _output("show monitor capture test buffer display-filter radius detailed")
    output = (
        output[: output.index("[Checksum Status")]
        + output[output.index("RADIUS Protocol") :]
    )
    command = 'show monitor capture test buffer display-filter "radius" detailed'
    frames = runtime.parse("iosxe", command, output)["frames"]
    assert "stream_index" not in frames["1"]["udp"]
    assert "time_since_first_frame_seconds" not in frames["1"]["udp"]
    assert frames["1"]["radius"]["length"] == 75


def test_legacy_profile(runtime: Muninn) -> None:
    """A profile can follow an empty protocol column."""
    command = "show telemetry ietf subscription 2147483659 detail"
    output = _output(command).replace(
        "45128    netconf", "45128                    tls-profile"
    )
    sub = runtime.parse("iosxe", command, output)["subscriptions"]["2147483659"]
    assert sub["legacy_receivers"]["10.69.35.35"]["45128"] == {
        "protocol_profile": "tls-profile"
    }


def test_long_state(runtime: Muninn) -> None:
    """A state that exceeds the column width can push the filter right."""
    command = "show telemetry ietf subscription dynamic"
    output = _output(command).replace("Valid", "Waiting for data")
    sub = runtime.parse("iosxe", command, output)["subscriptions"]["2147483659"]
    assert sub["state"] == "Waiting for data"
    assert sub["filter_type"] == "xpath"
