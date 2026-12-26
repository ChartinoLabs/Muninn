"""Exercise IOS-XE crypto row boundaries and partial sessions."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_FIXTURES = Path(__file__).parent / "iosxe"


def _capture(command: str) -> str:
    directory = _FIXTURES / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "label"),
    [
        ("show crypto ikev2 stats exchange", "IKE_AUTH"),
        ("show crypto ikev2 stats ext-service", "SA CREATION"),
        ("show crypto ikev2 performance", "Packet Queue[0]"),
        ("show crypto mib ipsec flowmib tunnel", "Out packets:"),
        ("show crypto call admission statistics", "Max IKE SAs"),
        ("show crypto isakmp sa active", "QM_IDLE"),
        ("show crypto sockets", "Socket State"),
        ("show crypto eli statistic", "Create DH phase"),
        ("show crypto isakmp default policy", "priority 65507"),
        ("show crypto isakmp default policy", "hash algorithm:"),
        ("show tunnel protection statistics", "Socket Up"),
    ],
)
def test_unreadable_row(runtime: Muninn, command: str, label: str) -> None:
    """Report a damaged row even when surrounded by valid records."""
    raw = _capture(command)
    line = next(line for line in raw.splitlines() if label in line)
    with pytest.raises(ParseError, match="ValueError.*damaged row"):
        runtime.parse("iosxe", command, raw.replace(line, "damaged row", 1))


def test_down_session(runtime: Muninn) -> None:
    """A peer can be down without associations or traffic statistics."""
    command = "show crypto session local 4.4.4.1"
    raw = _capture(command).split("  Session ID:")[0].replace("UP-ACTIVE", "DOWN")
    entry = runtime.parse("iosxe", command, raw)["sessions"]["10.1.1.1"]
    assert entry["status"] == "DOWN"
    assert "ike_sa" not in entry and "ipsec_flow" not in entry


def test_duplicate_association(runtime: Muninn) -> None:
    """A connection ID can repeat but an identical endpoint pair cannot."""
    command = "show crypto isakmp sa active"
    raw = _capture(command)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, raw + "\n" + raw.splitlines()[-1])


def test_missing_counter(runtime: Muninn) -> None:
    """Omit placeholders and retain real zero counts."""
    command = "show crypto ikev2 stats reconnect"
    raw = _capture(command).replace("count: 4", "count: N/A")
    result = runtime.parse("iosxe", command, raw)
    assert "reconnect_capable_active_sessions" not in result
    assert result["failed_reconnect_connection"] == 0


def test_unnamed_samples(runtime: Muninn) -> None:
    """Keep both packet samples in order when their labels are identical."""
    command = "show crypto ikev2 performance"
    raw = _capture(command)
    row = next(line for line in raw.splitlines() if line.startswith("NO NAME"))
    raw = raw.replace(row, row.replace("0", "7", 1), 1)
    packets = runtime.parse("iosxe", command, raw)["packet_stats_pps"]
    assert [sample["sample_size"] for sample in packets["operations"]["NO NAME"]] == [
        7,
        0,
    ]


@pytest.mark.parametrize(
    "command",
    [
        "show crypto ikev2 stats exchange",
        "show crypto session local 4.4.4.1 detail",
        "show crypto ikev2 sa remote 100.201.33.252 detail",
        "show crypto sockets",
        "show crypto call admission statistics",
        "show tunnel protection statistics",
        "show crypto ikev2 performance",
        "show crypto isakmp performance",
        "show crypto isakmp default policy",
        "show crypto isakmp sa active",
        "show crypto isakmp peer 1.1.1.2",
    ],
)
def test_terminal_output(runtime: Muninn, command: str) -> None:
    """Ignore terminal framing without dropping the last row."""
    raw = _capture(command)
    framed = f"edge-1#{command}\n{raw}\nedge-1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, framed) == runtime.parse(
        "iosxe", command, raw
    )


@pytest.mark.parametrize(
    ("command", "source", "label"),
    [
        (
            "show crypto ipsec sa detail",
            "show crypto ipsec sa peer 17.0.1.1 detail",
            "#pkts compressed:",
        ),
        (
            "show crypto session detail",
            "show crypto session local 4.4.4.1 detail",
            "Outbound:",
        ),
        (
            "show crypto ikev2 sa detail",
            "show crypto ikev2 sa local 4.4.4.1 detail",
            "Local window:",
        ),
        ("show crypto isakmp policy", "show crypto isakmp policy", "hash algorithm:"),
    ],
)
def test_released_parser_tolerance(
    runtime: Muninn, command: str, source: str, label: str
) -> None:
    """Previously ignored extension fields still parse on released commands."""
    raw = _capture(source)
    edited = raw.replace(label, "New field: value\n        " + label, 1)
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", command, raw
    )


def test_sparse_exchange(runtime: Muninn) -> None:
    """Keep RX counts aligned when TX responses and later sections are absent."""
    command = "show crypto ikev2 stats exchange"
    raw = _capture(command).replace("19343", "     ", 1).split("ERROR NOTIFY")[0]
    result = runtime.parse("iosxe", command, raw)
    assert "error_notify" not in result
    assert result["exchanges"]["IKE_SA_INIT"] == {
        "tx_req": 84,
        "rx_req": 20740,
        "rx_res": 83,
    }


def test_sparse_operation(runtime: Muninn) -> None:
    """Allow either a blank or a dash for the passed count."""
    command = "show crypto ikev2 stats ext-service"
    raw = _capture(command).replace("23986", "     ").replace("3990", "   -")
    aaa = runtime.parse("iosxe", command, raw)["services"]["AAA"]
    assert aaa["AUTHENTICATION USING EAP"] == aaa["START ACCOUNTING"] == {"failed": 0}


def test_blank_engine_time(runtime: Muninn) -> None:
    """A numeric suffix belongs to the operation when no time follows the count."""
    command = "show crypto eli statistic"
    raw = _capture(command).replace("6.5", "").replace("free: 1000", "free: N/A")
    raw = raw.replace("2        0.0", "         0.0")
    engine = runtime.parse("iosxe", command, raw)["engines"]["Software Crypto Engine"]
    assert engine["operations"]["Create DH phase 1"] == {"count": 4}
    assert engine["operations"]["Delete DH phase 1"] == {"time_ms": 0.0}
    assert "free" not in engine["flow_id_space"]


def test_partial_performance(runtime: Muninn) -> None:
    """Retain zero timings in a partial report."""
    command = "show crypto ikev2 performance"
    raw = (
        _capture(command)
        .replace("108221", "     -")
        .replace("1008", "")
        .split("Summary")[0]
    )
    result = runtime.parse("iosxe", command, raw)
    assert "summary" not in result
    assert result["packet_queue_stats_ms"]["0"] == {"avg": 0, "min": 0}


def test_wrapped_operation(runtime: Muninn) -> None:
    """Read a long operation whose counters wrap onto the next line."""
    command = "show crypto ikev2 performance"
    name = "IKE Established" * 3
    raw = _capture(command).replace("IKE Established", name + "\n", 1)
    assert runtime.parse("iosxe", command, raw)["ingress"][name]["max_tps"] == 0


def test_partial_admission(runtime: Muninn) -> None:
    """Omit unavailable limits and absent IPsec statistics."""
    command = "show crypto call admission statistics"
    raw = _capture(command).replace("1000", "--").split("Max IPSEC")[0]
    result = runtime.parse("iosxe", command, raw)
    assert "max_in_nego" not in result and "total_ipsec_sa_count" not in result
    assert result["max_ike_sas"] == 0


def test_partial_directions(runtime: Muninn) -> None:
    """Keep the remaining counters without adding unprinted directions."""
    command = "show tunnel protection statistics"
    raw = _capture(command).replace("Stop    : 0", "Stop    : -", 1).split("Rcvd:")[0]
    result = runtime.parse("iosxe", command, raw)
    assert result["message_statistics"] == {
        "sent": {"Listen Start": 1, "Socket Open": 0, "Socket Close": 0}
    }


def test_partial_associations(runtime: Muninn) -> None:
    """Keep an unfamiliar status in its column when the slot is blank."""
    command = "show crypto isakmp sa active"
    raw = _capture(command).replace("0 ACTIVE", "  PAUSED").replace("0 STDBY", "-")
    entries = runtime.parse("iosxe", command, raw)["ipv4_sa"]["5"]
    first, second = [dst["10.165.200.225"] for dst in entries.values()]
    assert "slot" not in first and first["status"] == "PAUSED"
    assert "slot" not in second and "status" not in second


def test_partial_socket(runtime: Muninn) -> None:
    """Preserve a wrapped interface and omit missing identity and client values."""
    command = "show crypto sockets"
    raw = _capture(command).replace("Tu1 Peers", "GigabitEthernet0/0/0.30\n    Peers")
    raw = raw.replace("connections 4", "connections -").replace("/0/47)", "/0/--)")
    raw = raw.replace("State: Open", "State: Idle").replace(
        "State: Active", "State: N/A"
    )
    result = runtime.parse("iosxe", command, raw)
    socket = result["interfaces"]["GigabitEthernet0/0/0.30"]
    assert "connections" not in result and "protocol" not in socket["local_ident"]
    assert socket["socket_state"] == "Idle" and "client_state" not in socket


def test_missing_port(runtime: Muninn) -> None:
    """Keep the phase one identity when the remote port is unavailable."""
    command = "show crypto isakmp peer 1.1.1.2"
    raw = _capture(command).replace("Port: 600", "Port: -")
    peers = runtime.parse("iosxe", command, raw)["peers"]["1.1.1.2"]
    assert peers["1.1.1.3"]["-"] == {"phase1_id": "1.1.1.2"}


def test_repeated_vrf_labels(runtime: Muninn) -> None:
    """Preserve every unnamed counter block in printed order."""
    command = "show crypto mib ipsec flowmib global"
    raw = _capture(command).replace("vrf Global", "vrf ???")
    vrfs = runtime.parse("iosxe", command, raw)["vrfs"]
    assert [row["previous_tunnels"] for row in vrfs["???"]] == [16, 38, 238]


@pytest.mark.parametrize("keyword", ["detail", "count"])
def test_status_filter_excludes_other_commands(runtime: Muninn, keyword: str) -> None:
    """The status argument cannot claim the detail or count commands."""
    raw = _capture("show crypto isakmp sa active")
    with pytest.raises((ParserNotFoundError, ParseError)):
        runtime.parse("iosxe", f"show crypto isakmp sa {keyword}", raw)
