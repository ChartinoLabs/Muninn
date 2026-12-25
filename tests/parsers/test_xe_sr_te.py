"""Check IOS-XE segment routing and performance measurement edge cases."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("show segment-routing mpls gb", "16000"),
        ("show segment-routing mpls lb assigned-sids", "12345"),
        ("show segment-routing mpls connected-prefix-sid-map ipv4", "10.16.2.2/32"),
        ("show segment-routing traffic-eng policy all", "16063 [Prefix-SID"),
        ("show segment-routing traffic-eng policy all detail", "09-09 20:16:09.573"),
        ("show segment-routing traffic-eng topology ipv4", "Link[1]"),
        ("show performance-measurement summary private", "CP BURST TIMER"),
        ("show performance-measurement interfaces", "avg: 747"),
        ("show performance-measurement sr-policy detail private verbose", "499999"),
    ],
)
def test_bad_row(command: str, marker: str) -> None:
    """Malformed rows must be visible even between valid rows."""
    output = _capture(command)
    row = next(line for line in output.splitlines() if marker in line)
    with pytest.raises(ParseError, match="unreadable"):
        Muninn.parse("iosxe", command, output.replace(row, "unreadable", 1))


def test_duplicate_segment_list() -> None:
    """An explicit segment list cannot occur twice at one preference."""
    command = "show segment-routing traffic-eng policy all"
    output = _capture(command)
    row = next(line for line in output.splitlines() if "Explicit:" in line)
    with pytest.raises(ParseError, match="segment-list test1"):
        Muninn.parse("iosxe", command, output.replace(row, row + "\n" + row))


def test_partial_topology() -> None:
    """Preserve dotted ASNs and zero metrics around a placeholder."""
    command = "show segment-routing traffic-eng topology ipv4"
    output = _capture(command).replace("65109", "1.101")
    output = output.replace("IGP 1000, TE 1000", "IGP -, TE 0")
    output = output.replace("16073", "-").replace(
        "remote address 10.19.198.25", "remote address N/A"
    )
    node = Muninn.parse("iosxe", command, output)["nodes"]["1"]
    link = node["links"]["0"]
    assert (
        "remote_address" not in link
        and "label" not in node["prefix_sids"]["10.19.198.239"]
    )
    assert link["local_node"]["asn"] == "1.101"
    assert link["metric"] == {"te": 0, "delay": 1000}


def test_interface_down() -> None:
    """Interface queries expand short names and retain unfamiliar states."""
    command = "show performance-measurement interfaces"
    output = _capture(command).split("Interface Name: Serial")[1]
    output = "Interface Name: Se" + output.replace("Down", "Admin Down")
    output = output.replace(" (ifh: 0xA)", "\n (ifh: -)")
    entry = Muninn.parse("iosxe", command, output)
    serial = entry["interfaces"]["Serial2/0"]
    assert serial["state"] == "Admin Down"
    assert "ifh" not in serial
    assert "delay_sessions" not in serial


def test_policy_without_segment_lists() -> None:
    """Keep the reported segment list count when detail sections are absent."""
    command = "show performance-measurement sr-policy"
    output = _capture(command + " detail private verbose").split("Segment-List:")[0]
    result = Muninn.parse("iosxe", command, output)
    candidate = result["policies"]["Ethernet0/0"]["candidate_paths"]["100"]["CLI"]["0"]
    assert candidate["number_of_segment_lists"] == 1
    assert "segment_lists" not in candidate
    with pytest.raises(ParseError, match="SR Policy name: Ethernet0/0"):
        Muninn.parse(
            "iosxe", command, output + output[output.index("SR Policy name:") :]
        )


def test_no_piped_output() -> None:
    """Do not register pipe filters as options."""
    command = "show performance-measurement interfaces"
    with pytest.raises(ParserNotFoundError):
        Muninn.parse("iosxe", command + " | include State", _capture(command))


@pytest.mark.parametrize("block", ["gb", "lb"])
def test_label_block_blank_columns(block: str) -> None:
    """A missing default or state must not move its neighbor."""
    command = "show segment-routing mpls " + block
    output = _capture(command)
    result = Muninn.parse("iosxe", command, output.replace("Yes", ""))
    assert result["state"] == "ENABLED" and "default" not in result
    result = Muninn.parse("iosxe", command, output.replace("ENABLED", " " * 7))
    assert result["default"] == "Yes" and "state" not in result


def test_sparse_adjacency() -> None:
    """Handle blank columns and a long interface on a continuation line."""
    command = "show segment-routing mpls lb assigned-sids"
    output = _capture(command).replace("ISIS", "    ").replace("Ethernet1", "")
    entry = Muninn.parse("iosxe", command, output)["sids"]["12345"]
    assert entry == dict(
        state="R", topology_id=2, lan="N", pro="N", neighbor="192.168.0.1"
    )
    output += "\n    TenGigabitEthernet1/0/12\n"
    assert (
        Muninn.parse("iosxe", command, output)["sids"]["12345"]["interface"]
        == "TenGigabitEthernet1/0/12"
    )


def test_sparse_prefix_map() -> None:
    """Keep a flag in its column when SRGB is blank."""
    command = "show segment-routing mpls connected-prefix-sid-map ipv4"
    output = _capture(command).replace("1         Y", "1    E")
    maps = Muninn.parse("iosxe", command, output)["algorithms"]["ALGO_0"]
    prefix = maps["connected"]["10.4.1.1/32"]
    assert prefix["flags"] == "E" and "srgb" not in prefix
    assert (
        maps["protocol_advertisements"]["10.4.1.1/32"]["OSPF"]["8"]["10.4.1.1"]
        == prefix
    )


def test_candidate_owners_and_metric_types() -> None:
    """Preserve owners sharing a preference and both printed metric types."""
    command = "show segment-routing traffic-eng policy all"
    output = (
        _capture(command).replace("400:", "300 (PCE):").replace("300:", "300 (CLI):")
    )
    output = output.replace("Metric Type: IGP,", "Metric Type: TE,", 1)
    paths = Muninn.parse("iosxe", command, output)["policies"]["test1"][
        "candidate_paths"
    ]["300"]
    assert [path["owner"] for path in paths] == ["PCE", "CLI"]
    assert paths[1]["dynamic"]["metric_types"] == ["IGP", "TE"]
    with pytest.raises(ParseError, match="Preference 300"):
        Muninn.parse("iosxe", command, output.replace("(PCE)", "(CLI)"))


def test_partial_policy() -> None:
    """Keep a wrapped name and SID annotation without a label or uptime."""
    command = "show segment-routing traffic-eng policy all"
    name = "test1" * 10
    output = _capture(command).replace("test1 (Color:", name + "\n (Color:")
    output = output.replace("up for 09:38:18 (since 08-28 20:56:55.275)", "Idle")
    output = output.replace("16063 [Prefix-SID", "- [Prefix-SID")
    policy = Muninn.parse("iosxe", command, output)["policies"][name]
    assert policy["operational_state"] == "Idle" and "duration" not in policy
    path = policy["candidate_paths"]["300"][0]["dynamic"]
    assert path["segments"][0] == {"type": "Prefix-SID", "address": "10.169.196.241"}


def test_policy_history_columns() -> None:
    """A full client column leaves the event type and context intact."""
    command = "show segment-routing traffic-eng policy all detail"
    client = "A" * 24
    output = _capture(command).replace("CLI AGENT               ", client, 1)
    output = output.replace("65537", "-").replace("Name: maxsid\n", "Name: -\n")
    policy = Muninn.parse("iosxe", command, output)["policies"]["maxsid"]
    assert "forwarding_id" not in policy and policy["forwarding_handle"] == "0x1C"
    event = policy["event_history"][0]
    assert event["event_type"] == "Policy created" and event["client"] == client
    assert "value" not in event


def test_autoroute_placeholder() -> None:
    """A missing relative metric does not discard the mode."""
    command = "show segment-routing traffic-eng policy name r5-15-s detail"
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    output = (folder / "002_relative/input.txt").read_text().replace("-3\n", "N/A\n")
    output = output.replace("65756", "-").replace("0x83", "--")
    policy = Muninn.parse("iosxe", command, output)["policies"]["r5-15-s"]
    assert policy["attributes"]["autoroute"] == {
        "include": "all (Strict)",
        "mode": "relative",
    }
    assert "tunnel_id" not in policy and "interface_handle" not in policy


def test_runtime_columns() -> None:
    """Preserve a wrapped task, a full name column, and a missing counter."""
    command = "show performance-measurement summary private"
    name = "A" * 20
    output = (
        _capture(command)
        .replace("CP PROBE START      ", name)
        .replace("341861", " " * 6)
    )
    output = output.replace("CP BURST TIMER", "CP BURST TIMER\n")
    tasks = Muninn.parse("iosxe", command, output)["pm_runtime"]
    assert tasks[name] == {"last": 34000, "total": 44442000, "count": 130, "wrapped": 0}
    assert tasks["CP BURST TIMER"]["avg"] == 307949


def test_partial_session() -> None:
    """Allow missing delay, loss, scheduling, and liveness values."""
    command = "show performance-measurement interfaces"
    output = (
        _capture(command).replace("avg: 747", "avg: --").replace("50.331642", "N/A")
    )
    output = output.replace("398 seconds", "- seconds").replace("TX: 3", "TX: -")
    output = output.replace("2 more probes", "- more probes")
    interface = Muninn.parse("iosxe", command, output)["interfaces"]["Ethernet1/2"]
    session = interface["delay_sessions"]["3"]
    advertisement = session["last_advertisement"]
    assert (
        "seconds_ago" not in advertisement and "avg" not in advertisement["delays_usec"]
    )
    assert "check_in_probes" not in session["next_advertisement"]
    assert "tx" not in session["liveness_detection"]
    assert (
        "capped_at"
        not in interface["loss_sessions"]["4"]["last_advertisement"]["loss_percent"]
    )


def test_probe_samples() -> None:
    """Read sparse probe samples, including a missing last column."""
    command = "show performance-measurement interfaces"
    # Loss sample excerpt from golden_detail_private1_output.txt, lines 166-174.
    probe = """Current Probe:
      Started at 13:10:47 10-18 2021 (- seconds ago)
      Probe samples:
 Rx Timestamp              Last TX    TX         Last RX    RX         Col  Loss(0-100%)
 13:11:17 10-18 2021       55                    56         57         0
      Next probe scheduled at 13:11:46 10-18 2021 (in - seconds)
    """
    before, marker, after = _capture(command).rpartition("Liveness Detection:")
    output = before + probe + marker + after
    result = Muninn.parse("iosxe", command + " d p", output)
    assert result == Muninn.parse("iosxe", command + " detail private", output)
    current = result["interfaces"]["Ethernet1/2"]["loss_sessions"]["4"]["current_probe"]
    assert current["samples"][0] == {
        "rx_timestamp": "13:11:17 10-18 2021",
        "last_tx": 55,
        "last_rx": 56,
        "rx": 57,
        "col": 0,
    }
    assert "next_probe_in_seconds" not in current and "seconds_ago" not in current


def test_partial_atomic_path() -> None:
    """Missing label stacks, hops, and delay values leave other data intact."""
    command = "show performance-measurement sr-policy detail private verbose"
    output = _capture(command).replace("16230", "--").replace("499999", "N/A")
    output = output.replace("Hops                      : 1.1.1.7", "Hops: -")
    policy = Muninn.parse("iosxe", command, output)["policies"]["Ethernet0/0"]
    candidate = policy["candidate_paths"]["100"]["CLI"]["0"]
    path = candidate["segment_lists"]["SL7"]["atomic_paths"]["10"]
    assert "hops" not in path and "labels" not in path
    assert path["current_probe"]["samples"][1] == {"rx_timestamp": "10:53:17  21 2021"}


@pytest.mark.parametrize(
    "command",
    [
        "segment-routing mpls connected-prefix-sid-map ipv6",
        "performance-measurement interfaces name Se2/0",
        "performance-measurement interfaces private detail",
        "performance-measurement interfaces detail detail",
        "performance-measurement sr-policy name PM",
        "performance-measurement sr-policy detail",
    ],
)
def test_unproven_forms(command: str) -> None:
    """Only register captured command forms."""
    with pytest.raises(ParserNotFoundError):
        Muninn.parse(
            "iosxe",
            "show " + command,
            _capture("show performance-measurement interfaces"),
        )


@pytest.mark.parametrize("marker", ["UDP Port GAL OOB IPV4", "HW Support for IPv4 UDP"])
def test_duplicate_summary_placeholder(marker: str) -> None:
    """Even a placeholder occupies the printed key."""
    command = "show performance-measurement summary private"
    output = _capture(command)
    row = next(line for line in output.splitlines() if marker in line)
    duplicate = row.partition(":")[0] + ": -\n" + row
    with pytest.raises(ParseError, match=marker):
        Muninn.parse("iosxe", command, output.replace(row, duplicate))


def test_empty_candidate_and_segment_lists() -> None:
    """Distinguish zero counts from omitted detail sections."""
    command = "show performance-measurement sr-policy"
    output = _capture(command + " detail private verbose").split("Segment-List:")[0]
    empty = output.split("Candidate-Path:")[0].replace(
        "candidate-paths       : 1", "candidate-paths : 0"
    )
    assert (
        Muninn.parse("iosxe", command, empty)["policies"]["Ethernet0/0"][
            "candidate_paths"
        ]
        == {}
    )
    output = output.replace("segment-lists       : 1", "segment-lists : 0")
    policy = Muninn.parse("iosxe", command, output)["policies"]["Ethernet0/0"]
    assert policy["candidate_paths"]["100"]["CLI"]["0"]["segment_lists"] == {}


def test_bad_owner_row() -> None:
    """Identify the unexpected row even when it could be an owner name."""
    command = "show segment-routing traffic-eng policy name r5-15-s detail"
    output = _capture(command).replace(
        "Per owner configs:", "Per owner configs:\nunreadable"
    )
    with pytest.raises(ParseError, match="unreadable"):
        Muninn.parse("iosxe", command, output)
