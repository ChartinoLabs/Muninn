"""Exercise IOS-XR neighbor layouts and redundancy section boundaries."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

_ROOT = Path(__file__).parent / "cisco_iosxr"
_NODE = "0/RP0/CPU0"


def _capture(case: str) -> str:
    return (_ROOT / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "anchor", "extra"),
    [
        (
            "show_eigrp_ipv4_neighbors_detail/001_default",
            "BFD disabled",
            "Address family: IPv4\nBFD packets: 100",
        ),
        (
            "show_redundancy/007_nsr_reasons",
            "Not ready set",
            "Partner node priority: 2",
        ),
        (
            "show_redundancy_details/001_asr9k_standby",
            "Last switch-over",
            "Active node reload count: 5",
        ),
        ("show_redundancy_summary/001_basic", "0/RSP0/CPU0(P)", "Widget    count: 5"),
    ],
)
def test_unknown_line(runtime: Muninn, case: str, anchor: str, extra: str) -> None:
    """Unfamiliar fields leave the following row and its owner unchanged."""
    command = case.split("/")[0].replace("_", " ")
    raw = _capture(case)
    changed = raw.replace(anchor, f"{extra}\n{anchor}", 1)
    expected = runtime.parse("iosxr", command, raw)
    assert runtime.parse("iosxr", command, changed) == expected


def test_eigrp_layout_change(runtime: Muninn) -> None:
    """Use each heading's column order, including a nonzero legacy queue."""
    old = _capture("show_eigrp_neighbors/002_process")
    new = _capture("show_eigrp_ipv4_neighbors_detail/001_default")
    text = old.replace("0      11", "3      11") + "\n" + new
    vrfs = runtime.parse("iosxr", "show eigrp neighbors", text)["vrfs"]
    peer = vrfs["default"]["null"]["77"]["172.16.81.28"]["GigabitEthernet0/2/0/3"]
    assert "handle" not in peer
    assert (peer["queue_count"], peer["sequence"], peer["srtt_ms"], peer["rto"]) == (
        3,
        11,
        4,
        20,
    )
    link = vrfs["default"]["test"]["100"]["10.23.90.3"]["GigabitEthernet0/0/0/1.90"]
    assert link["handle"] == 1 and link["sequence"] == 23


@pytest.mark.parametrize(
    ("case", "old", "new"),
    [
        ("show_eigrp_neighbors/002_process", "172.16.80.28", "broken"),
        ("show_eigrp_neighbors/002_process", "Gi0/2/0/3", "-"),
        ("show_eigrp_neighbors/002_process", "0:02:02", ""),
        ("show_eigrp_neighbors/002_process", "Seq  SRTT", "SRTT Seq"),
        ("show_eigrp_ipv4_neighbors_detail/001_default", "0   10.12", "?   10.12"),
        ("show_eigrp_ipv4_neighbors_detail/001_default", "Retries: 0", "Retries: bad"),
        ("show_redundancy_summary/001_basic", "0/RSP1/CPU0(B)", "bad"),
        ("show_redundancy_summary/001_basic", "0/RSP1/CPU0(B)", "bad(B)"),
        ("show_redundancy_summary/001_basic", "NSR: Ready", "NSR:"),
        ("show_redundancy_summary/001_basic", "CPU0(P)", "CPU0(A)"),
    ],
)
def test_bad_neighbor_or_pair(runtime: Muninn, case: str, old: str, new: str) -> None:
    """Fail on unreadable rows, shifted headings, and repeated pair keys."""
    command = case.split("/")[0].replace("_", " ")
    with pytest.raises(ParseError):
        runtime.parse("iosxr", command, _capture(case).replace(old, new))


@pytest.mark.parametrize("command", ["show redundancy", "show redundancy details"])
@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("1149", "bad"),
        ("1149", "1148"),
        ("Not ready set Wed", "Not ready set ???"),
        ("state: 4", "state: bad"),
        ("reloaded Wed", "reloaded ???"),
        ("0 switch-overs", "? switch-overs"),
        ('reload " "', 'reload "unfinished'),
    ],
)
def test_bad_redundancy_line(runtime: Muninn, command: str, old: str, new: str) -> None:
    """Reject partial history and malformed jobs even after valid rows."""
    raw = _capture("show_redundancy/007_nsr_reasons")
    with pytest.raises(ParseError):
        runtime.parse("iosxr", command, raw.replace(old, new))


def test_redundancy_nodes(runtime: Muninn) -> None:
    """Keep job continuations, event timestamps, and ages with their owners."""
    raw = _capture("show_redundancy/007_nsr_reasons")
    raw = raw.replace("2 minutes ago", "1 minute ago\nAdditional information", 1)
    other = _capture("show_redundancy/006_missing_standby").replace("RP0", "RP2")
    other = other.replace(": 21 hours, 58 minutes ago", ":")
    nodes = runtime.parse("iosxr", "show redundancy", raw + other)["nodes"]
    with pytest.raises(ParseError, match="RP reloaded"):
        runtime.parse("iosxr", "show redundancy details", raw + other)
    details = runtime.parse(
        "iosxr", "show redundancy details", raw.split("Reload and")[0] + other
    )
    assert all("reload_and_boot_info" not in n for n in details["nodes"].values())
    assert "event_ages" not in details
    jobs = nodes[_NODE]["standby_not_nsr_ready"][_NODE]
    assert jobs["1148"]["not_ready_set_ago"] == "1 minute ago"
    assert jobs["1149"]["not_ready_set_ago"] == "2 minutes ago"
    history = nodes["0/RP2/CPU0"]["reload_and_boot_info"]
    assert history["events"]["RP reloaded"] == "Wed Apr 15 17:01:08 2026"
    assert "event_ages" not in history
    assert "reload_reasons" not in history


def test_nsr_not_configured(runtime: Muninn) -> None:
    """Keep NSR configuration text separate from readiness."""
    raw = _capture("show_redundancy/005_ready").replace(
        "is NSR-ready", "is NSR-not-configured"
    )
    node = runtime.parse("iosxr", "show redundancy", raw)["nodes"][_NODE]
    assert node["nsr_status"] == "NSR-not-configured"
    assert "nsr_ready" not in node


def test_missing_neighbor_scope(runtime: Muninn) -> None:
    """A missing neighbor can refer to just one VRF in a larger reply."""
    raw = _capture(
        "show_bgp_vrf_all_neighbors_advertised_routes/002_multi_vrf_with_empty"
    )
    reply = next(line for line in raw.splitlines() if line.startswith("%"))
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxr", "show bgp neighbors 10.244.28.102", reply)
    result = runtime.parse("iosxr", "show bgp vrf all neighbors advertised-routes", raw)
    assert result["vrfs"]["CITY_GER:7688"]["prefixes"] == {}
    assert len(result["vrfs"]["MARKET_INT_2:4776"]["prefixes"]) == 3


def test_sparse_neighbors(runtime: Muninn) -> None:
    """An empty sequence or RTO leaves adjacent columns in place."""
    raw = _capture("show_eigrp_neighbors/002_process")
    raw = raw.replace(
        "13       0:00:41  0      11   4     20", "--       0:00:41  3           4"
    )
    raw = raw.replace(
        "Gi0/6/0/0", "GigabitEthernet0/6/0/0.4000\n5 updates pending\n" + " " * 34
    )
    peers = runtime.parse("iosxr", "show eigrp neighbors", raw)["vrfs"]["default"][
        "null"
    ]["77"]
    assert peers["172.16.81.28"]["GigabitEthernet0/2/0/3"] == {
        "uptime": "0:00:41",
        "queue_count": 3,
        "srtt_ms": 4,
    }
    assert peers["172.16.80.28"]["GigabitEthernet0/6/0/0.4000"]["sequence"] == 10


def test_sparse_neighbor_detail(runtime: Muninn) -> None:
    """Keep numeric detail on an idle peer with several unavailable fields."""
    raw = _capture("show_eigrp_ipv4_neighbors_detail/001_default")
    raw = raw.replace("01:43:15", "Idle    ").replace("0  23", "0")
    raw = raw.replace("Retries: 0", "Retries: N/A").replace(
        "BFD disabled", "BFD waiting"
    )
    peer = runtime.parse("iosxr", "show eigrp ipv4 neighbors detail", raw)["vrfs"][
        "default"
    ]["test"]["100"]["10.23.90.3"]["GigabitEthernet0/0/0/1.90"]
    assert peer["uptime"] == "Idle" and peer["prefixes"] == 3
    assert peer["bfd"] == "waiting"
    assert not {"sequence", "retries"} & peer.keys()


def test_sparse_nsr_jobs(runtime: Muninn) -> None:
    """Read blank and wrapped job columns without shifting the explanation."""
    raw = _capture("show_redundancy/007_nsr_reasons")
    raw = raw.replace("pim Standby", "    Standby").replace(
        "pim6 Standby",
        "long_process_name\n" + " " * 34 + "Widget count: 5\n" + " " * 34 + "Standby",
    )
    raw = raw.replace("4 (I_READY)", "-").replace("0 switch-overs", "N/A switch-overs")
    raw = raw.replace("not NSR-ready\n", "not NSR-synchronized\n", 1)
    node = runtime.parse("iosxr", "show redundancy", raw)["nodes"][_NODE]
    assert "active_rmf_state" not in node
    assert "switchover_count" not in node["reload_and_boot_info"]
    assert node["nsr_status"] == "not NSR-synchronized"
    jobs = node["standby_not_nsr_ready"][_NODE]
    assert "name" not in jobs["1148"]
    assert jobs["1149"]["name"] == "long_process_name"
    assert (
        jobs["1148"]["reason"]
        == jobs["1149"]["reason"]
        == "Standby partner proc not connected to Active"
    )


def test_summary_status(runtime: Muninn) -> None:
    """Each pair can omit readiness independently."""
    raw = _capture("show_redundancy_summary/001_basic")
    raw = raw.replace(" (Node Ready, NSR: Ready)", "").replace(
        "NSR: Ready", "NSR: Unknown"
    )
    pairs = runtime.parse("iosxr", "show redundancy summary", raw)["pairs"]
    assert "ready_status" not in pairs["node"]
    assert pairs["proc_group"]["nsr_status"] == "Unknown"
    assert pairs["proc_group"]["ready_status"] == "Proc Group Ready"


def test_prompted_missing_neighbor(runtime: Muninn) -> None:
    """Recognize a whole negative reply in a terminal transcript."""
    command = "show bgp ipv4 unicast neighbors 10.156.17.25 advertised-count"
    raw = _capture(command.replace(" ", "_") + "/001_count")
    reply = raw.replace("No of prefixes Advertised: 4567", "% Neighbor not found")
    transcript = f"RP/0/RP0/CPU0:XR# {command}\n{reply}RP/0/RP0/CPU0:XR#"
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxr", command, transcript.replace("\n", "\r\n"))
