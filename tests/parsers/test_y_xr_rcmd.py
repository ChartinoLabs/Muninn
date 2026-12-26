"""Check IOS-XR command variants and malformed rows using capture edits."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "cisco_iosxr"


_PEER = "show bgp instance default all all neighbors 10.4.1.1 detail"


def _capture(command: str) -> str:
    folder = _ROOT / command.replace(" ", "_").replace("/", "_").replace(
        "advertised-routes", "advertised_routes"
    )
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("show rcmd node", "0/RSP1/CPU0"),
        ("show rcmd memory", "rcmd_server"),
        ("show rcmd server", "Threshold"),
        ("show rcmd process", "Inst-Id"),
        ("show rcmd interface event", "LDPNoSync"),
        ("show rcmd ldp event session", "Adjacency"),
        ("show rcmd ldp event remote-lfa", "2 / 0 / 2"),
        ("show rcmd isis isis1 event spf", "FULL"),
        ("show rcmd isis isis1 event prefix", "Modify"),
        ("show rcmd isis isis1 event ip-frr", "77.77%"),
        ("show rcmd isis isis1 event statistics prefix", "1/2/0"),
        ("show rcmd isis isis1 event spf 14 detail", "100.0.146.0/24"),
        ("show rcmd isis isis1 event prefix 4.4.4.4/32 detail", "NextHop:"),
        ("show mld summary internal", "GigabitEthernet"),
        ("show mfib platform evpn bucket location 0/0/CPU0", "NDF"),
        (_PEER, "Last read"),
        ("traceroute", "MPLS:"),
    ],
)
def test_bad_row(runtime: Muninn, command: str, marker: str) -> None:
    """An unreadable row must identify the damaged line."""
    raw = _capture(command)
    row = next(line for line in raw.splitlines() if marker in line)
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxr", command, raw.replace(row, "broken", 1))


def test_session_state(runtime: Muninn) -> None:
    """Keep an unfamiliar state and reject repeated event IDs."""
    command = "show rcmd ldp event session"
    raw = _capture(command).replace("   Up", "   Down")
    events = runtime.parse("iosxr", command, raw)["events"]
    assert events["3"]["state"] == "Down"
    assert "interface" not in events["3"]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxr", command, raw.replace("     2      |", "     1      |"))


def test_short_peer(runtime: Muninn) -> None:
    """A peer may have no timer, family, or connection details."""
    raw = _capture(_PEER)
    short = raw.partition("NSR State:")[0].replace("Established, up for 1w1d", "Idle")
    short = short.replace("Remote AS 65000", "Remote AS 1.101")
    for family in ("", " ipv4 unicast"):
        command = f"show bgp instance core vrf blue{family} neighbors detail"
        peer = runtime.parse("iosxr", command, short)["10.4.1.1"]
        assert peer["state"] == "Idle"
        assert peer["remote_as"] == "1.101"
        assert "up_time" not in peer
        assert "address_families" not in peer


def test_filters(runtime: Muninn) -> None:
    """Command filters do not imply additional fields in the reply."""
    for base, filtered in (
        ("show mld summary internal", "show mld vrf blue summary internal"),
        (_PEER, "show bgp instance default all all neighbors detail"),
        ("show rcmd isis isis1 event spf", "show rcmd isis isis1 event spf 5"),
        (
            "show rcmd isis isis1 event prefix",
            "show rcmd isis isis1 event prefix 4.4.4.4/32",
        ),
        (
            "show rcmd isis isis1 event prefix 4.4.4.4/32 detail",
            "show rcmd isis isis1 event prefix 4.4.4.4/32 last 3 detail",
        ),
    ):
        raw = _capture(base)
        assert runtime.parse("iosxr", filtered, raw) == runtime.parse(
            "iosxr", base, raw
        )


def test_node_status(runtime: Muninn) -> None:
    """Keep state words and omit missing status components."""
    raw = _capture("show rcmd node").replace("No/6/0/0/1", "No/Ready/0/-/1")
    node = runtime.parse("iosxr", "show rcmd node", raw)["nodes"]["0/RSP0/CPU0"]
    assert node["software_state"] == "Ready"
    assert "diag_mode" not in node
    assert node["redundancy_state"] == 1


@pytest.mark.parametrize(
    ("alias", "released"),
    [
        ("show ip bgp summary", "show bgp summary"),
        ("show eigrp neighbors", "show eigrp ipv4 neighbors"),
        ("show rsvp neighbor", "show rsvp neighbors"),
        ("show pim neighbor", "show pim ipv4 neighbor"),
        (
            "show bgp vrf all neighbors advertised-routes",
            "show bgp vrf all neighbors 10.244.28.102 advertised-routes",
        ),
    ],
)
def test_alias_footer(runtime: Muninn, alias: str, released: str) -> None:
    """Extra lines accepted by released parsers remain harmless on both forms."""
    raw = _capture(alias)
    logged = raw.rstrip() + "\n  End of display\nRP/0/RP0/CPU0:r1#\n"
    expected = runtime.parse("iosxr", released, raw)
    for command in (alias, released):
        assert runtime.parse("iosxr", command, logged) == expected


def test_ping_summary(runtime: Muninn) -> None:
    """Unmodeled header text must not hide the success line."""
    raw = _capture("ping").replace(
        "!!!!!", "Packet sent with source address 10.0.0.1\n!!!!!"
    )
    assert runtime.parse("iosxr", "ping", raw)["echo_count"] == 5
    raw = raw.replace("Sending 5,", "Sending 5, extended")
    for command in ("ping", "ping 10.191.129.114"):
        result = runtime.parse("iosxr", command, raw.rstrip() + "\n")
        assert result["packets_received"] == 5
        assert "destination" not in result
    assert runtime.parse("iosxr", "ping", raw.rstrip() + " (summary)") == result


def test_summary_alias(runtime: Muninn) -> None:
    """Omit unset policies, keep unfamiliar state text and dotted AS numbers."""
    raw = _capture("show ip bgp summary").replace(
        "BGP main",
        "BGP table nexthop route policy: not set\nDampening enabled\nBGP main",
    )
    raw = raw.replace("64924", "1.101").replace("Idle", "Starting")
    table = runtime.parse("iosxr", "show bgp ipv4 unicast summary", raw)[
        "address_families"
    ]["IPv4 Unicast"]
    assert "nexthop_route_policy" not in table and table["dampening"] == "enabled"
    peer = table["neighbors"]["10.10.17.161"]
    assert peer["remote_as"] == "1.101" and peer["state_pfxrcd"] == "Starting"


def test_partial_totals(runtime: Muninn) -> None:
    """A missing prefix count does not hide the path count."""
    cmd = "show bgp vrf all neighbors advertised-routes"
    raw = _capture(cmd).replace("Processed 57", "Processed -")
    vrf = runtime.parse("iosxr", cmd, raw)["vrfs"]["VRF_NAME:9196"]
    assert "total_prefixes" not in vrf and vrf["total_paths"] == 57


def test_peer_fields(runtime: Muninn) -> None:
    """Last read and update group can appear without their trailing fields."""
    raw = _capture(_PEER).replace("00:00:37, Last read before reset 1w1d", "never")
    raw = raw.replace("  No Refresh request being processed", "")
    peer = runtime.parse("iosxr", _PEER, raw)["10.4.1.1"]
    assert peer["last_read"] == "never" and "last_read_before_reset" not in peer
    assert "refresh_status" not in peer["address_families"]["IPv4 Unicast"]
    for marker in (
        "Send Multicast Attributes",
        "An EoR was received during read-only mode",
        "Remote AS",
    ):
        line = next(line for line in raw.splitlines() if marker in line)
        duplicate = line.replace("internal link", "- link") + "\n" + line
        with pytest.raises(ParseError, match="Duplicate"):
            runtime.parse("iosxr", _PEER, raw.replace(line, duplicate))


def test_missing_columns(runtime: Muninn) -> None:
    """An empty timer or flag keeps the other values in their own columns."""
    cmd = "show mld summary internal"
    raw = _capture(cmd).replace("00:29:26", " " * 8).replace("1d06h", "")
    raw = raw.replace(
        "GigabitEthernet0/0/0/0          ",
        "HundredGigabitEthernet0/0/0/0.1234\n" + " " * 32,
    )
    groups = runtime.parse("iosxr", cmd, raw)["interfaces"][
        "HundredGigabitEthernet0/0/0/0.1234"
    ]
    assert groups["last_report"] == "00:04:16"
    assert not {"last_query", "igmp_r_uptime"}.intersection(groups)
    name = "HundredGigabitEthernet0/0/0/0.12"
    raw = _capture(cmd).replace("GigabitEthernet0/0/0/0          ", name)
    assert runtime.parse("iosxr", cmd, raw)["interfaces"][name]["groups"] == 13
    cmd = "show mfib platform evpn bucket location 0/0/CPU0"
    raw = (
        _capture(cmd).replace("DF     F", "       F", 1).replace("NDF     F", "Idle", 1)
    )
    raw = raw.replace("Bundle-Ether1        ", "Bundle-Ether123456789")
    buckets = runtime.parse("iosxr", cmd, raw)["interfaces"]["Bundle-Ether123456789"][
        "buckets"
    ]
    assert buckets["0"] == {"stale": "F"} and buckets["1"] == {"state": "Idle"}


def test_traceroute_prompts(runtime: Muninn) -> None:
    """Preserve missed probes even with an operator note and a trailing prompt."""
    raw = _capture("traceroute").replace("#traceroute", "# traceroute")
    with pytest.raises(ParseError, match="bad"):
        runtime.parse("iosxr", "traceroute", raw.replace("10.9.1.3", "bad"))
    raw = raw.replace("10.9.1.3 9 msec  *  8 msec", "* * *")
    raw = (raw + "\nRP/0/RP0/CPU0:r1#\n").replace("\n", "\r\n")
    assert runtime.parse("iosxr", "traceroute", raw)["hops"]["2"] == {
        "rtt_ms": ["*"] * 3
    }


@pytest.mark.parametrize(
    "suffix",
    [
        "spf",
        "spf 14 detail",
        "prefix",
        "prefix 4.4.4.4/32 detail",
        "statistics prefix",
        "ip-frr",
    ],
)
def test_instance_scope(runtime: Muninn, suffix: str) -> None:
    """An ID may repeat across printed instances."""
    cmd = "show rcmd isis isis1 event " + suffix
    raw = _capture(cmd)
    section = raw[raw.rindex("\n", 0, raw.index("isis1")) :]
    instances = runtime.parse("iosxr", cmd, raw + section.replace("isis1", "blue"))[
        "instances"
    ]
    assert instances["isis1"] == instances["blue"]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxr", cmd, raw + section)


@pytest.mark.parametrize(
    ("command", "before", "after", "path", "missing"),
    [
        ("node", "Enbl/Yes", "Enbl/N/A", "nodes 0/RSP0/CPU0", "operational_state"),
        (
            "server",
            "Critical         10",
            "Critical          -",
            "protocols ISIS Critical",
            "threshold",
        ),
        (
            "process",
            "4/3/1/0",
            "4/N/A/1/0",
            "processes isis1 instances default:default:0 instance_ids 213120182 spf",
            "rc",
        ),
        ("interface event", "0.0.0.0", "", "events 1", "address"),
        ("ldp event session", "   Up   ", "", "events 1", "state"),
        ("ldp event session", "N/A", "", "events 3", "interface"),
        (
            "ldp event remote-lfa",
            "2 / 0 / 2",
            "2 / - / 2",
            "events 2",
            "converged_nodes",
        ),
        (
            "isis isis1 event statistics prefix",
            "1/2/0",
            "1/N/A/0",
            "instances isis1 4.4.4.4/32",
            "modify",
        ),
        (
            "isis isis1 event ip-frr",
            "9 (77.77%)",
            "9 (-)",
            "instances isis1 2 total",
            "coverage_percent",
        ),
        (
            "isis isis1 event prefix 4.4.4.4/32 detail",
            "Metric: 40",
            "Metric: --",
            "instances isis1 1",
            "metric",
        ),
        (
            "isis isis1 event spf 14 detail",
            "Duration: 20",
            "Duration: -",
            "instances isis1 14",
            "duration_ms",
        ),
    ],
)
def test_missing_value(
    runtime: Muninn, command: str, before: str, after: str, path: str, missing: str
) -> None:
    """Remove only the unreported value."""
    cmd = "show rcmd " + command
    raw = _capture(cmd)
    expected = runtime.parse("iosxr", cmd, raw)
    entry = expected
    for key in path.split():
        entry = entry[key]
    entry.pop(missing, None)
    assert runtime.parse("iosxr", cmd, raw.replace(before, after, 1)) == expected


def test_optional_sections(runtime: Muninn) -> None:
    """Omitting one section leaves the following sections intact."""
    cmd = "show rcmd memory"
    raw = _capture(cmd).partition("RCMD String")[0]
    assert set(runtime.parse("iosxr", cmd, raw)) == {"structures", "edm"}
    cmd = "show rcmd isis isis1 event spf 14 detail"
    raw = "\n".join(
        line
        for line in _capture(cmd).splitlines()
        if "IP Route Program Time" not in line
        and not line.startswith("            FRR Coverage:")
    )
    summary = runtime.parse("iosxr", cmd, raw)["instances"]["isis1"]["14"]["summary"][
        "Low"
    ]
    assert "frr_coverage" not in summary
    assert set(summary["program_times"]) == {"mpls_label"}
