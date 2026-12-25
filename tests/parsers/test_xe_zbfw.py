"""Exercise IOS-XE inspection policy variants with modified captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "iosxe"
_PAIR = "show_policy-map_type_inspect_zone-pair"


def _capture(case: str) -> str:
    return (_ROOT / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "prefix"),
    [
        (f"{_PAIR}_in-out/001_protocols", "udp packets:"),
        (f"{_PAIR}_sessions/001_half_open", "Session ID 0x00000603"),
        ("show_policy-firewall_stats_global/001_aging", "UDP"),
        ("show_policy-firewall_stats_zone_zone1/001_threats", "10-min FW inspect"),
        ("show_policy-firewall_config/001_inspection", "logging flow"),
        ("show_parameter-map_type_inspect_param/001_timers", "dns-timeout"),
        ("show_parameter-map_type_inspect-global/001_vrf", "max_incomplete TCP"),
    ],
)
def test_invalid_rows(runtime: Muninn, case: str, prefix: str) -> None:
    """Reject duplicate keys and report any unreadable row inside a section."""
    output = _capture(case)
    command = case.split("/")[0].replace("_", " ")
    row = next(line for line in output.splitlines() if line.strip().startswith(prefix))
    for extra, error in [(row, "Duplicate"), ("bad row", "bad row")]:
        with pytest.raises(ParseError, match=error):
            runtime.parse("iosxe", command, output.replace(row, f"{row}\n{extra}", 1))


def test_session_state(runtime: Muninn) -> None:
    """Keep unfamiliar states and protocols when activity lines are absent."""
    output = _capture(f"{_PAIR}_sessions/001_half_open").split("Created")[0]
    output = output.replace("udp SIS_OPENING", "new-proto SIS_DOWN")
    result = runtime.parse(
        "iosxe", "show policy-map type inspect zone-pair sessions", output
    )
    entry = result["zone_pairs"]["in-out"]["classes"]["FOO"]
    session = entry["sessions"]["Half-open"]["0x00000603"]
    assert session["state"] == "SIS_DOWN"
    assert session["protocol"] == "new-proto"
    assert "created" not in session
    assert "initiator_bytes_sent" not in session


def test_optional_action(runtime: Muninn) -> None:
    """The bare command can list a class with no printed action."""
    output = _capture("show_policy-map_type_inspect_pmap/001_actions")
    output = output.replace(
        "Class class-no-action", "Class class-no-action\n    Class log"
    )
    output = output.replace("Drop log", "not set")
    result = runtime.parse("iosxe", "show policy-map type inspect", output)
    assert result["policy_maps"]["pmap"]["classes"]["class-default"] == {}
    assert result["policy_maps"]["pmap"]["classes"]["class-no-action"] == {}
    assert result["policy_maps"]["pmap"]["classes"]["log"] == {}
    with pytest.raises(ParseError, match="garbage"):
        runtime.parse("iosxe", "show policy-map type inspect", output + "\ngarbage")


def test_parameter_values(runtime: Muninn) -> None:
    """Keep numeric limits and omit placeholders without changing other limits."""
    output = _capture("show_parameter-map_type_inspect_global/001_limits")
    output = output.replace("TCP unlimited", "TCP 500", 1).replace(
        "UDP unlimited", "UDP -", 1
    )
    result = runtime.parse("iosxe", "show parameter-map type inspect global", output)
    settings = result["parameter_maps"]["global"]
    limits = settings["global_vrfs"]["VRF0"]["max_incomplete_by_protocol"]
    assert limits == {"TCP": 500, "ICMP": "unlimited"}
    assert settings["per_box"]["max_incomplete_by_protocol"]["UDP"] == "unlimited"


def test_intervals(runtime: Muninn) -> None:
    """The same threat can occur in separate reporting intervals."""
    output = _capture("show_policy-firewall_stats_zone_zone1/001_threats")
    row = output.splitlines()[-1].replace("10-min", "60-min")
    result = runtime.parse(
        "iosxe", "show policy-firewall stats zone zone1", output + row
    )
    threats = result["zones"]["zone1"]["threat_detection"]
    assert threats["10-min"]["FW policy"] == threats["60-min"]["FW policy"]


def test_sparse_protocol_counters(runtime: Muninn) -> None:
    """Keep tab-aligned exceedances separate from counts and aging events."""
    output = _capture("show_policy-firewall_stats_global/001_aging")
    output = output.replace("UDP\t12\t\t0", "UDP\t\t\t7").replace(
        "On, Event Count: 1", "Idle, Event Count: --"
    )
    stats = runtime.parse("iosxe", "show policy-firewall stats global", output)
    assert stats["half_open"]["UDP"] == {"exceed": 7}
    assert stats["total_session_aggressive_aging"] == {"state": "Idle"}


def test_vrf_totals(runtime: Muninn) -> None:
    """Read a wrapped VRF header and missing values in three counter rows."""
    output = _capture("show_policy-firewall_stats_vrf_green/001_sessions")
    output = output.replace(", Parameter-Map", ",\n Parameter-Map")
    output = output.replace("20, Exceed: 0", "N/A, Exceed: 3").replace(
        "TCP      20              0", "TCP      20"
    )
    output = output.replace("Exceed: 834", "Exceed: -")
    stats = runtime.parse("iosxe", "show policy-firewall stats vrf green", output)
    vrf = stats["vrfs"]["green"]
    assert vrf["total_sessions"] == {"exceed": 3}
    assert vrf["half_open"]["TCP"] == vrf["tcp_syn_flood_half_open"] == {"count": 20}


def test_sparse_threats(runtime: Muninn) -> None:
    """A blank middle column and an absent last column keep their positions."""
    rows = _capture("show_policy-firewall_stats_zone_zone1/001_threats").splitlines()
    rows[6] = rows[6][:24] + f"{1:<32}{3:<16}4"
    rows[7] = rows[7][:24] + f"{'-':<16}{2:<16}3"
    rows[8] = rows[8].replace("FW policy:", "long threat name:\n")
    stats = runtime.parse(
        "iosxe", "show policy-firewall stats zone zone1", "\n".join(rows)
    )
    threats = stats["zones"]["zone1"]["threat_detection"]["10-min"]
    assert threats["SYN attack"] == {"average_eps": 1, "threats": 3, "total_events": 4}
    assert threats["FW inspect"] == {"current_eps": 2, "threats": 3}
    assert threats["long threat name"]["total_events"] == 0


def test_class_counters(runtime: Muninn) -> None:
    """Keep each reported counter in its own class and switching path."""
    output = _capture(f"{_PAIR}/003_pop3").replace(
        "pop3_policy_pop3 (", "pop3_policy_pop3\n ("
    )
    output = output.replace("[0:52]", "[--:52]").replace("[0:0:0]", "[2:-:3]")
    output = output.replace("3 packets,", "- packets,").replace("0000 bps,", "N/A bps,")
    result = runtime.parse("iosxe", _PAIR.replace("_", " "), output)
    entry = result["zone_pairs"]["private-public-zp"]["classes"]["pop3_policy_pop3"]
    assert entry["packet_inspection"]["pop3"] == {"fast_switch": 52}
    assert entry["current_session_counts"] == {"established": 2, "terminating": 3}
    child = entry["child_classes"]["pop3_policy_pop3_l7"]
    assert "packets" not in child and child["bytes"] == 175
    assert "offered_rate_bps" not in child and child["drop_rate_bps"] == 0


def test_session_placeholders(runtime: Muninn) -> None:
    """Omit placeholders while preserving the other endpoint and byte count."""
    output = _capture(f"{_PAIR}_sessions/001_half_open")
    output = output.replace("inspect : in-out", "inspect : --")
    output = output.replace("5633", "--").replace("udp SIS_OPENING", "- N/A")
    output = output.replace("[0:0]", "[0:-]")
    result = runtime.parse(
        "iosxe", "show policy-map type inspect zone-pair sessions", output
    )
    entry = result["zone_pairs"]["in-out"]["classes"]["FOO"]
    assert "service_policy" not in result["zone_pairs"]["in-out"]
    session = entry["sessions"]["Half-open"]["0x00000603"]
    assert (
        not {"initiator_port", "protocol", "state", "responder_bytes_sent"}
        & session.keys()
    )
    assert session["responder_port"] == 12609 and session["initiator_bytes_sent"] == 0


def test_wrapped_identifiers(runtime: Muninn) -> None:
    """Allow wrapped class and zone-pair IDs and omit missing criteria."""
    output = _capture("show_class-map_type_inspect_FOO/001_named_acl")
    output = output.replace("(id 1)", "\n (id --)").replace("protocol icmp", "none")
    classes = runtime.parse("iosxe", "show class-map type inspect FOO", output)
    entry = classes["class_maps"]["FOO"]
    assert "id" not in entry and len(entry["matches"]) == 1
    output = _capture("show_zone-pair_security/001_unconfigured")
    output = output.replace("zp 1", "zp\n --").replace(
        "  Destination", "\n Destination"
    )
    pairs = runtime.parse("iosxe", "show zone-pair security", output)
    pair = pairs["zone_pairs"]["inter-vrf-zp"]
    assert "id" not in pair and pair["destination_zone"] == "vpn2-zone"


@pytest.mark.parametrize("member", ["", "--"])
def test_zone_members(runtime: Muninn, member: str) -> None:
    """An empty member list leaves the following zone and timers intact."""
    output = _capture("show_policy-firewall_config/001_inspection")
    output = output.replace("GigabitEthernet0/1/3", member).replace("80 sec,", "- sec,")
    output = output.replace("nested_cmap (", "nested_cmap\n (")
    config = runtime.parse("iosxe", "show policy-firewall config", output)
    pair = config["zone_pairs"]["in-out"]
    assert pair["source_zone"]["member_interfaces"] == []
    assert pair["destination_zone"]["member_interfaces"] == ["GigabitEthernet0/1/0"]
    params = config["parameter_maps"]["param"]
    assert (
        "tcp_idle_time_seconds" not in params
        and params["tcp_ageout_time_seconds"] == 80
    )


def test_parameter_placeholders(runtime: Muninn) -> None:
    """Omit absent settings, keep numeric states as text, and detect duplicates."""
    output = _capture("show_parameter-map_type_inspect_param/001_timers")
    output = output.replace("dns-timeout 5", "dns-timeout --").replace(
        "alert on", "alert 0"
    )
    command = "show parameter-map type inspect param"
    entry = runtime.parse("iosxe", command, output)["parameter_maps"]["param"]
    assert "dns_timeout" not in entry and entry["alert"] == "0"
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output + "\ndns-timeout 6")
    output = _capture("show_parameter-map_type_inspect-global/001_vrf")
    output = output.replace("vrf-default", "not set").replace(
        "timeout-rate 300", "timeout-rate -"
    )
    output = output.replace("TCP unlimited", "TCP not set")
    settings = runtime.parse("iosxe", "show parameter-map type inspect-global", output)
    assert (
        "vrfs" not in settings
        and "log_flow_export_template_timeout_rate" not in settings
    )
    assert "TCP" not in settings["max_incomplete_by_protocol"]


def test_missing_match(runtime: Muninn) -> None:
    """A missing criterion cannot supply a key for its counters."""
    output = _capture(f"{_PAIR}/002_match_counters").replace("protocol tcp", "none")
    with pytest.raises(ParseError, match="Match: none"):
        runtime.parse("iosxe", _PAIR.replace("_", " "), output)
