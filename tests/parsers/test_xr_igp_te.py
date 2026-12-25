"""Check IOS-XR topology, traffic engineering, and partial peer replies."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "cisco_iosxr"


@pytest.mark.parametrize(
    ("directory", "value"),
    [
        ("show_isis_ipv4_topology", "PE-9001-1 10"),
        ("show_isis_spf-log_detail", "High Priority:"),
        ("show_ospfv3_topology_detail", "Local-id 64"),
        ("show_ospfv3_topology_prefixes", "34:34:1::/64"),
        ("show_ospfv3_vrf_all-inclusive_database_router", "Link Metric: 1"),
        ("show_ospfv3_vrf_all-inclusive_database_prefix", "Prefix Length: 64"),
        ("show_ospf_mpls_traffic-eng_link", "Priority 3"),
        ("show_pce_ipv4_peer_detail", "Keepalive messages:"),
        ("show_pce_ipv4_topology_summary", "Links:"),
        ("show_traffic-collector_external-interface", "Te0/1/0/3"),
        ("show_segment-routing_local-block_inconsistencies", "30009"),
    ],
)
def test_unreadable_row(runtime: Muninn, directory: str, value: str) -> None:
    """Report the bad row even if other entries are readable."""
    raw = next((_ROOT / directory).glob("001_*/input.txt")).read_text()
    assert value in raw
    command = directory.replace("_", " ")
    wrapped = (raw.rstrip() + "\nRP/0/RP0/CPU0:xr#").replace("\n", "\r\n")
    assert runtime.parse("iosxr", command, wrapped) == runtime.parse(
        "iosxr", command, raw
    )
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxr", command, raw.replace(value, "broken", 1))


def test_down_peer(runtime: Muninn) -> None:
    """A down peer can lack session parameters and statistics."""
    raw = (_ROOT / "show_pce_ipv4_peer_detail/003_idle/input.txt").read_text()
    raw = (
        raw.split("  PCEP session ID")[0]
        .replace("Idle", "Down")
        .replace("Stateless", "None")
    )
    assert runtime.parse("iosxr", "show pce ipv4 peer detail", raw) == {
        "192.168.0.3": {"state": "Down"}
    }


def test_duplicate_link(runtime: Muninn) -> None:
    """A repeat of the same neighbor and local ID cannot replace a link."""
    raw = (
        _ROOT / "show_ospfv3_topology_detail/001_point_to_point/input.txt"
    ).read_text()
    raw = raw.replace("Nbr 192.168.0.2 Local-id 66", "Nbr 192.168.0.2 Local-id 35", 1)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxr", "show ospfv3 topology detail", raw)


# Individual replies excerpted from the two multi-command Genie transcripts.
@pytest.mark.parametrize("policy", ["active", "backup"])
def test_mapping_policy(runtime: Muninn, policy: str) -> None:
    """Select either SRMS policy and preserve the printed count."""
    raw = f"""SRMS {policy} policy for Process ID 1
Prefix               SID Index    Range        Flags
10.4.1.100/32         100          20
10.4.1.150/32         150          10

Number of mapping entries: 2"""
    command = f"show ospf segment-routing prefix-sid-map {policy}-policy"
    result = runtime.parse("iosxr", command, raw)["processes"]["1"]
    assert result["policy"] == policy
    assert result["prefixes"]["10.4.1.100/32"] == {"sid_index": 100, "range": 20}
    assert result["mapping_count"] == 2
    blank = raw.replace("100          20", "             20           1").replace(
        "150          10", "150          --"
    )
    entries = runtime.parse("iosxr", command, blank)["processes"]["1"]["prefixes"]
    assert entries == {
        "10.4.1.100/32": {"range": 20, "flags": "1"},
        "10.4.1.150/32": {"sid_index": 150},
    }
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxr", command.replace(policy, "invalid"), raw)
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxr", command, raw.replace("150          10", "broken"))


def test_lsp_history(runtime: Muninn) -> None:
    """Distinct events can share a timestamp and labels can repeat."""
    raw = """PCE's tunnel database:
----------------------
PCC 192.168.0.1:

Tunnel Name: rtrA_t1
LSPs:
LSP[0]:
source 192.168.0.1, destination 192.168.0.4, tunnel ID 1, LSP ID 2
State: Admin up, Operation up
Setup type: Segment Routing
Binding SID: 24013
PCEP information:
    plsp-id 2, flags: D:1 S:0 R:0 A:1 O:1
Reported path:
    Metric type: TE, Accumulated Metric 42
    SID[0]: Adj, Label 24000, Address: local 10.10.10.1 remote 10.10.10.2
    SID[1]: Adj, Label 24000, Address: local 10.19.14.2 remote 10.19.14.4
Computed path:
    Metric type: TE, Accumulated Metric 42
    SID[0]: Adj, Label 24000, Address: local 10.10.10.1 remote 10.10.10.2
    SID[1]: Adj, Label 24000, Address: local 10.19.14.2 remote 10.19.14.4
Recorded path:
    None
Event history (latest first):
Time                      Event
June 13 2016 13:28:28     Report
    Symbolic-name: rtrA_t1, LSP-ID: 2,
    Source: 192.168.0.1 Destination: 192.168.0.4,
    D:1, R:0, A:1 O:1, Sig.BW: 0, Act.BW: 0
June 13 2016 13:28:28     Create
    Symbolic-name: rtrA_t1, PLSP-ID: 2,
    Peer: 192.168.0.1"""
    result = runtime.parse("iosxr", "show pce lsp detail", raw)
    lsp = result["192.168.0.1"]["rtrA_t1"]["0"]
    assert lsp["binding_sid"] == 24013
    assert lsp["flags"]["S"] == 0
    assert lsp["reported_path"] == lsp["computed_path"]
    assert set(lsp["reported_path"]["sids"]) == {"0", "1"}
    assert "recorded_path" not in lsp
    events = lsp["event_history"]
    assert events[0]["flags"]["O"] == 1
    assert events[1]["plsp_id"] == 2
    repeated = (
        raw.replace("     Create", "     Report")
        .replace("plsp-id 2", "plsp-id -")
        .replace("LSP ID 2", "LSP ID --")
        .replace("Metric 42", "Metric N/A")
    )
    lsp = runtime.parse("iosxr", "show pce lsp detail", repeated)["192.168.0.1"][
        "rtrA_t1"
    ]["0"]
    assert [e["event"] for e in lsp["event_history"]] == ["Report", "Report"]
    assert "plsp_id" not in lsp and "lsp_id" not in lsp
    assert "accumulated_metric" not in lsp["reported_path"]
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxr", "show pce lsp detail", raw.replace("SID[0]", "broken"))


@pytest.mark.parametrize("command", ["show isis topology", "show rsvp neighbors"])
def test_released_commands(runtime: Muninn, command: str) -> None:
    """Keep the released result and tolerance for extra lines."""
    raw = (_ROOT / command.replace(" ", "_") / "001_basic/input.txt").read_text()
    result = runtime.parse("iosxr", command, raw)
    assert runtime.parse("iosxr", command, raw + "\nextra line\n") == result
    if command == "show isis topology":
        assert result["total_path_count"] == 13
    else:
        with pytest.raises(ParserNotFoundError):
            runtime.parse("iosxr", "show rsvp neighbor", raw)


def test_isis_columns(runtime: Muninn) -> None:
    """Keep a wrapped system and a missing SNPA in the right level."""
    raw = (_ROOT / "show_isis_ipv4_topology/001_instances/input.txt").read_text()
    raw = raw.replace(
        "PE-9001-1 10", "long-system-name-01\n                -", 1
    ).replace("28c7.cebd.7c23", "")
    result = runtime.parse("iosxr", "show isis ipv4 topology", raw)
    systems = result["instances"]["10"]["IPv4 Unicast"]["2"]
    assert systems["long-system-name-01"] == {
        "paths": {"GigabitEthernet0/0/0/1.19": {"next_hop": "PE-9001-1"}}
    }


def test_collector_status(runtime: Muninn) -> None:
    """An absent status must not consume the next interface."""
    raw = (
        _ROOT / "show_traffic-collector_external-interface/001_enabled/input.txt"
    ).read_text()
    raw = raw.replace("Enabled", "", 1).replace(
        "Te0/1/0/4             Enabled",
        "HundredGigE0/1/0/4.1234\n                       Dormant",
    )
    interfaces = runtime.parse(
        "iosxr", "show traffic-collector external-interface", raw
    )["interfaces"]
    assert interfaces == {
        "TenGigabitEthernet0/1/0/3": {},
        "HundredGigabitEthernet0/1/0/4.1234": {"status": "Dormant"},
    }


def test_spf_columns(runtime: Muninn) -> None:
    """Missing first trigger and reachability values leave adjacent fields intact."""
    raw = (_ROOT / "show_isis_spf-log_detail/001_results/input.txt").read_text()
    raw = (
        raw.replace("12a5.00-00", "-")
        .replace("51ms", "N/A")
        .replace("0       -     0", "2             3")
    )
    event = runtime.parse("iosxr", "show isis spf-log detail", raw)["instances"]["isp"][
        "1"
    ]["IPv4 Unicast"]["Mon Aug 16 2004"]["19:25:35.140"]
    assert event["triggers"] == ["NEWLSP0"]
    assert "delay_since_first_trigger_ms" not in event
    assert event["results"]["prefix_routes"]["High Priority"] == {
        "reach": 2,
        "total": 3,
    }


def test_peer_placeholders(runtime: Muninn) -> None:
    """Session IDs and counters can be unavailable independently."""
    raw = (_ROOT / "show_pce_ipv4_peer_detail/003_idle/input.txt").read_text()
    raw = raw.replace("remote 0", "remote -").replace("rx 0 tx 0", "rx -- tx 9")
    peer = runtime.parse("iosxr", "show pce ipv4 peer detail", raw)["192.168.0.3"]
    assert "remote_session_id" not in peer and peer["local_session_id"] == 0
    assert peer["statistics"]["Keepalive"] == {"tx": 9}


def test_summary_breakdown(runtime: Muninn) -> None:
    """Read individual SID counts even when other counters are unavailable."""
    raw = (_ROOT / "show_pce_ipv4_topology_summary/002_updates/input.txt").read_text()
    raw = raw.replace("Regular:                     0", "").replace(
        "Protected:                   0", "Protected:                   --"
    )
    data = runtime.parse("iosxr", "show pce ipv4 topology summary", raw)
    assert data["prefix_sids"] == {"total": 0, "strict": 0}
    assert data["adjacency_sids"] == {"total": 0, "unprotected": 0, "epe": 0}


def test_te_pool(runtime: Muninn) -> None:
    """A missing bandwidth does not affect the next priority."""
    raw = (
        _ROOT / "show_ospf_mpls_traffic-eng_link/001_broadcast/input.txt"
    ).read_text()
    raw = (
        raw.replace("93750000  Priority", "N/A  Priority", 1)
        .replace("TE: 1", "TE: --")
        .replace("Extended Admin Group : 8", "")
        .replace("Affinity Bit : 0", "Affinity Bit : -")
        .replace("EAG[0]: 0", "EAG[0]: --")
    )
    link = runtime.parse("iosxr", "show ospf mpls traffic-eng link", raw)["processes"][
        "1"
    ]["areas"]["0"]["links"]["10.3.4.4"]["10.3.4.3"]
    pool = link["global_pool_unreserved_bytes_per_second"]
    assert "admin_metric_te" not in link and "extended_admin_group" not in link
    assert "affinity_bit" not in link and "0" not in link["eag"]
    assert "0" not in pool and pool["1"] == 93750000


@pytest.mark.parametrize(
    ("directory", "old", "new", "field"),
    [
        (
            "show_ospfv3_topology_detail",
            "Metric        : 10",
            "Metric        : -",
            "metric",
        ),
        (
            "show_ospfv3_topology_prefixes",
            "(3 prefix(es))",
            "(- prefix(es))",
            "prefix_count",
        ),
        (
            "show_ospfv3_vrf_all-inclusive_database_router",
            "Link Metric: 1",
            "Link Metric: --",
            "metric",
        ),
        (
            "show_ospfv3_vrf_all-inclusive_database_prefix",
            "Metric: 10",
            "Metric: N/A",
            "metric",
        ),
        (
            "show_segment-routing_local-block_inconsistencies",
            "30000/30009",
            "30000/-",
            "end",
        ),
    ],
)
def test_missing_numbers(
    runtime: Muninn, directory: str, old: str, new: str, field: str
) -> None:
    """Drop only the affected numeric field."""
    raw = next((_ROOT / directory).glob("001_*/input.txt")).read_text()
    command = directory.replace("_", " ")
    expected = runtime.parse("iosxr", command, raw)
    entry = expected
    while field not in entry:
        entry = next(value for value in entry.values() if isinstance(value, dict))
    del entry[field]
    assert runtime.parse("iosxr", command, raw.replace(old, new, 1)) == expected


def test_spf_duplicate_timing(runtime: Muninn) -> None:
    """The second timing format cannot replace an earlier SPT measurement."""
    raw = (_ROOT / "show_isis_spf-log_detail/002_timings/input.txt").read_text()
    duplicate = "SPT Calculation\nCPU Time: 0ms\nReal Time: 0ms\nNew LSP Arrivals:"
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(
            "iosxr",
            "show isis spf-log detail",
            raw.replace("New LSP Arrivals:", duplicate, 1),
        )
    partial = raw.replace("    Route Update:            0     0", "").replace(
        "RIB Batches:           0", "RIB Batches:           --", 1
    )
    event = runtime.parse("iosxr", "show isis spf-log detail", partial)["instances"][
        "Genie"
    ]["2"]["IPv4 Unicast"]["Sun Oct 20 2019"]["15:53:18.505"]
    assert "route_update" not in event and "rib_batches" not in event


def test_missing_reverse_link(runtime: Muninn) -> None:
    """Keep forward attributes when the reverse endpoint is absent."""
    raw = (
        _ROOT / "show_ospfv3_topology_detail/001_point_to_point/input.txt"
    ).read_text()
    raw = raw.replace(
        "Remote link   : Nbr 192.168.0.3 Local-id 35 Remote-id 64 P2P", ""
    )
    root = runtime.parse("iosxr", "show ospfv3 topology detail", raw)["processes"][
        "ospfv3-1"
    ]["default"]["areas"]["0"]["nodes"]["192.168.0.3"]
    link = root["links"]["192.168.0.4"]["64"]
    assert "remote_link" not in link and link["oper_flags"] == "0x00"
