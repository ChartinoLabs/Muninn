"""Boundary cases for IOS-XE security, flow, and policy reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str, case: str = "001") -> str:
    folder = (
        Path(__file__).parent / "iosxe" / command.replace(" ", "_").replace("/", "_")
    )
    return next(folder.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show access-lists", "003"),
        ("show ip access-lists acl1", "001"),
        ("show authentication sessions interface GigabitEthernet1/7/35", "001"),
        ("show cisp summary", "002"),
        ("show crypto ikev2 stats exchange", "002"),
        ("show crypto ipsec sa interface fiveGigabitEthernet3/0/15", "001"),
        ("show flow monitor A1 cache", "001"),
        ("show flow monitor monitor_vlan31 cache", "001"),
        ("show flow monitor m6in1 cache", "001"),
        ("show flow monitor mpls-bt cache", "001"),
        ("show mka sessions", "004"),
        ("show policy-map", "004"),
        ("show policy-map interface class VLAN51_QoS", "001"),
        ("show uac active-port", "003"),
        ("show uac active-vlan", "003"),
    ],
)
def test_unreadable_row(runtime: Muninn, command: str, case: str) -> None:
    """Identify malformed rows in each supported report."""
    raw = _capture(command, case).removesuffix("PE1# ")
    bad = "police broken row" if command == "show policy-map" else "broken row"
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, raw + "\n" + bad)


def test_duplicate_flow_key(runtime: Muninn) -> None:
    """Keep distinct TCP flags and reject an exact MPLS key collision."""
    command = "show flow monitor mpls-bt cache"
    raw = _capture(command).replace("0x10", "0x00")
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, raw)


def test_mka_probe_and_state(runtime: Muninn) -> None:
    """Read a zero probe count and an unfamiliar CA type."""
    raw = _capture("show mka sessions", "004").replace(
        "NO               -", "NO               0"
    )
    raw = raw.replace("Previously-Secured", "Idle")
    sessions = runtime.parse("iosxe", "show mka sessions", raw)["sessions"]
    session = sessions["FiftyGigabitEthernet1/0/5"]
    assert session["probe_count"] == 0
    assert session["ca_type"] == "Idle"


def test_ipsec_shared_layout(runtime: Muninn) -> None:
    """Read the same AH associations on both registrations."""
    raw = _capture("show crypto ipsec sa interface fiveGigabitEthernet3/0/15")
    command = "show crypto ipsec sa detail"
    assert runtime.parse("ios", command, raw) == runtime.parse("iosxe", command, raw)


def test_uac_state(runtime: Muninn) -> None:
    """Keep unfamiliar states and preserve the order of pair members."""
    command = "show uac active-vlan"
    raw = _capture(command, "003").replace("DONE", "WAITING")
    vlan = runtime.parse("iosxe", command, raw)["vlans"]["1"]
    assert vlan["state"] == "WAITING"
    assert vlan["ip_state"] == [11, 0]


def test_mixed_acl_names(runtime: Muninn) -> None:
    """An IP ACL and a MAC ACL have independent names and rules."""
    raw = _capture("show access-lists", "003").replace("mac_acl", "ipv4_acl")
    result = runtime.parse("iosxe", "show access-lists", raw)
    assert len(result["access_lists"]["ipv4_acl"]["entries"]) == 2
    assert len(result["mac_access_lists"]["ipv4_acl"]["entries"]) == 5


def test_fqdn_criteria(runtime: Muninn) -> None:
    """Keep dynamic hosts and ICMP messages in the corresponding match fields."""
    raw = _capture("show access-lists", "002").replace("host dynamic", "host  dynamic")
    lists = runtime.parse("iosxe", "show access-lists", raw)["access_lists"]
    entries = lists["FQDN_v6ACL_WEBAUTH_REDIRECT"]["entries"]
    assert entries["4"]["parsed"]["destination"]["value"] == "*.atoz.msn.com"
    assert entries["1920000"]["parsed"]["icmp_message"] == "nd-ns"


def test_cache_layout_selection(runtime: Muninn) -> None:
    """An optional field neither identifies nor excludes a whole record layout."""
    cmd = "show flow monitor monitor_vlan31 cache"
    raw = _capture(cmd).replace("DATALINK ETHERTYPE:                      0xFFFF", "")
    flows = runtime.parse("iosxe", cmd, raw)["mac_flows"]
    assert len(flows) == 10
    cmd = "show flow monitor fnf cache"
    raw = _capture(cmd)
    assert runtime.parse("iosxe", cmd, raw + "\nMPLS LABEL 1: 6001") == runtime.parse(
        "iosxe", cmd, raw
    )


@pytest.mark.parametrize(
    "port", ["GigabitEthernet1", "GigabitEthernet1/0/5\n" + " " * 16]
)
def test_mka_column_overflow(runtime: Muninn, port: str) -> None:
    """Keep a full or wrapped interface, a wide policy, and a wide CKN intact."""
    cmd = "show mka sessions"
    ckn = "9A40C0B6419FB1F7"
    raw = _capture(cmd, "004").replace("Fif1/0/5        ", port)
    raw = raw.replace("mka_128           ", "mka_policy_with_long_name ")
    raw = raw.replace("Sessions... 0", "Sessions... -").replace(ckn, ckn * 2)
    result = runtime.parse("iosxe", cmd, (raw + "\nSW1#").replace("\n", "\r\n"))
    assert "pending_sessions" not in result
    entry = result["sessions"][port.strip()]
    assert entry["policy_name"] == "mka_policy_with_long_name"
    assert entry["ckn"] == ckn * 2 and entry["ca_type"] == "Previously-Secured"


@pytest.mark.parametrize(
    ("command", "case", "label", "bad"),
    [
        ("show mka sessions", "004", "Probe Count", "broken row"),
        ("show mka sessions", "004", "Pending Sessions... 0", "Pending Sessions... 1"),
        ("show policy-map", "004", "Policy Map policy_4-6-3~6", "police rate broken"),
        ("show policy-map", "004", "Class class_4-6-3", "Class class_4-6-3"),
        ("show policy-map", "004", "police rate 100 pps", "police rate 50 pps"),
        (
            "show policy-map interface class VLAN51_QoS",
            "001",
            "0 packets, 0 bytes",
            "3 packets, 4 bytes",
        ),
        (
            "show policy-map interface class VLAN51_QoS",
            "001",
            "queue limit 64 packets",
            "queue limit 32 packets",
        ),
    ],
)
def test_invalid_section_row(
    runtime: Muninn, command: str, case: str, label: str, bad: str
) -> None:
    """Reject stray and duplicate rows inside the new layouts."""
    raw = _capture(command, case).replace(label, f"{label}\n{bad}", 1)
    with pytest.raises(ParseError, match=bad):
        runtime.parse("iosxe", command, raw)


def test_policy_placeholders(runtime: Muninn) -> None:
    """Missing configuration values do not erase zero bursts or inline actions."""
    cmd = "show policy-map pm_hier2_child_0_2"
    raw = _capture(cmd).replace("level 1", "level --").replace("5 2 ms", "5 - ms")
    raw = raw.replace("ratio 80", "ratio -").replace("cir 80%", "cir -%")
    classes = runtime.parse("iosxe", cmd, raw)["policy_maps"]["pm_hier2_child_0_2"][
        "classes"
    ]
    assert classes["cm_0"]["priority"] == {"enabled": True}
    police = classes["cm_0"]["police"]
    assert "bc_ms" not in police and police["be_ms"] == 0
    assert police["conform_actions"] == ["transmit"]
    assert "cir_percent" not in classes["cm_1"]["shape"]
    assert "remaining_ratio" not in classes["cm_1"].get("bandwidth", {})


def test_partial_class(runtime: Muninn) -> None:
    """Keep the queue and all reported counters even without queue depth."""
    cmd = "show policy-map interface class VLAN51_QoS"
    raw = _capture(cmd).replace("VLAN51_QoS (", "VLAN51_QoS\n    (")
    raw = raw.replace("(queue depth/total drops/no-buffer drops) 0/0/0", "")
    raw = raw.replace("0 packets, 0 bytes", "- packets, 4 bytes")
    raw = raw.replace("offered rate 0000", "offered rate -")
    port = runtime.parse("iosxe", cmd, raw)["interfaces"]["TenGigabitEthernet0/3/0.41"]
    entry = port["service_policies"]["VLAN51_QoS"]["classes"]["VLAN51_QoS"]
    assert entry["queueing"]["queue_limit_packets"] == 64
    assert "queue_depth" not in entry["queueing"]
    assert "offered_rate_bps" not in entry and entry["drop_rate_bps"] == 0
    assert entry["bytes"] == entry["police"]["exceeded_bytes"] == 4


def test_uac_adjacent_uid(runtime: Muninn) -> None:
    """The UID starts under its label on the comma-separated layout."""
    cmd = "show uac active-port"
    raw = _capture(cmd, "003").replace("Gi0/0       4101", "TenGigE1/0/14101")
    ports = runtime.parse("iosxe", cmd, raw)["interfaces"]
    assert ports["TenGigabitEthernet1/0/1"]["uid"] == "4101"


@pytest.mark.parametrize(
    ("cmd", "case", "flag"),
    [("show uac active-vlan", "003", "Yes"), ("show mka sessions", "004", "NO")],
)
def test_bad_flag(runtime: Muninn, cmd: str, case: str, flag: str) -> None:
    """Unexpected flag values are invalid in the new tables."""
    with pytest.raises(ParseError, match="Bad"):
        runtime.parse("iosxe", cmd, _capture(cmd, case).replace(flag, "Bad", 1))


def test_role_based_placeholder(runtime: Muninn) -> None:
    """An unreported hit count is not an ICMP message."""
    cmd = "show ip access-lists acl1"
    raw = _capture(cmd).replace("5 matches", "-- matches")
    acl = runtime.parse("iosxe", cmd, raw)["access_lists"]["acl1"]
    rule = acl["entries"]["10"]
    assert "matches" not in rule and rule["parsed"] == {"protocol": "icmp"}
    assert rule["line"] == "permit icmp"
