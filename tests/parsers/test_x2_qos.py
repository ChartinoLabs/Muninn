"""Boundary cases for IOS-XE policy, steering, and queue reports."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError


def _capture(command: str, case: str = "001") -> str:
    folder = (
        Path(__file__).parent / "iosxe" / command.replace(" ", "_").replace("/", "_")
    )
    return next(folder.glob(f"{case}_*/input.txt")).read_text()


_CLASS = (
    "show policy-map AutoQos-4.0-Output-Policy class AutoQos-4.0-Output-Priority-Queue"
)
_QUEUE = "show policy-map type queueing interface FiftyGigE6/0/11 output"
_ACCESS = "show policy-map type access-control interface GigabitEthernet0/0/0 input"
_STEER = "show group-policy traffic-steering "


@pytest.mark.parametrize(
    "command",
    [
        _STEER + "permissions",
        _STEER + "counters",
        _STEER + "policy sgt",
        _STEER + "entries",
        _QUEUE,
        _QUEUE + " class tc7",
        _ACCESS,
        _CLASS,
        "show policy-map type access-control parent parent",
        "show parameter-map type inspect-zone test-zone",
        "show parameter-map type inspect-vrf test_vrf",
        "show time-range GO",
        "show policy-map type queueing RED",
        "show policy-map type inspect zone-pair session",
        "show policy-map target service-group 1",
        "show policy-firewall stats vrf global",
        "show policy-firewall config zone-pair in-out",
        "show policy-map control-plane all",
        "show wrr-queue bandwidth",
        "show wrr-queue cos-map",
    ],
)
def test_command_boundaries(runtime: Muninn, command: str) -> None:
    """Ignore terminal framing, but report any unreadable row."""
    raw = _capture(command)
    body = raw.partition("\n")[2] if raw.startswith("show ") else raw
    framed = f"sw# {command}\n{body}\nsw#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, framed) == runtime.parse(
        "iosxe", command, raw
    )
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, raw + "\n  broken row")


def test_original_parsers(runtime: Muninn) -> None:
    """Older commands still tolerate unrecognized lines and repeated group data."""
    for cmd in ("show ip access-list inbound", "show object-group name v6-net1"):
        raw = _capture(cmd)
        other = cmd.replace("access-list", "access-lists").split(" name ")[0]
        assert runtime.parse(
            "iosxe", other, raw + "\n  unrecognized row"
        ) == runtime.parse("iosxe", cmd, raw)
    service = _capture("show object-group name v6-serv1")
    assert runtime.parse("iosxe", "show object-group", service * 2) == runtime.parse(
        "iosxe", "show object-group", service
    )
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", "show object-group name v6-serv1|count", service)


def test_sgt_pair_identity(runtime: Muninn) -> None:
    """Keep multiple destinations but reject a repeated SGT pair."""
    cmd = "show group-policy traffic-steering counters"
    raw = _capture(cmd).replace("3053", "2057")
    assert runtime.parse("iosxe", cmd, raw)["groups"]["2057"] == {
        "3003": {"hw_redirect": 0},
        "4003": {"hw_redirect": 0},
    }
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", cmd, raw.replace("4003", "3003"))


def test_failed_peer(runtime: Muninn) -> None:
    """Keep unfamiliar states without filling in absent timers."""
    cmd = "show group-policy traffic-steering entries"
    raw = _capture(cmd).replace("FAILURE", "DOWN")
    peer = runtime.parse("iosxe", cmd, raw)["entries"]["65521"]
    assert peer["state"] == "DOWN"
    assert "status" not in peer
    assert "sgt_policy_refresh_time" not in peer


def test_inspection_zones(runtime: Muninn) -> None:
    """The unfiltered form can report multiple zones with partial settings."""
    cmd = "show parameter-map type inspect-zone"
    raw = _capture(f"{cmd} test-zone")
    other = raw.replace("test-zone", "outside").replace("10000", "N/A")
    zones = runtime.parse("iosxe", cmd, raw + "\n" + other)["zones"]
    assert zones["test-zone"]["max_destination"] == 10000
    assert "max_destination" not in zones["outside"]


def test_bandwidth(runtime: Muninn) -> None:
    """Only the complete disabled reply indicates missing bandwidth data."""
    cmd = "show wrr-queue bandwidth"
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", cmd, "\nwrr-queue bandwidth is disabled\n\n")
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", cmd, f"sw#{cmd}\nwrr-queue bandwidth is disabled\nsw#")
    raw = _capture(cmd).replace("12", "  ").replace("33", "")
    assert runtime.parse("iosxe", cmd, raw)["bandwidth"] == {
        "1": 1,
        "2": 2,
        "3": 3,
        "4": 6,
        "6": 17,
        "7": 25,
    }


def test_missing_rate(runtime: Muninn) -> None:
    """An absent offered rate leaves the interval and zero drop rate intact."""
    cmd = "show policy-map control-plane all"
    raw = _capture(cmd).replace("91000 bps", "N/A bps")
    entry = runtime.parse("iosxe", cmd, raw)["policy_maps"]["copp"]["output"][
        "classes"
    ]["copp"]
    assert "offered_rate_bps" not in entry
    assert entry["interval_minutes"] == 5
    assert entry["drop_rate_bps"] == 0


def test_sparse_steering(runtime: Muninn) -> None:
    """Both SGTs survive a missing final value."""
    for suffix, value in [("permissions", "Contract1-01"), ("counters", "0")]:
        cmd = _STEER + suffix
        raw = _capture(cmd).replace(" " + value + " ", " -- ", 1)
        assert runtime.parse("iosxe", cmd, raw)["groups"]["2057"]["3003"] == {}
        for tag in ("2057", "3003"):
            with pytest.raises(ParseError, match="SGT"):
                runtime.parse("iosxe", cmd, _capture(cmd).replace(tag, "    "))


def test_partial_policy(runtime: Muninn) -> None:
    """Preserve ACEs when a contract omits a counter."""
    cmd = _STEER + "policy sgt"
    raw = _capture(cmd).replace("steer_type = 80", "steer_type = new")
    raw = raw.replace("refcnt = 1", "refcnt = --").replace("16000", "-")
    policy = runtime.parse("iosxe", cmd, raw)["policies"]["3053-01"]
    contract = policy["source_list"]["3053-01"]["4003-01"]
    assert "refcnt" not in contract and contract["steer_type"] == "new"
    assert "destination_port" not in contract["aces"]["1"]


def test_partial_peer(runtime: Muninn) -> None:
    """Keep flags without a mask and policy details without a pointer."""
    cmd = _STEER + "entries"
    raw = _capture(cmd).replace("0x00001401", "--").replace("0x7F3ADDAFEA08", "-")
    raw = "\n".join(row for row in raw.splitlines() if "Unknown-2057" not in row)
    peer = runtime.parse("iosxe", cmd, raw)["entries"]["2057-01"]
    assert "peer_name" not in peer and "mask" not in peer["requested_elements"]
    assert peer["requested_elements"]["flags"][0] == "POLICY_RBACL_ACE"
    assert peer["installed_peer_policy"] == {"policy_flag": "0x00400001"}


def test_vrf_limits(runtime: Muninn) -> None:
    """Isolate repeated VRF limits and reject duplicate protocol rows."""
    cmd = "show parameter-map type inspect-vrf test_vrf"
    raw = _capture(cmd).replace("refcount = 1", "refcount = --")
    raw = raw.replace("1000", "not set").replace("TCP unlimited", "TCP not set")
    vrfs = runtime.parse("iosxe", cmd, raw + raw.replace("test_vrf", "blue"))["vrfs"]
    assert set(vrfs) == {"test_vrf", "blue"}
    assert not {"refcount", "max_incomplete"} & vrfs["blue"].keys()
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", cmd, raw + "\nmax_incomplete TCP 30")


def test_firewall_placeholders(runtime: Muninn) -> None:
    """Keep the exceed column and explicitly empty member lists."""
    cmd = "show policy-firewall stats vrf global"
    raw = _capture(cmd).replace("500\t\t232667", "\t\t232667")
    raw = raw.replace("On, Event Count: 1", "Idle, Event Count: --")
    stats = runtime.parse("iosxe", cmd, raw)["vrfs"]["Global"]
    assert stats["half_open"]["All"] == {"exceed": 232667}
    assert stats["half_open_aggressive_aging"] == {"state": "Idle"}
    cmd = "show policy-firewall config zone-pair in-out"
    raw = _capture(cmd).replace("GigabitEthernet0/1/3", "--")
    result = runtime.parse("iosxe", cmd, raw)
    assert result == runtime.parse(
        "iosxe", "show policy-firewall config", raw.replace(" zone-pair in-out", "")
    )
    assert result["zone_pairs"]["in-out"]["source_zone"]["member_interfaces"] == []


@pytest.mark.parametrize("name", ["", "zone1-zone2 "])
def test_session_alias(runtime: Muninn, name: str) -> None:
    """Use the plural session schema for either spelling."""
    cmd = f"show policy-map type inspect zone-pair {name}session"
    raw = _capture(cmd).replace("SIS_OPEN", "Idle").replace("1520:1520", "-:1520")
    assert runtime.parse("iosxe", cmd, raw) == runtime.parse(
        "iosxe", cmd + "s", raw.replace(cmd, cmd + "s")
    )


def test_policing(runtime: Muninn) -> None:
    """Read each percentage and policing count independently."""
    cmd = "show policy-map target service-group 1"
    raw = _capture(cmd).replace("98%/0%", "-%/0%").replace("bc 1000", "bc --")
    raw = raw.replace("22 packets", "N/A packets").replace(
        "0000 bps, exceeded", "- bps, exceeded"
    )
    data = runtime.parse("iosxe", cmd, raw)
    assert "five_seconds_percent" not in data["load"]
    policy = data["interfaces"]["Port-channel1"]["1"]["output"]
    police = policy["classes"]["VLAN51_QoS"]["police"]
    assert "bc_bytes" not in police
    assert police["conformed"] == {"bytes": 1494, "action": "transmit"}


def test_service_group_queues(runtime: Muninn) -> None:
    """Retain both directions when the interface header repeats."""
    cmd = "show policy-map target service-group 1"
    raw = _capture(cmd, "002").replace("0/0/0", "0/N/A/4")
    raw = raw.replace(
        "Service-policy output", "Gi9/5: Service Group 1\nService-policy output"
    )
    policies = runtime.parse("iosxe", cmd, raw)["interfaces"]["GigabitEthernet9/5"]["1"]
    assert set(policies) == {"input", "output"}
    queue = policies["output"]["classes"]["class-default"]["queueing"]
    assert "total_drops" not in queue and queue["no_buffer_drops"] == 4


def test_wred_columns(runtime: Muninn) -> None:
    """Keep the maximum threshold in a sparse discard row."""
    cmd = "show policy-map type queueing RED"
    raw = _capture(cmd).replace("1               100", "                100")
    raw = (
        raw.replace("1/1", "", 1).replace("10%", "--%").replace("weight 1", "weight -")
    )
    entry = runtime.parse("iosxe", cmd, raw)["policy_maps"]["RED"]["classes"][
        "class-default"
    ]
    assert entry["shape"] == {"type": "Average"}
    assert "exponential_weight" not in entry["wred"]
    assert entry["wred"]["discard_classes"]["0"] == {"max_threshold": 100}


def test_priority(runtime: Muninn) -> None:
    """Retain partial priority and shaping data."""
    raw = _capture(_CLASS).replace("10 (%)", "- (%)")
    entry = next(iter(runtime.parse("iosxe", _CLASS, raw)["classes"].values()))
    assert entry["priority"] == {"level": 1}
    raw = (
        _capture(_QUEUE).replace("bc 4000000", "bc --").replace("Priority Level: 1", "")
    )
    policy = runtime.parse("iosxe", _QUEUE, raw)["service_policies"]["parent"]
    child = policy["classes"]["class-default"]["child_classes"]["tc7"]
    assert child["priority"] == {"type": "Strict"} and "bc" not in child["shape"]


def test_wrapped_class(runtime: Muninn) -> None:
    """Keep child actions after wrapped headers and missing criteria."""
    raw = (
        _capture(_ACCESS).replace("ip_tcp (", "ip_tcp\n (").replace("drop\n", "pass\n")
    )
    raw = raw.replace("field IP version eq 4", "-").replace("5 minute", "-- minute")
    interfaces = runtime.parse("iosxe", _ACCESS, raw)["interfaces"]
    entry = interfaces["GigabitEthernet0/0/0"]["parent"]["classes"]["ip_tcp"]
    assert entry["match"][0] == "field IP ihl eq 5"
    assert "interval_minutes" not in entry
    assert entry["child_classes"]["class1"]["action"] == "pass"
    cmd = "show policy-map type access-control parent parent"
    raw = _capture(cmd).replace("log", "pass")
    classes = runtime.parse("iosxe", cmd, raw)["policy_maps"]["parent"]["classes"]
    assert classes["attack2"]["actions"] == ["pass"]


def test_missing_status(runtime: Muninn) -> None:
    """Omit absent states and preserve later references."""
    cmd = "show time-range GO"
    raw = _capture(cmd).replace("inactive", "--").replace("IPv6 ACL entry", "-", 1)
    entry = runtime.parse("iosxe", cmd, raw)["time_ranges"]["GO"]
    assert "status" not in entry and len(entry["used_in"]) == 3
    cmd = "show policy-map control-plane all"
    raw = _capture(cmd).replace("Marker statistics: Disabled", "")
    policy = runtime.parse("iosxe", cmd, raw)["policy_maps"]["copp"]["output"]
    assert policy["classes"]["copp"]["qos_set"]["ip dscp"] == {"default": {}}


def test_repeated_policy(runtime: Muninn) -> None:
    """Keep separate statistics for a policy applied in both directions."""
    cmd = "show policy-map control-plane all"
    raw = _capture(cmd)
    second = raw[raw.index("Service-policy") :].replace("output:", "input:")
    policies = runtime.parse("iosxe", cmd, raw + "\n" + second)["policy_maps"]
    assert set(policies["copp"]) == {"input", "output"}


def test_end_of_child_policy(runtime: Muninn) -> None:
    """Return to the parent after an indented child policy."""
    parent, child = _capture(_QUEUE).split("Service-policy queueing : child")
    raw = parent + "  Service-policy queueing : child\n"
    raw += "\n".join("    " + line for line in child.splitlines())
    raw += "\nClass-map: tc7 (match-any)\n47 packets"
    classes = runtime.parse("iosxe", _QUEUE, raw)["service_policies"]["parent"][
        "classes"
    ]
    assert classes["tc7"]["packets"] == 47
    assert classes["class-default"]["child_classes"]["tc7"]["packets"] == 0
