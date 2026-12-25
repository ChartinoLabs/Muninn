"""Exercise partial SD-WAN records, duplicates, and unreadable rows."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError

_FIXTURES = Path(__file__).parent / "iosxe"


def _capture(command: str) -> str:
    return next(
        (_FIXTURES / command.replace(" ", "_").replace("/", "_")).glob(
            "001_*/input.txt"
        )
    ).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show sd-routing control local-properties vbond",
        "show sd-routing control local-properties summary",
        "show tenant apple omp summary",
        "show sdwan tenant 22577 omp peers",
        "show sdwan omp multicast-routes",
        "show sdwan zbfw zonepair-statistics",
        "show sdwan policy access-list-counters",
        "show sdwan app-hosting oper-data",
    ],
)
def test_bad_row(runtime: Muninn, command: str) -> None:
    """Report the offending row even after a complete record."""
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse(
            "iosxe", command, f"edge#{command}\n{_capture(command)}\nunreadable row"
        )


def test_down_peer(runtime: Muninn) -> None:
    """Keep the state of a down peer with no uptime or route counts."""
    command = "show sdwan tenant 22577 omp peers"
    output = _capture(command).replace(
        "up       2:07:13:21       90/18/55", "down     -    -"
    )
    peer = runtime.parse("iosxe", command, output)["peers"]["1.0.0.29"]
    assert peer["state"] == "down"
    assert "uptime" not in peer and "routes" not in peer


def test_duplicate_path(runtime: Muninn) -> None:
    """A repeated path identifier must not replace an earlier path."""
    command = "show sdwan tenant 22577 omp routes"
    output = _capture(command).rstrip()
    with pytest.raises(ParseError, match="Duplicate entry"):
        runtime.parse("iosxe", command, output + "\n" + output.splitlines()[-1])


def test_wan_without_port(runtime: Muninn) -> None:
    """Expand the interface name and omit a missing port."""
    command = "show sd-routing control local-properties wan ipv4"
    output = (
        _capture(command)
        .replace("TenGigabitEthernet", "Te")
        .replace("65100", "-", 1)
        .replace("up", "dormant")
    )
    wan = runtime.parse("iosxe", command, output)["wan_interfaces"][
        "TenGigabitEthernet0/0/4"
    ]
    assert wan["state"] == "dormant"
    assert "public_port" not in wan
    assert wan["private_port"] == 65100


def test_missing_packet_count(runtime: Muninn) -> None:
    """Keep the byte count when the packet count is a placeholder."""
    command = "show sdwan policy ipv6 access-list-counters"
    output = _capture(command).replace("3999853226", "N/A")
    acl = runtime.parse("iosxe", command, output)["access_lists"]["acl-v6-apple"]
    assert acl["vpn1002-v6-traffic"] == {"bytes": 3260866067656}


@pytest.mark.parametrize(
    "command",
    [
        "show sdwan zbfw zonepair-statistics",
        "show sdwan app-fwd dpi flows",
        "show sdwan policy data-policy-filter",
        "show tenant-summary",
    ],
)
def test_prompted_reports(runtime: Muninn, command: str) -> None:
    """Command echoes and trailing prompts do not become records."""
    output = _capture(command)
    prompted = f"edge# {command}\n{output}\nedge#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, prompted) == runtime.parse(
        "iosxe", command, output
    )


@pytest.mark.parametrize(
    "command",
    [
        "show sdwan control local-properties",
        "show sdwan omp summary",
        "show sdwan omp peers",
    ],
)
def test_released_formats(runtime: Muninn, command: str) -> None:
    """Keep accepting headerless rows and unrecognized lines in released output."""
    output = _capture(command)
    expected = runtime.parse("iosxe", command, output)
    output = (
        output.partition("-----")[2].split("\n", 1)[1]
        if command.endswith("peers")
        else output
    )
    assert (
        runtime.parse("iosxe", command, f"#{command}\nfuture-field 1\n{output}")
        == expected
    )


def test_partial_tenant_peer(runtime: Muninn) -> None:
    """An idle peer can have no site ID and a named or blank region."""
    command = "show sdwan tenant 22577 omp peers"
    output = (
        _capture(command)
        .replace("29        None", "--        west")
        .replace("up       2:07:13:21       90/18/55", "idle     -    n/a")
        .replace("None", "    ")
    )
    peers = runtime.parse("iosxe", command, output)["peers"]
    assert peers["1.0.0.29"] == dict(
        type="vsmart",
        domain_id=1,
        overlay_id=1,
        tenant_id=22577,
        region_id="west",
        state="idle",
    )
    assert peers["1.0.0.30"]["state"] == "up"
    output = output.replace("up       2:07:13:25       90/0/55", "idle     never")
    peer = runtime.parse("iosxe", command, output)["peers"]["1.0.0.30"]
    assert peer["state"] == "idle" and peer["uptime"] == "never"


def test_sparse_route(runtime: Muninn) -> None:
    """Keep region ID in its own column when affinity and path are blank."""
    command = "show sdwan tenant 22577 omp routes"
    output = _capture(command).replace(
        "None        None        -", "            123", 1
    )
    path = runtime.parse("iosxe", command, output)["vpns"]["2"]["115.1.68.0/24"][
        "0.0.0.0"
    ]["66"]
    assert path["region_id"] == "123"
    assert "affinity_group_number" not in path and "region_path" not in path


def test_missing_rp(runtime: Muninn) -> None:
    """Blank RP cells leave the status codes on the right peer."""
    command = "show sdwan omp multicast-routes"
    output = _capture(command).replace("100.100.2.1  C,R", "             C,R", 1)
    output = output.replace("100.100.2.1  C,R", "100.100.2.1", 1)
    routes = runtime.parse("iosxe", command, output)["address_families"]["ipv4"]["0"][
        "2"
    ]["routes"]
    peers = routes["(*,G)"]["225.0.0.1"]["100.100.2.1"]["5.0.0.2"]["5.0.0.6"]
    assert peers["1.0.0.17"] == {"status": ["C", "R"]}
    assert peers["1.0.0.18"] == {"rp": "100.100.2.1"}


def test_sparse_policy_tables(runtime: Muninn) -> None:
    """Missing columns cannot move bytes to packets or switch policy lists."""
    command = "show sdwan policy ipv6 access-list-counters"
    output = _capture(command).replace("248080", "      ")
    acl = runtime.parse("iosxe", command, output)["access_lists"]["acl-v6-apple"]
    assert acl["default_action_count"] == {"bytes": 22356152}

    command = "show sdwan policy app-route-policy-filter"
    output = _capture(command).replace("0             0", "              7", 1)
    policy = runtime.parse("iosxe", command, output)["policies"]["VPN_AAR_Policy"]
    assert policy["VPN1"]["default_action_count"] == {"bytes": 7}

    command = "show sdwan policy data-policy-filter"
    output = _capture(command).replace("   packets 46960", "")
    policy = runtime.parse("iosxe", command, output)["policies"][
        "DP_HUB_LOCAL_FROM_TUNNEL"
    ]
    assert policy["VPN1"]["FROM_TUNNEL_SAME_VPN_SC"] == {"bytes": 53256268}


def test_partial_hosting_tables(runtime: Muninn) -> None:
    """Retain network counters and names despite missing alias and addresses."""
    command = "show sdwan app-hosting oper-data"
    output = (
        _capture(command)
        .replace("net2", "    ", 1)
        .replace("1260", "N/A")
        .replace("192.0.2.2", "         ")
        .replace("::", "")
    )
    app = runtime.parse("iosxe", command, output)["apps"]["utd"]
    net = app["network_counters"]["dp_1_0"]
    assert "alias" not in net and "tx_bytes" not in net and net["tx_packets"] == 30
    assert app["attachments"]["f8:6b:d9:c0:cc:5f"] == dict(
        attached_interface="Ethernet1", network_name="dp_1_1"
    )
    with pytest.raises(ParseError, match="invalid row"):
        runtime.parse(
            "iosxe", command, output.replace("_rootfs", "invalid row\n_rootfs")
        )


def test_firewall_placeholders(runtime: Muninn) -> None:
    """Keep the internal flags distinct from NAT flags and byte counts."""
    command = "show sdwan zonebfwdp sessions"
    output = _capture(command).replace(
        "-      0         2722", "       0         N/A ", 1
    )
    entry = runtime.parse("iosxe", command, output)["sessions"]["18005146"]
    assert "nat_flags" not in entry and entry["internal_flags"] == "0"
    assert (
        "total_initiator_bytes" not in entry and entry["total_responder_bytes"] == 1391
    )


def test_wrapped_service_path(runtime: Muninn) -> None:
    """Do not shift the destination port into a missing source port."""
    command = (
        "show sdwan policy service-path vpn 1 interface GigabitEthernet1/0/1 "
        "source-ip 10.0.0.1 dest-ip 10.0.0.2 protocol 6"
    )
    output = _capture(command).replace("12366 Destination:", "-\n  Destination:")
    hop = runtime.parse("iosxe", command, output)["next_hops"][0]
    assert "source_port" not in hop and hop["dest_port"] == 12406


@pytest.mark.parametrize(
    ("command", "before", "after", "path", "expected"),
    [
        (
            "show sd-routing control local-properties vbond",
            "12346",
            "-",
            "vbond_peers 0",
            {"ip": "70.70.70.125"},
        ),
        (
            "show sd-routing control local-properties wan ipv6",
            "65100    up",
            "65100",
            "wan_interfaces TenGigabitEthernet0/0/4",
            dict(public_port=65100, private_ipv6="::", private_port=65100),
        ),
        (
            "show sdwan policy access-list-associations",
            "  out",
            "",
            "access_lists acl-v4 TenGigabitEthernet0/0/2.1002",
            ["in"],
        ),
        (
            "show sdwan system on-demand",
            "active",
            "      ",
            "systems 25.0.0.25",
            dict(site_id=25, on_demand="yes", idle_timeout_cfg_minutes=6),
        ),
        (
            "show sdwan app-fwd dpi summary",
            "1591",
            "    ",
            "monitors sdwan_flow_monitor active_flows_timed_out",
            1355,
        ),
        ("show sdwan app-fwd cflowd flow-count", "*    3", "*    -", "vpns", {"*": {}}),
        (
            "show sdwan omp multicast-auto-discover",
            "C,R",
            "-",
            "address_families ipv4 0 2 5.0.0.2 1.0.0.17",
            [],
        ),
        (
            "show tenant-summary",
            "2       1004",
            "-       1004",
            "tenants Tenanttest12",
            {"vpn_id": 1004},
        ),
        ("show tenant-summary", "1004", "", "tenants Tenanttest12", {"id": 2}),
        (
            "show sdwan zbfw zonepair-statistics",
            "1060419",
            "never",
            "zone_pairs ZP_LAN_ZONE_vpn20_LAN__968352866 "
            "traffic_classes ZBFW-seq-1-cm_ time_since_last_session_create",
            "never",
        ),
    ],
)
def test_partial_values(
    runtime: Muninn, command: str, before: str, after: str, path: str, expected: object
) -> None:
    """Retain the reported values in sparse rows."""
    output = _capture(command).replace(before, after, 1)
    value = runtime.parse("iosxe", command, output)
    for key in path.split():
        value = value[key]
    assert value == expected
