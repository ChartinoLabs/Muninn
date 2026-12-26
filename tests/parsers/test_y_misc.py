"""Check partial reports, overlapping identifiers, and command variants."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(os: str, command: str) -> str:
    root = Path(__file__).parent / os / command.replace(" ", "_")
    return next(root.glob("001_*/input.txt")).read_text().rstrip()


@pytest.mark.parametrize(
    ("os", "command"),
    [
        ("ios", "show ipv6 eigrp neighbors"),
        ("ios", "show ntp config"),
        ("linux", "ps -ef"),
        ("linux", "netstat -rn"),
        ("linux", "ip route show table all"),
        ("nokia_sros", "show router isis adjacency detail"),
        ("nokia_sros", "ping"),
        ("cisco_ftd", "ping"),
        ("nokia_sros", "oam mac-ping"),
        ("cisco_ftd", "show vpn-sessiondb anyconnect"),
        ("viptela", "show bfd sessions"),
        ("viptela", "show boot-partition"),
        ("viptela", "show cloudexpress applications"),
        ("viptela", "show control connection-history"),
        ("viptela", "show omp routes"),
        ("viptela", "show omp tlocs"),
        ("viptela", "show omp tloc-paths"),
        ("viptela", "show reboot history"),
        ("viptela", "show omp summary"),
        ("viptela", "show ip routes"),
        ("viptela", "show interface"),
        ("viptela", "show arp"),
        ("viptela", "show orchestrator connections"),
        ("viptela", "show orchestrator reverse-proxy-mapping"),
    ],
)
def test_unreadable_row(runtime: Muninn, os: str, command: str) -> None:
    """A valid record must not hide a later invalid row."""
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse(os, command, _capture(os, command) + "\nunreadable row")


@pytest.mark.parametrize(
    "command",
    [
        "show arp",
        "show ip routes",
        "show bfd sessions",
        "show interface",
        "show orchestrator reverse-proxy-mapping",
    ],
)
def test_repeated_key(runtime: Muninn, command: str) -> None:
    """Duplicate rows cannot overwrite their predecessors."""
    text = _capture("viptela", command)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("viptela", command, text + "\n" + text.splitlines()[-1])


def test_route_forms(runtime: Muninn) -> None:
    """The singular and plural commands share the same route table."""
    text = _capture("viptela", "show ip routes")
    expected = runtime.parse("viptela", "show ip route", text)
    for suffix in ("", " vpn 0", " vpn 0 0.0.0.0/0"):
        assert runtime.parse("viptela", "show ip routes" + suffix, text) == expected


def test_down_bfd(runtime: Muninn) -> None:
    """Keep a new state word when uptime is unreported."""
    text = (
        _capture("viptela", "show bfd sessions")
        .replace(" up ", " dormant ", 1)
        .replace("0:01:46:50", "-")
    )
    sessions = runtime.parse("viptela", "show bfd sessions", text)["sessions"]
    entry = sessions["172.16.241.1"]["mpls"]["mpls"]
    assert entry["state"] == "dormant" and "uptime" not in entry


def test_isis_partial(runtime: Muninn) -> None:
    """A down adjacency can omit restart information."""
    command = "show router isis adjacency detail"
    text = _capture("nokia_sros", command).partition("Restart Support")[0]
    text = text.replace(": Up ", ": Down ")
    routers = runtime.parse("nokia_sros", command, text)["routers"]
    entry = routers["Base"]["0"]["0691.58ff.79a2"]["To-GENIE01R07-LAG-7"]
    assert entry["state"] == "Down" and "restart_status" not in entry


def test_shared_destination(runtime: Muninn) -> None:
    """A table-specific entry must keep its own type on a shared destination."""
    command = "ip route show table all"
    raw = _capture("linux", command).replace("127.0.0.0", "10.233.44.70")
    paths = runtime.parse("linux", command, raw)["tables"]["local"]["10.233.44.70"][
        "next_hops"
    ]
    assert [p["route_type"] for p in paths] == ["broadcast", "local"]


@pytest.mark.parametrize(
    ("os", "command"),
    [
        ("iosxe", "show crypto session"),
        ("iosxe", "show key chain"),
        ("iosxe", "show sdwan bfd sessions"),
        ("iosxe", "show sdwan bfd summary"),
        ("iosxe", "show sdwan omp peers"),
        ("iosxe", "show sdwan omp summary"),
        ("viptela", "show ip route"),
        ("linux", "ip route show"),
        ("ios", "ping"),
    ],
)
def test_released_output(runtime: Muninn, os: str, command: str) -> None:
    """An unrelated line in released output must remain harmless."""
    text = _capture(os, command)
    if command == "ping":
        edited = text.replace("!!!!!", "Source address selected\n!!!!!")
    else:
        edited = text + "\nfuture-field 1"
    assert runtime.parse(os, command, edited) == runtime.parse(os, command, text)


def test_policy_extension(runtime: Muninn) -> None:
    """The existing PAN-OS parser still tolerates new policy fields."""
    directory = Path(__file__).parent / "paloalto_panos/test_security_policy_match"
    raw = (directory / "001_basic/input.txt").read_text()
    command = (directory / "command.txt").read_text().strip()
    edited = raw.replace("terminal yes;", "terminal yes;\n        future yes;")
    assert runtime.parse(
        "panos", "test security-policy-match", edited
    ) == runtime.parse("panos", command, raw)


@pytest.mark.parametrize(
    ("os", "command", "prompt"),
    [
        ("linux", "ps -ef", "user@host:~$"),
        ("linux", "netstat -rn", "user@host:~$"),
        ("linux", "ip route show table all", "user@host:~$"),
        ("cisco_ftd", "ping", "ftd>"),
        ("nokia_sros", "ping", "A:admin@router#"),
        ("nokia_sros", "oam mac-ping", "A:admin@router#"),
    ],
)
def test_prompts(runtime: Muninn, os: str, command: str, prompt: str) -> None:
    """Terminal framing and CRLF must leave the same data."""
    text = _capture(os, command)
    framed = f"{prompt} {command}\n{text}\n{prompt}".replace("\n", "\r\n")
    assert runtime.parse(os, command, framed) == runtime.parse(os, command, text)


def test_named_eigrp(runtime: Muninn) -> None:
    """Retain both process names without changing the released IOS-XE result."""
    command = "show ipv6 eigrp neighbors"
    text = _capture("ios", command).replace("100)", "1.101)").replace("739", "-")
    extra = text[text.index("EIGRP-IPv6") :].replace("VR(test)", "VR(second)")
    routers = runtime.parse("ios", command, text + "\n" + extra)["virtual_routers"]
    assert routers["test"] == routers["second"]
    neighbors = routers["test"]["autonomous_systems"]["1.101"]["neighbors"]
    entry = next(iter(neighbors["GigabitEthernet0/2.90"].values()))
    assert "srtt_ms" not in entry and entry["rto"] == 4434
    assert "autonomous_systems" in runtime.parse(
        "iosxe", command, _capture("ios", command)
    )


def test_sparse_bfd(runtime: Muninn) -> None:
    """A missing uptime leaves transitions in the last column."""
    command = "show bfd sessions"
    raw = (
        _capture("viptela", command)
        .replace("0:01:46:50", " " * 10)
        .replace("1000 ", "N/A  ")
    )
    entry = runtime.parse("viptela", command, raw)["sessions"]["172.16.241.1"]["mpls"][
        "mpls"
    ]
    assert "tx_interval_msec" not in entry and "uptime" not in entry
    assert entry["transitions"] == 0


def test_sparse_interface(runtime: Muninn) -> None:
    """Keep duplex and RX counts beside empty speed and TX columns."""
    raw = (
        _capture("viptela", "show interface")
        .replace("1000", "    ", 1)
        .replace("21348", "")
    )
    entry = runtime.parse("viptela", "show interface", raw)["vpns"]["0"]["eth0"]["ipv4"]
    assert "speed_mbps" not in entry and "tx_packets" not in entry
    assert entry["duplex"] == "full" and entry["rx_packets"] == 24175


def test_wrapped_interface(runtime: Muninn) -> None:
    """An indented continuation belongs to the preceding VPN and interface."""
    raw = _capture("viptela", "show interface").replace(
        "eth0         ipv4", "long-interface-name\n                  ipv4"
    )
    vpns = runtime.parse("viptela", "show interface", raw)["vpns"]
    assert vpns["0"]["long-interface-name"]["ipv4"]["tx_packets"] == 21348


def test_sparse_routes(runtime: Muninn) -> None:
    """Blanks must not turn a gateway into an interface."""
    command = "show ip routes"
    raw = (
        _capture("viptela", command).replace("ge2/3", "     ", 1).replace("F,S", "", 1)
    )
    first = runtime.parse("viptela", command, raw)["vpns"]["0"]["0.0.0.0/0"][0]
    assert first == {"protocol": "static", "next_hop": "19.75.2.192"}


def test_orchestrator_columns(runtime: Muninn) -> None:
    """Keep the state, organization, and uptime independent."""
    command = "show orchestrator connections"
    raw = (
        _capture("viptela", command)
        .replace("202010012", " " * 9)
        .replace("sdwan-svs", " " * 9, 1)
        .replace("26:15:52:20", "")
    )
    peers = runtime.parse("viptela", command, raw)["connections"]["0"]
    edge = peers["vedge"]["10.114.254.5"]
    assert "site_id" not in edge and "organization" not in edge
    assert edge["domain_id"] == 1 and edge["uptime"] == "25:15:44:55"
    smart = peers["vsmart"]["10.114.254.51"]
    assert smart["organization"] == "sdwan-svs" and "uptime" not in smart


def test_isis_missing_hostname(runtime: Muninn) -> None:
    """System ID starts another record when hostname is absent."""
    command = "show router isis adjacency detail"
    raw = (
        _capture("nokia_sros", command)
        .replace("Hostname    : GENIE04XR1", "")
        .replace(
            "Up                               Priority    : 0",
            "Dormant Priority    : -",
        )
    )
    peers = runtime.parse("nokia_sros", command, raw)["routers"]["Base"]["0"]
    adj = peers["0670.70ff.b258"]["To-GENIE04XR1-LAG-4"]
    assert adj["state"] == "Dormant" and "hostname" not in adj and "priority" not in adj


def test_anyconnect_full_column(runtime: Muninn) -> None:
    """The index can follow a wide username with a single space."""
    command = "show vpn-sessiondb anyconnect"
    raw = _capture("cisco_ftd", command).replace(
        "USER                 Index", "a-long-username-here Index"
    )
    assert (
        runtime.parse("cisco_ftd", command, raw)["sessions"]["7033"]["username"]
        == "a-long-username-here"
    )


def test_sparse_arp_and_cloud(runtime: Muninn) -> None:
    """Keep neighboring timers and measurements in their own columns."""
    raw = _capture("viptela", "show arp").replace("0:00:08:28", "")
    arp = runtime.parse("viptela", "show arp", raw)["vpns"]["0"]["eth0"]["10.10.20.70"]
    assert arp["idle_timer"] == "0:00:11:33" and "uptime" not in arp
    command = "show cloudexpress applications"
    raw = _capture("viptela", command).replace("-          103", "           103")
    app = runtime.parse("viptela", command, raw)["vpns"]["1"]["salesforce"]
    assert app["latency"] == 103 and "interface" not in app


def test_unavailable_final_values(runtime: Muninn) -> None:
    """Missing timestamps and proxy ports leave the previous column intact."""
    boot = "show boot-partition"
    raw = _capture("viptela", boot).replace("2014-11-11T18:16:49+00:00", "")
    assert runtime.parse("viptela", boot, raw)["partitions"]["1"] == {
        "active": True,
        "version": "14.2.4",
    }
    command = "show orchestrator reverse-proxy-mapping"
    raw = _capture("viptela", command).replace(
        "99.99.99.184  23456", "99.99.99.184  -", 1
    )
    maps = runtime.parse("viptela", command, raw)["mappings"]
    assert next(iter(maps.values()))["26.0.1.20"]["23456"] == {
        "proxy_ip": "99.99.99.184"
    }


def test_missing_linux_counters(runtime: Muninn) -> None:
    """Check placeholders alongside real zero counters."""
    raw = _capture("linux", "ps -ef").replace("  0  2019", "  -  2019")
    proc = runtime.parse("linux", "ps -ef", raw)["processes"]["1"]
    assert "cpu" not in proc and proc["ppid"] == 0
    raw = _capture("linux", "netstat -rn").replace(" 0 0 ", " - 0 ")
    route = runtime.parse("linux", "netstat -rn", raw)["routes"]["0.0.0.0"]["0.0.0.0"][
        "wlo1"
    ]["192.168.1.1"]
    assert "mss" not in route and route["window"] == 0


def test_probe_values(runtime: Muninn) -> None:
    """Preserve the path and sequence when a response omits measurements."""
    command = "oam mac-ping"
    raw = (
        _capture("nokia_sros", command)
        .replace("No FIB on Egress", "")
        .replace("0.153ms", "-")
    )
    reply = runtime.parse("nokia_sros", command, raw)["replies"]["1"]
    assert (
        reply["path"] == "In-Band"
        and "diagnostic" not in reply
        and "rtt_ms" not in reply
    )
    raw = _capture("nokia_sros", "ping").replace("ttl=255", "ttl=-")
    assert "ttl" not in runtime.parse("nokia_sros", "ping", raw)["replies"]["1"]


def test_wrapped_ping_symbols(runtime: Muninn) -> None:
    """Retain the printed symbols in order across lines."""
    root = Path(__file__).parent / "nokia_sros/ping/003_rapid/input.txt"
    for os, raw, field in (
        ("nokia_sros", root.read_text(), "rapid_results"),
        ("cisco_ftd", _capture("cisco_ftd", "ping"), "packet_symbols"),
    ):
        edited = raw.replace("!!!!!", "!!\n!!!")
        assert runtime.parse(os, "ping", edited)[field] == "!!!!!"


def test_omp_summary_types(runtime: Muninn) -> None:
    """Reject a word in a printed controller counter."""
    raw = _capture("viptela", "show omp summary").replace("15433", "invalid")
    with pytest.raises(ParseError, match="routes-received"):
        runtime.parse("viptela", "show omp summary", raw)
