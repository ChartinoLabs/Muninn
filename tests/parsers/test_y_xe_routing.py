"""IOS-XE diagnostic and routing edge cases based on captured replies."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError, ParserNotFoundError
from muninn.runtime import Muninn

_ROOT = Path(__file__).parent / "iosxe"


def _case(pattern: str) -> tuple[str, str]:
    (directory,) = _ROOT.glob(pattern)
    command = directory.parent / "command.txt"
    name = (
        command.read_text().strip()
        if command.exists()
        else directory.parent.name.replace("_", " ")
    )
    return name, (directory / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "token"),
    [
        ("ping_mpls_ip_*/001_prefix", "!!!!!"),
        ("ping_ipv6_*/001_multicast", "Reply to request"),
        ("traceroute_mpls_ipv4_*/001_labels", "L 1"),
        ("traceroute_ipv6_*/001_timeout", "9 msec"),
        ("snmp_get-bulk_*/001_octets", "01 02"),
        ("nslookup_*/001_dual_stack", "Name:"),
        ("show_ip_ospf_mpls_ldp_interface/001_vrf", "LDP-IGP"),
    ],
)
def test_bad_row(runtime: Muninn, case: str, token: str) -> None:
    """Identify the failing row, even between good rows."""
    command, output = _case(case)
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", command, output.replace(token, "bad row", 1))


@pytest.mark.parametrize(
    ("case", "token"),
    [
        ("traceroute_mpls_ipv4_*/001_labels", "L 1"),
        ("traceroute_ipv6_*/001_timeout", "4::1"),
        ("snmp_get-bulk_*/001_octets", "cefPathType"),
        ("nslookup_*/001_aliases", "canonical name"),
    ],
)
def test_duplicate(runtime: Muninn, case: str, token: str) -> None:
    """Repeated identifiers cannot silently replace a previous entry."""
    command, output = _case(case)
    row = next(line for line in output.splitlines() if token in line)
    with pytest.raises(ParseError, match="(?i)duplicate"):
        runtime.parse("iosxe", command, output.replace(row, f"{row}\n{row}", 1))


def test_ospf_partial(runtime: Muninn) -> None:
    """Keep a new interface state without assuming the timer is present."""
    command, output = _case("show_ip_ospf_mpls_ldp_interface/001_vrf")
    output = output.split("GigabitEthernet2")[0].replace("Loopback1", "Lo1")
    output = output.replace("Holddown timer is disabled", "").replace(
        "is up", "is idle"
    )
    result = runtime.parse("iosxe", command, output)
    entry = result["processes"]["1"]["interfaces"]["Loopback1"]
    assert entry["state"] == "idle" and "holddown_timer" not in entry


def test_ping_missing_timing(runtime: Muninn) -> None:
    """Omit timing placeholders while preserving zero and reported packet codes."""
    command, output = _case("ping_mpls_ip_*/001_prefix")
    result = runtime.parse("iosxe", command, output.replace("Elapsed 4", "Elapsed --"))
    assert "total_time_elapsed_ms" not in result
    assert result["send_interval_ms"] == 0 and result["packet_codes"] == "!!!!!"


@pytest.mark.parametrize(
    ("case", "suffix"),
    [
        ("show_ip_ospf_mpls_ldp_interface/001_vrf", " Lo1"),
        ("show_ip_bgp_l2vpn_evpn_route-type_1_*/001_labels", " 200"),
        (
            "show_ip_bgp_l2vpn_evpn_route-type_6/001_igmp",
            " 0 15.10.10.1 225.0.0.51 20.0.101.1",
        ),
        ("ping_ipv6_*/001_multicast", "|i"),
    ],
)
def test_unsupported_filters(runtime: Muninn, case: str, suffix: str) -> None:
    """Reject unproven arguments and attached pipes."""
    command, output = _case(case)
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + suffix, f"R1#{command}{suffix}\n{output}")


@pytest.mark.parametrize(
    "case",
    ["show_isis_topology_level-2/001_port_channel", "traceroute_ipv6_*/001_timeout"],
)
def test_prompts(runtime: Muninn, case: str) -> None:
    """A closing prompt must not become a data row."""
    command, output = _case(case)
    transcript = f"R1#{command}\n{output}\nR1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, transcript) == runtime.parse(
        "iosxe", command, output
    )


def test_ipv6_probes(runtime: Muninn) -> None:
    """Preserve timeouts and wrapped responders with unavailable latency."""
    command, output = _case("traceroute_ipv6_*/001_timeout")
    output = output.replace("2 1::2", "3 1::2").replace(
        "4::1 9 msec *  2 msec", "* * *\n  2 * 4::1 -- msec\n    4::2 2 msec"
    )
    hops = runtime.parse("iosxe", command, output)["hops"]
    assert list(hops["1"]["probes"].values()) == [{"timeout": True}] * 3
    assert list(hops["2"]["probes"].values()) == [
        {"timeout": True},
        {"address": "4::1"},
        {"address": "4::2", "rtt": 2.0},
    ]


def test_mpls_timeout(runtime: Muninn) -> None:
    """Keep the timeout code even when no responder or LSP is reported."""
    command, output = _case("traceroute_mpls_traffic-eng_*/001_active")
    output = output.replace(" Active LSP, timeout is 2", ", timeout is --")
    output = output.replace("! 1 192.1.1.2 2 ms", ". 1").replace(
        "Type escape sequence to abort.", ""
    )
    result = runtime.parse("iosxe", command, output)
    assert "lsp" not in result and "timeout_seconds" not in result
    assert result["hops"]["1"] == {"code": "."}


def test_ping_placeholders(runtime: Muninn) -> None:
    """Omit unavailable counts and timings independently."""
    command, output = _case("ping_ipv6_*/001_multicast")
    output = output.replace("38 ms", "-- ms").replace("1/25/73", "1/N/A/73")
    output = output.replace("Sending 5, 100-byte", "Sending -, N/A-byte").replace(
        "100 percent (5/5)", "-- percent (-/5)"
    )
    result = runtime.parse("iosxe", command, output)
    assert "rtt_ms" not in result["requests"]["0"]["replies"][0]
    assert (
        not {
            "rtt_avg_ms",
            "echo_count",
            "packet_size_bytes",
            "success_rate_percent",
            "packets_received",
        }
        & result.keys()
    )
    assert result["rtt_max_ms"] == 73 and result["packets_sent"] == 5


@pytest.mark.parametrize(
    ("case", "token", "codes"),
    [
        ("ping_mpls_ip_*/001_prefix", "!!!!!", "!!\n!!!"),
        ("ping_ipv6_*/001_no_route", "% No valid route for destination", "."),
    ],
)
def test_packet_codes(runtime: Muninn, case: str, token: str, codes: str) -> None:
    """Keep packet symbols in order across line breaks."""
    command, output = _case(case)
    result = runtime.parse("iosxe", command, output.replace(token, codes))
    assert result["packet_codes"] == codes.replace("\n", "")


def test_wrapped_alias(runtime: Muninn) -> None:
    """A wrapped owner name still identifies the alias."""
    command, output = _case("nslookup_*/001_aliases")
    output = output.replace("#53", "#--").replace(
        "   canonical name", "\n  canonical name"
    )
    result = runtime.parse("iosxe", command, output)
    assert "server_port" not in result
    assert result["canonical_names"]["www.cisco.com"] == "origin-www.cisco.com."


def test_wrapped_vrf(runtime: Muninn) -> None:
    """An empty area on a continuation must not change the process scope."""
    command, output = _case("show_ip_ospf_mpls_ldp_interface/001_vrf")
    output = output.replace("VRF VRF1, Area 1", "VRF CUSTOMER_BLUE,\n    Area", 1)
    output = output.replace("Synchronization : Not required", "Synchronization :")
    result = runtime.parse("iosxe", command, output)
    entry = result["vrfs"]["CUSTOMER_BLUE"]["processes"]["2"]["interfaces"]["OSPF_SL1"]
    assert "area" not in entry and "ldp_igp_synchronization" not in entry
    assert entry["state"] == "up"
