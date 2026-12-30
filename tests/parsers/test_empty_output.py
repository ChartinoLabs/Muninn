"""Ensure parsers reject empty output."""

from __future__ import annotations

from pathlib import Path

import pytest

from muninn.exceptions import EmptyOutputError, ParseError
from muninn.os import OS
from muninn.runtime import Muninn


@pytest.fixture(scope="session")
def runtime() -> Muninn:
    """Shared runtime instance with built-in parsers loaded."""
    runtime = Muninn()
    runtime.load_builtin_parsers()
    return runtime


def _all_parsers() -> list[tuple[OS, str]]:
    runtime = Muninn()
    runtime.load_builtin_parsers()
    return runtime.registry.list_parsers()


PARSERS = _all_parsers()


@pytest.mark.parametrize(
    ("os_name", "command"),
    PARSERS,
    ids=[f"{os_name.value.name}/{command}" for os_name, command in PARSERS],
)
@pytest.mark.parametrize("output", ["", "   \n"])
def test_empty_output_raises(
    os_name: OS,
    command: str,
    output: str,
    runtime: Muninn,
) -> None:
    """Raise EmptyOutputError when output is empty or whitespace."""
    with pytest.raises(EmptyOutputError):
        runtime.parse(os_name, command, output)


@pytest.mark.parametrize(
    ("command", "output"),
    [
        (
            "show spanning-tree interface Gi0/3",
            "no spanning tree info available for GigabitEthernet0/3 ",
        ),
        (
            "show spanning-tree interface Po1",
            "Vlan  Role Sts Cost  Prio.Nbr Type\n---- ---- --- ---- -------- ----",
        ),
        (
            "show port-security interface Gi0/0",
            "port-security feature is not supported on this interface Gi0/0",
        ),
        ("show vtp interface", "Interface   VTP Status\n---------------------"),
        ("show vtp counters", "% VTP is not running"),
        ("show spanning-tree", "Spanning tree not active"),
        ("show interface Gi0/3 switchport", "Name: Gi0/3"),
        ("show vtp status", "Not running"),
        ("show vtp interface", "Not active"),
    ],
)
def test_ios_switching_empty(runtime: Muninn, command: str, output: str) -> None:
    """Treat inactive features and bare headings as absent."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios", command, output)


@pytest.mark.parametrize("command", ["show crypto isakmp sa", "show crypto isakmp key"])
def test_isakmp_headings(runtime: Muninn, command: str) -> None:
    """Use the original header-only captures as negative fixtures."""
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    text = (folder / "001_basic/input.txt").read_text()
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, text)


@pytest.mark.parametrize(
    ("command", "output"),
    [
        ("show ip route 0.0.0.0", "% Network not in table"),
        ("show sdwan policy from-vsmart", "% No entries found."),
        ("show sdwan bfd sessions", "% No entries found."),
        ("show access-session brief", "No sessions currently exist"),
        (
            "show dot1x all summary",
            "Interface       PAE     Client          Status\n" + "-" * 66,
        ),
        (
            "show device-tracking policies",
            "Target      Type  Policy      Feature         Target range",
        ),
        (
            "show etherchannel protocol",
            "\t\tChannel-group listing:\n\t\t----------------------",
        ),
        (
            "show l2vpn evpn default-gateway",
            "Valid Default Gateway Address   EVI   VLAN  MAC Address    Source\n"
            "----- ------------------------- ----- ----- -------------- ------",
        ),
        (
            "show l2vpn evpn default-gateway",
            "Valid Default Gateway Address   EVI   BD    MAC Address    Source\n"
            "----- ------------------------- ----- ----- -------------- ------",
        ),
        (
            "show l2route evpn imet",
            "  EVI       ETAG   Prod  Router IP Addr  Type    Label  Tunnel ID\n"
            "----- ---------- ------ --------------- ----- -------- ----------",
        ),
        (
            "show l2vpn evpn ethernet-segment",
            "ESI   Port       Redundency Mode DF Time SH Label\n"
            "----- ---------- --------------- ------- --------",
        ),
        (
            "show l2vpn evpn ethernet-segment",
            "ESI   Port       Redundancy Mode DF Time SH Label\n"
            "----- ---------- --------------- ------- --------",
        ),
        ("show memory", "Head    Total(b) Used(b) Free(b) Lowest(b) Largest(b)"),
        ("show crypto gdoi rekey sa", "dst   src   conn-id   status"),
        ("show crypto gdoi gm pubkey", "GDOI Group: test"),
        ("show crypto gdoi gm acl local", "Group Name: blue\n ACL Configured Locally:"),
        (
            "show crypto gdoi gm acl download",
            "Group Name: blue\n ACL Downloaded From KS 192.0.2.1:",
        ),
        (
            "show crypto gdoi ipsec sa",
            "SA created for group blue:\n  GigabitEthernet2:",
        ),
        ("show crypto gdoi rekey sa", "% GDOI is not active"),
        ("show policy-map control-plane", "Control Plane"),
        ("show policy-map interface Gi2 output", "GigabitEthernet2"),
        ("show users", "Line User Host(s) Idle Location"),
        ("show netconf-yang sessions", "There are no active sessions"),
        (
            "show netconf-yang sessions",
            "session-id  transport    username    source-host    global-lock",
        ),
    ],
)
def test_iosxe_empty_tables(runtime: Muninn, command: str, output: str) -> None:
    """Treat headings or a missing default route as absent data."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, output)


def test_starting_netconf_service(runtime: Muninn) -> None:
    """A C8000V startup error is not a successful observation of zero sessions."""
    with pytest.raises(ParseError):
        runtime.parse(
            "iosxe",
            "show netconf-yang sessions",
            "% Error: Currently unable to process request",
        )


@pytest.mark.parametrize(
    ("command", "header"),
    [
        (
            "mka summary",
            "NODE: node0_1_CPU0\n"
            "Interface-Name Status Cipher-Suite KeyChain PSK/EAP\nCKN",
        ),
        (
            "mka session",
            "Interface-Name Local-TxSCI #Peers Status Key-Server\nPSK/EAP CKN",
        ),
        (
            "mka statistics location 0/1/CPU0",
            "MKA Global Statistics\nMKA Session Totals",
        ),
        (
            "mka statistics interface Te0/1/0/9",
            "MKA Statistics for Session on interface (Te0/1/0/9)\nCA Statistics",
        ),
        ("mka interface statistics interface Te0/1/0/9", "MKA IDB Statistics"),
        ("secy stats interface Te0/1/0/9 sc", "Interface Stats\nSC Stats\nRxSC Stats"),
        ("secy stats interface Te0/1/0/9 sc", "Interface Statistics\nSC Statistics"),
        (
            "policy",
            "Total Number of Policies = 0\nPolicy Cipher Key-Svr Window Conf Delay\n"
            "name Suite Priority Size Offset Protection",
        ),
    ],
)
def test_xr_macsec_empty(runtime: Muninn, command: str, header: str) -> None:
    """Treat disabled MACsec and headings without rows as absent."""
    for reply in ("Not active", "% MACsec MKA is not running", header + "\n======"):
        with pytest.raises(EmptyOutputError):
            runtime.parse(
                "ios-xr",
                "show macsec " + command,
                "Tue Mar  3 12:34:56.123 UTC\n" + reply,
            )


@pytest.mark.parametrize(
    ("command", "output"),
    [
        ("show ntp associations", "% NTP is not running"),
        (
            "show ntp associations",
            "address ref clock st when poll reach delay offset disp",
        ),
        ("show sdr", "Type NodeName NodeState RedState PartnerName\n---------"),
        ("show memory summary", "node: node0_RP0_CPU0\n------"),
        ("show flow monitor-map M", "Flow Monitor Map : M\n-------"),
        ("show flow exporter-map E", "Flow Exporter Map : E\n---"),
        ("show flow exporter E location 0/0/CPU0", "NetFlow is not active"),
        ("show qos interface Gi0/0/0/0 input", "QoS not running"),
        (
            "show isis adjacency Gi0/0/0/1 detail",
            "% No IS-IS instances are configured to use GigabitEthernet0/0/0/1",
        ),
        (
            "show mpls interface",
            "Interface LDP Tunnel Static Enabled\n--- --- --- --- ---",
        ),
        ("show install active summary", "Optional Packages Version\n---- ---"),
    ],
)
def test_xr_inactive_or_heading(runtime: Muninn, command: str, output: str) -> None:
    """Accept timestamped absence without swallowing real records."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xr", command, "Tue Dec 15 11:12:00.100 UTC\n" + output)


def test_xr_no_labeled_peers(runtime: Muninn) -> None:
    """A speaker row alone is not a peer."""
    folder = Path(__file__).parent / "cisco_iosxr"
    summary = folder / "show_bgp_vrf_ipv4_labeled-unicast_summary/001_xrd/input.txt"
    header = summary.read_text().partition("St/PfxRcd")[0] + "St/PfxRcd"
    with pytest.raises(EmptyOutputError):
        runtime.parse(
            "ios-xr", "show bgp vrf BLUE ipv4 labeled-unicast summary", header
        )
