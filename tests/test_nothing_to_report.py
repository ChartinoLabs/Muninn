"""Cisco replies with no configured feature or no table rows."""

import time

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

TIMESTAMP = "Mon Dec 14 13:19:28.014 UTC\n"


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Return a runtime with the built-in parsers."""
    muninn = Muninn()
    muninn.load_builtin_parsers()
    return muninn


@pytest.mark.parametrize("timestamp", ["", TIMESTAMP, "\n" + TIMESTAMP])
@pytest.mark.parametrize(
    ("command", "reply"),
    [
        ("show isis neighbors", "No IS-IS instances found\n"),
        ("show bgp vpnv4 unicast summary", "% BGP instance 'default' not active\n"),
        (
            "show bgp vrf EMPTY summary",
            "% None of the requested address families are configured"
            " for instance 'default'(40600)\n",
        ),
        ("show route ipv4 isis", "% No matching routes found\n"),
        ("show mpls interfaces", "\n"),
        (
            "show evpn evi mac",
            "VPN-ID  Encap  MAC address  IP address  Nexthop  Label  SID\n"
            "------  -----  -----------  ----------  -------  -----  ---\n",
        ),
        ("show l2vpn bridge-domain detail", "Legend: pp = Partially Programmed.\n"),
        (
            "show l2vpn bridge-domain brief",
            "Legend: pp = Partially Programmed.\n"
            "Bridge Group:Bridge-Domain Name  ID  State  Num ACs/up  "
            "Num PWs/up  Num PBBs/up  Num VNIs/up\n"
            "------------------------------- --  -----  ----------  "
            "----------  -----------  -----------\n",
        ),
        (
            "show l2vpn forwarding capability location 0/0/CPU0",
            "L2FIB Platform Capabilities:\n",
        ),
        (
            "show l2vpn forwarding message counters private location 0/0/CPU0",
            "Messages exchanged with L2FIB Collaborators:\n"
            "--------------------------------------\n"
            "     Message  Count  Info1  Info2  Time\n"
            "     =======  =====  =====  =====  ====\n",
        ),
        (
            "show l2vpn xconnect",
            "Legend: ST = State, UP = Up, DN = Down, AD = Admin Down, "
            "UR = Unresolved,\n"
            "        SB = Standby, SR = Standby Ready, (PP) = Partially Programmed,\n"
            "        LU = Local Up, RU = Remote Up, CO = Connected, "
            "(SI) = Seamless Inactive\n\n"
            "XConnect           Segment 1        Segment 2\n"
            "Group  Name  ST    Description  ST  Description  ST\n"
            "---------------    ---------------  ---------------\n",
        ),
    ],
)
def test_iosxr_unconfigured_feature_is_empty_output(
    runtime: Muninn, timestamp: str, command: str, reply: str
) -> None:
    """A status line, timestamp or table header alone counts as empty output."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xr", command, timestamp + reply)


@pytest.mark.parametrize(
    ("command", "reply"),
    [
        ("show ip bgp", "% BGP not active\n"),
        ("show bgp all", "% BGP not active\n"),
        ("show bgp all detail", "% BGP not active\n"),
        ("show bgp all", "For address family: VPNv4 Unicast\n"),
        ("show bgp all detail", "For address family: VPNv4 Unicast\n"),
        ("show route-map all", "STATIC routemaps\nDYNAMIC routemaps\n"),
        (
            "show route-map all",
            "STATIC routemaps\nDYNAMIC routemaps\n"
            "Current active dynamic routemaps = 0\n",
        ),
        (
            "show ip arp",
            "Protocol  Address  Age (min)  Hardware Addr  Type  Interface\n",
        ),
        (
            "show isis database",
            "Tag CORE:\nIS-IS Level-1 Link State Database:\n"
            "LSPID  LSP Seq Num  LSP Checksum  LSP Holdtime/Rcvd  ATT/P/OL\n",
        ),
        (
            "show isis neighbors",
            "Tag CORE:\n"
            "System Id  Type  Interface  IP Address  State  Holdtime  Circuit Id\n",
        ),
    ],
)
def test_iosxe_empty_output(runtime: Muninn, command: str, reply: str) -> None:
    """Recognize inactive BGP and tables without rows."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xe", command, reply)


@pytest.mark.parametrize("extra", ["garbage\n", "% Invalid input detected\n"])
def test_iosxr_other_text_still_fails_to_parse(runtime: Muninn, extra: str) -> None:
    """Text beyond the known reply is not silently treated as empty."""
    with pytest.raises(ParseError):
        runtime.parse(
            "ios-xr", "show isis neighbors", "No IS-IS instances found\n" + extra
        )


def test_other_systems_are_unaffected(runtime: Muninn) -> None:
    """The IOS-XR replies mean nothing on other systems."""
    with pytest.raises(ParseError):
        runtime.parse("ios-xe", "show version", "No IS-IS instances found\n")


def test_long_whitespace_is_matched_quickly(runtime: Muninn) -> None:
    """Blank space around the output doesn't slow the check down."""
    output = TIMESTAMP + " \n" * 5000 + "garbage\n"
    start = time.perf_counter()
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", "show isis neighbors", output)
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", "show isis neighbors", " \n" * 5000 + "garbage\n")
    assert time.perf_counter() - start < 1
