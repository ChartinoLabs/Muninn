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
        ("show bgp instances", "% BPM not active"),
        ("show bgp neighbors", "% BGP not running"),
        ("show bgp all all process", "BGP Process Information:"),
        ("show bgp vrf all neighbors", "VRF: RED\n--------\nVRF: BLUE\n--------"),
        (
            "show bgp instances",
            "Number of BGP instances: 0\n\n"
            "ID  Placed-Grp  Name  AS  VRFs    Address Families\n---------------",
        ),
        (
            "show bgp neighbor brief",
            "Neighbor         Spk    AS  Description     Up/Down  NBRState",
        ),
        ("show bgp l2vpn vpls", "% BGP not running"),
        (
            "show bgp ipv4 labeled-unicast summary",
            "BGP table state: Active\n"
            "Process RcvTblVer bRIB/RIB LabelVer ImportVer SendTblVer StandbyVer",
        ),
        ("show bgp l2vpn vpls", "Network  Next Hop   Rcvd Label  Local Label"),
        (
            "show bgp vrf RED ipv4 unicast",
            "BGP VRF RED, state: Active\n"
            "   Network   Next Hop  Metric LocPrf Weight Path\n"
            "Processed 0 prefixes, 0 paths",
        ),
        (
            "show bgp l2vpn vpws summary",
            "Neighbor Spk AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down St/PfxRcd",
        ),
        ("show rsvp session", "% RSVP is not running"),
        ("show rsvp neighbors", "Not running"),
        ("show mpls traffic-eng tunnels", "Not active"),
        ("show rsvp neighbors", "Interface Neighbor Interface"),
        (
            "show mpls traffic-eng tunnels",
            "Displayed 0 (of 0) heads, 0 (of 0) midpoints, 0 (of 0) tails\n"
            "Displayed 0 up, 0 down, 0 recovering, 0 recovered heads",
        ),
        ("show mpls traffic-eng tunnels", "MPLS TE not active"),
        (
            "show rsvp neighbors",
            "Global Neighbor: 10.1.1.1\n Interface Neighbor Interface\n ---- ----",
        ),
        (
            "show rsvp interface",
            "Interface MaxBW (bps) MaxFlow (bps) Allocated (bps) MaxSub (bps)\n"
            " --- --- --- --- ---",
        ),
        (
            "show rsvp session",
            "Type Destination Add DPort Proto/ExtTunID PSBs RSBs Reqs\n"
            "--- -- -- -- -- -- --",
        ),
        ("show mpls traffic-eng tunnels brief", "TUNNEL NAME DESTINATION STATUS STATE"),
        (
            "show mpls traffic-eng tunnels tabular",
            "Tunnel LSP Destination Source Tun FRR LSP Path\n"
            "Name ID Address Address State State Role Prot\n"
            "-- -- -- -- -- -- -- --",
        ),
        ("show mpls ldp summary", "% MPLS LDP is not running"),
        ("show mpls ldp parameters", "LDP Parameters:"),
        ("show mpls ldp neighbor brief", "LDP not active"),
        ("show cef", "Prefix   Next Hop   Interface\n----- ------ -------"),
        (
            "show route vrf all ipv4 bgp",
            "VRF: BLUE\n% No matching routes found\n"
            "VRF: RED\n% No matching routes found",
        ),
        (
            "show mpls forwarding tunnels",
            "Tunnel Outgoing Outgoing Next Hop Bytes\n"
            "Name Label Interface Switched\n---- -------- --- --- ---",
        ),
        (
            "show mpls forwarding",
            "Local Outgoing Prefix Outgoing Next Hop Bytes\n"
            "Label Label or ID Interface Switched\n--- ---- ---- --- --- ---",
        ),
        ("show l2vpn bridge-domain", "% L2VPN is not running"),
        ("show evpn evi", "EVPN process not active"),
        ("show evpn evi", "VPN-ID Encap Bridge Domain Type"),
        ("show l2vpn forwarding location 0/RP0/CPU0", "Segment 1 Segment 2 State"),
        (
            "show l2vpn forwarding location 0/RP0/CPU0",
            "% L2VPN forwarding not running.",
        ),
        (
            "show evpn evi vpn-id 999 detail",
            "VPN-ID Encap Bridge Domain Type\n-- -- -- --",
        ),
        (
            "show l2vpn forwarding location 0/RP0/CPU0",
            "Segment 1 Segment 2 State\n-- -- --",
        ),
        (
            "show controllers Gi0/0/0/0 stats",
            "Statistics for interface GigabitEthernet0/0/0/0 (cached values):\n"
            "\n"
            "Ingress:\n",
        ),
        (
            "show isis topology summary",
            "IS-IS CORE IS Topology Summary IPv4 Unicast\n"
            "L1 L2\n"
            "Reach UnReach Total/All Reach UnReach Total/All\n"
            "In Top In Top\n"
            "------- ------- ------------- ------- ------- -------------\n",
        ),
        (
            "show isis instance CORE adjacency detail",
            "IS-IS CORE Level-1 adjacencies:\n"
            "System Id Interface SNPA State Hold Changed NSF IPv4 IPv6\n"
            "BFD BFD\n",
        ),
        (
            "show isis database",
            "IS-IS CORE (Level-1) Link State Database\n"
            "LSPID LSP Seq Num LSP Checksum LSP Holdtime/Rcvd ATT/P/OL\n",
        ),
        (
            "show isis segment-routing label table",
            "IS-IS CORE IPv4 Unicast IS Label Table\n"
            "\n"
            "Label Prefix Algorithm Interface\n"
            "---------- ---------------- --------- ---------\n",
        ),
        (
            "show cdp neighbors",
            "Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge\n"
            "S - Switch, H - Host, I - IGMP, r - Repeater\n"
            "\n"
            "Device ID Local Intrfce Holdtme Capability Platform Port ID\n",
        ),
        (
            "show bundle brief",
            "Name | IG | State | LACP | BFD | Links | Local b/w, |\n"
            "| | | | | act/stby/cfgd | kbps |\n"
            "-------|----------|---------------|------|-----|---------------|------------|\n",
        ),
        (
            "show ssh server",
            "---------------------\nSSH Server Parameters\n---------------------\n",
        ),
        ("show cdp", "% CDP is not running\n"),
        ("show cdp interface", "CDP is not enabled\n"),
        ("show cdp neighbors detail", "CDP not active\n"),
        (
            "show isis adjacency CORE detail",
            "Requested neighbor name 'CORE' not found in hostname table of IS-IS CORE\n"
            "\n"
            "\n"
            "Requested neighbor name 'CORE' not found in "
            "hostname table of IS-IS EDGE\n",
        ),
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
