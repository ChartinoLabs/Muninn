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
        (
            "show bgp instance all vrf default ipv4 unicast",
            "\nBGP instance 0: 'default'\n"
            "=========================\n"
            "% None of the requested address families are configured"
            " for instance 'default'(40600)\n",
        ),
        ("show route ipv4 isis", "% No matching routes found\n"),
        ("show mpls interfaces", "\n"),
        (
            "show rpl route-policy UNUSED references",
            "\n No references to this set or policy were found\n",
        ),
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
        (
            "show ip bgp",
            "Network          Next Hop            Metric LocPrf Weight Path",
        ),
        ("show bgp vpnv6 unicast vrf BLUE summary", "% Unknown VRF"),
        ("show bgp vpnv6 unicast vrf BLUE summary", "% BGP not active"),
        (
            "show bgp vpnv6 unicast vrf BLUE summary",
            "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd",
        ),
        (
            "show ip arp vrf BLUE",
            "Protocol Address Age (min) Hardware Addr Type Interface\n"
            "<redacted>\n<redacted>",
        ),
        ("show bgp all detail", "% BGP not running"),
        ("show isis database", "% IS-IS not running"),
        ("show spanning-tree mst", "% Switch is not in mst mode"),
        (
            "show spanning-tree vlan 1002",
            "Spanning tree instance(s) for vlan 1002 does not exist.",
        ),
        (
            "show spanning-tree interface Port-channel2",
            "no spanning tree info available for Port-channel2",
        ),
        ("show vlans", "No Virtual LANs configured."),
        (
            "show udld neighbors",
            "Port  Device Name  Device ID  Port ID  Neighbor State\n"
            "---- --- --- --- ---\n"
            "Total number of bidirectional entries displayed: 0",
        ),
        ("show interfaces trunk", "Port   Mode  Encapsulation Status Native vlan"),
        (
            "show interfaces counters",
            "Port InOctets InUcastPkts InMcastPkts InBcastPkts",
        ),
        ("show interfaces status", "Port Name Status Vlan Duplex Speed Type"),
        ("show errdisable detect", "ErrDisable Reason Detection Mode\n--- --- ---"),
        (
            "show ip dhcp snooping binding",
            "MacAddress IpAddress Lease(sec) Type VLAN Interface",
        ),
        ("show lldp", "Global LLDP Information:"),
        ("show cdp interface", "% CDP is not running"),
        ("show cdp interface", "% CDP is not enabled"),
        ("show udld", "Not active"),
        ("show netconf-yang sessions", "There are no active sessions"),
        ("show platform", "Slot   Type   State   Insert time (ago)\n--- --- --- ---"),
        (
            "show platform resources",
            "**State Acronym: H - Healthy, W - Warning, C - Critical\n"
            "Resource   Usage   Max   Warning   Critical   State\n------------",
        ),
        (
            "show platform software audit summary",
            "===========\nAUDIT LOG ON ACTIVE\n-------------",
        ),
        (
            "show processes cpu",
            "PID Runtime(ms) Invoked uSecs 5Sec 1Min 5Min TTY Process",
        ),
        (
            "show processes memory platform sorted",
            "Pid Text Data Stack Dynamic RSS Name\n---------",
        ),
        ("show boot system", "Current Boot Variables:\nBoot Variables on next reload:"),
        ("show archive config differences", "!Contextual Config Diffs:"),
        ("show file systems", "File Systems:\n\nSize(b) Free(b) Type Flags Prefixes"),
        (
            "show netconf-yang sessions",
            "The process for the command is not responding or is otherwise unavailable",
        ),
        ("show netconf-yang sessions", "% NETCONF-YANG is not active"),
        ("show netconf-yang datastores", "NETCONF-YANG not running"),
        (
            "show license summary",
            "Account Information:\n"
            "  Smart Account: <none>\n"
            "  Virtual Account: <none>\n"
            "\n"
            "License Usage:\n"
            "  License                 Entitlement Tag               Count Status\n"
            "  ----------------------\n"
            "  No licenses in use",
        ),
        (
            "show line",
            "   Tty Line Typ     Tx/Rx    A Modem  Roty AccO AccI  Uses  Noise"
            " Overruns  Int",
        ),
        (
            "show users wide",
            "Line   User\nInterface    User   Mode   Idle  Peer Address",
        ),
        (
            "show platform hardware qfp active datapath utilization summary",
            "  CPP 0:                     5 secs        1 min        5 min    "
            "   60 min",
        ),
        (
            "show ip sla summary",
            "IPSLAs Latest Operation Summary\n"
            "Codes: * active, ^ inactive, ~ pending\n"
            "All Stats are in milliseconds. Stats with u are in microseconds\n"
            "\n"
            "ID Type Destination Stats Return Last\n"
            " Code Run\n"
            "------------------------------",
        ),
        (
            "show ip pim vrf management interface",
            "% Multicast not enabled for vrf management",
        ),
        (
            "show ip pim vrf RED interface",
            "\nAddress Interface Ver/ Nbr Query DR DR\n Mode Count Intvl Prior",
        ),
        (
            "show ip pim vrf RED neighbor",
            "PIM Neighbor Table\n"
            "Mode: B - Bidir Capable, DR - Designated Router, N - Default DR"
            " Priority,\n"
            " P - Proxy Capable, S - State Refresh Capable, G - GenID"
            " Capable,\n"
            " L - DR Load-balancing Capable\n"
            "Neighbor Interface Uptime/Expires Ver DR\n"
            "Address Prio/Mode",
        ),
        (
            "show ntp associations",
            "address ref clock st when poll reach delay offset disp\n"
            "* sys.peer, # selected, + candidate, - outlyer, x falseticker, "
            "~ configured",
        ),
        (
            "show ipv6 eigrp neighbors",
            "EIGRP-IPv6 Neighbors for AS(42)\n"
            "H Address Interface Hold Uptime SRTT RTO Q Seq\n"
            "  (sec) (ms) Cnt Num",
        ),
        (
            "show ipv6 eigrp topology",
            "EIGRP-IPv6 Topology Table for AS(42)/ID(10.10.10.1)\n"
            "Codes: P - Passive, A - Active, U - Update, Q - Query, R - Reply,\n"
            "       r - reply Status, s - sia Status",
        ),
        ("show ntp status", "%NTP is not enabled."),
        ("show ipv6 eigrp neighbors", "EIGRP-IPv6 Neighbors for AS(42)"),
        ("show ipv6 eigrp neighbors", "Not running"),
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
    """Recognize inactive features and tables without rows."""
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


@pytest.mark.usefixtures("steady_timing")
def test_long_whitespace_is_matched_quickly(runtime: Muninn) -> None:
    """Blank space around the output doesn't slow the check down."""
    output = TIMESTAMP + " \n" * 5000 + "garbage\n"
    start = time.perf_counter()
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", "show isis neighbors", output)
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", "show isis neighbors", " \n" * 5000 + "garbage\n")
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize(
    ("command", "reply"),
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
        ("show debug condition", "% No conditions found"),
        ("show cdp", "% CDP is not running"),
        ("show lldp", "LLDP not active"),
        ("show aaa servers", "% No RADIUS servers configured"),
        ("show line", "Tty Typ Tx/Rx A Modem Roty AccO AccI Uses Noise Overruns Int"),
        ("show hosts", "Host Port Flags Age Type Address(es)"),
        (
            "show ntp associations",
            "address ref clock st when poll reach delay offset disp",
        ),
        ("show vrf", "Name     Default RD    Protocols   Interfaces"),
        (
            "show ip interface brief",
            "Interface    IP-Address    OK? Method Status Protocol",
        ),
        ("show aaa method-lists accounting", "acct queue=AAA_ML_ACCT_SHELL"),
    ],
)
def test_ios_empty(runtime: Muninn, command: str, reply: str) -> None:
    """Treat inactive features and header-only replies as empty."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios", command, reply)


@pytest.mark.parametrize(
    ("os_name", "command", "reply", "vrf"),
    [
        (
            "ios-xe",
            "show ip route isis",
            "Codes: L - local, C - connected\n       i - IS-IS\n\n"
            "Gateway of last resort is not set",
            "default",
        ),
        (
            "ios-xe",
            "show ip route vrf BLUE",
            "Routing Table: BLUE\nGateway of last resort is not set",
            "BLUE",
        ),
        (
            "ios",
            "show ip route vrf BLUE",
            "Routing Table: BLUE\nGateway of last resort is not set",
            "BLUE",
        ),
    ],
)
def test_empty_routing_table(
    runtime: Muninn, os_name: str, command: str, reply: str, vrf: str
) -> None:
    """A routing table with no routes returns an empty table."""
    assert runtime.parse(os_name, command, reply) == {"vrf": vrf, "routes": {}}


@pytest.mark.parametrize(
    ("command", "reply", "expected"),
    [
        ("show spanning-tree", "No spanning tree instance exists.", {"instances": {}}),
        (
            "show etherchannel summary",
            "Number of channel-groups in use: 0\nNumber of aggregators: 0\n"
            "Group  Port-channel  Protocol    Ports\n------+-------------+-----",
            {"num_channel_groups": 0, "num_aggregators": 0, "port_channels": {}},
        ),
        (
            "show cdp neighbors",
            "Device ID Local Intrfce Holdtme Capability Platform Port ID\n"
            "Total cdp entries displayed : 0",
            {"neighbors": {}, "total_entries": 0},
        ),
        (
            "show lldp neighbors",
            "Device ID Local Intf Hold-time Capability Port ID\n"
            "Total entries displayed: 0",
            {"neighbors": {}, "total_entries": 0},
        ),
    ],
)
def test_ios_explicit_zero(
    runtime: Muninn, command: str, reply: str, expected: dict[str, object]
) -> None:
    """Return an empty table when the CLI output reports zero entries."""
    assert runtime.parse("ios", command, reply) == expected


def test_netconf_zero_sessions(runtime: Muninn) -> None:
    """A session table that reports zero sessions returns an empty table."""
    reply = (
        "R: Global-lock on running datastore\n"
        "C: Global-lock on candidate datastore\n"
        "S: Global-lock on startup datastore\n"
        "\n"
        "Number of sessions : 0\n"
        "\n"
        "session-id  transport    username             source-host        "
        "    global-lock\n"
        "-----------------------"
    )
    for text in (reply, "Number of sessions : 0"):
        assert runtime.parse("ios-xe", "show netconf-yang sessions", text) == {
            "session_count": 0,
            "sessions": {},
        }


def test_iosxe_inactive_status(runtime: Muninn) -> None:
    """Keep the disabled state for a command that reports it."""
    assert runtime.parse("ios-xe", "show cdp", "% CDP is not enabled") == {
        "cdp_enabled": False,
    }


@pytest.mark.parametrize(
    "reply",
    [
        "% Unknown VRF",
        "% BGP not active",
        "% CDP is not enabled",
        "% IS-IS not running",
        "Gateway of last resort is not set",
        "Network Next Hop Metric LocPrf Weight Path",
        "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd",
    ],
)
def test_iosxe_command_specific_replies(runtime: Muninn, reply: str) -> None:
    """Unrelated commands must still reject these replies as malformed."""
    with pytest.raises(ParseError):
        runtime.parse("ios-xe", "show version", reply)
