"""Whole replies captured from devices where the feature has nothing to report.

IOS: IOSv 15.9(3)M8, except the multicast routes, from an
IOSvL2 switch. IOS-XR: XRv 9000 7.11.1. IOS-XE: C8000V 17.15.1a, except the
NVE headings, whose release and blank lines were not recorded, the switch tables,
whose release was not recorded, and the tracker headings and multicast, MPLS, EVPN, VRRP
and HSRP delay replies, from an SD-WAN edge on 17.15.4c.
The MPLS L2 transport and VRRPv2 headings are from a C8000V on 17.15.1a.
IGMP snooping groups and table maps: Catalyst 9000v 17.18.2, and snooping groups
with sources, VLAN MTU and license usage from the SD-WAN edge.
The first eleven replies are captures from Genie and ntc-templates.
"""

import time

import pytest

from muninn import (
    CommandRejectedError,
    EmptyOutputError,
    FeatureNotEnabledError,
    Muninn,
    ParseError,
)

REPLIES = [
    # ShowBgpNeighborsAdvertisedCount/cli/empty/empty_neighbor_not_found_output.txt
    (
        "iosxr",
        "show bgp ipv4 unicast neighbors 10.156.17.25 advertised-count",
        EmptyOutputError,
        "Fri Sep  2 16:15:16.482 UTC\n% Neighbor not found\n",
    ),
    (
        "iosxe",
        "show platform hardware qfp active feature alg statistics sip l7data "
        "callid call-id-1",
        EmptyOutputError,
        "Cannot find any l7data match this callid\n",
    ),
    (
        "eos",
        "show environment power",
        EmptyOutputError,
        "% There seem to be no power supplies connected.\n",
    ),
    (
        "eos",
        "show port-channel summary",
        EmptyOutputError,
        "Flags                                                              \n"
        "--------------------------- --------------------------------"
        " -------------------------\n"
        "   a - LACP Active             p - LACP Passive             "
        " * - static fallback      \n"
        "   F - Fallback enabled        f - Fallback configured      "
        " ^ - individual fallback  \n"
        "   U - In Use                  D - Down                     "
        "                          \n"
        "   + - In-Sync                 - - Out-of-Sync              "
        " i - incompatible with agg\n"
        "   P - bundled in Po           s - suspended                "
        " G - Aggregable           \n"
        "   I - Individual              S - ShortTimeout             "
        " w - wait for agg         \n"
        "   C - Transmit disabled       M - Exceeds maximum weight   "
        "                          \n"
        "  E - Inactive. The number of configured port channels excee"
        "ds the config limit\n"
        "\n"
        "Number of channels in use: 0\n"
        "Number of aggregators: 0\n"
        "\n"
        "   Port-Channel       Protocol    Ports\n"
        "------------------ -------------- -----\n",
    ),
    (
        "ios",
        "show ip vrf interfaces",
        EmptyOutputError,
        "Interface              IP-Address      VRF                  "
        "            Protocol\n",
    ),
    (
        "iosxe",
        "show flow monitor MONITOR_IN cache",
        EmptyOutputError,
        "% Flow Monitor: 'MONITOR_IN' has no cache.\n",
    ),
    (
        "iosxe",
        "show ip cef",
        FeatureNotEnabledError,
        "%IPv4 CEF not running\n",
    ),
    (
        "iosxe",
        "show ip mfib vrf red",
        EmptyOutputError,
        "(172.168.1.3,232.64.64.1) entry not found\n",
    ),
    (
        "iosxe",
        "show isis hostname",
        EmptyOutputError,
        "\n"
        "#show isis hostname        \n"
        "Level  System ID      Dynamic Hostname  (default)\n"
        "    \n",
    ),
    (
        "iosxe",
        "show switch",
        EmptyOutputError,
        "Chassis/Stack Mac Address : 0000.0000.0000 - Foreign Mac Address\n"
        "Mac persistency wait time: Indefinite\n"
        "                                             H/W   Current\n"
        "Switch#   Role    Mac Address     Priority Version  State \n"
        "------------------------------------------------------------"
        "-------------------------\n",
    ),
    (
        "iosxr",
        "show cdp",
        FeatureNotEnabledError,
        "RP/0/RSP0/CPU0:P-9001-1#show cdp\n\n% CDP is not enabled \n",
    ),
    (
        "iosxr",
        "show controllers FourHundredGigE0/0/0/33",
        EmptyOutputError,
        "show controllers FourHundredGigE0/0/0/33\n"
        "Tue Mar 17 01:13:07.697 UTC\n"
        "Command not supported on this interface\n",
    ),
    (
        "alcatel_aos",
        "show port-security",
        EmptyOutputError,
        "No Port Security is configured in the system.\n\n",
    ),
    (
        "iosxe",
        "show logging onboard rp standby clilog detail",
        EmptyOutputError,
        ("-" * 80 + "\n")
        + "CLI LOGGING SUMMARY INFORMATION\n"
        + "-" * 80
        + "\nCOUNT COMMAND\n"
        + "-" * 80
        + "\nNo summary data to display\n"
        + ("-" * 80 + "\n") * 2
        + "CLI LOGGING CONTINUOUS INFORMATION\n"
        + "-" * 80
        + "\nMM/DD/YYYY HH:MM:SS COMMAND\n"
        + "-" * 80
        + "\n\nNo continuous data\n"
        + "-" * 80,
    ),
    (
        "iosxe",
        "show post switch 1",
        EmptyOutputError,
        "Stored system POST messages:\n\nSwitch 1\n---------\nNo POST information",
    ),
    (
        "vrp",
        "display eth-trunk",
        EmptyOutputError,
        "Info: No valid trunk in the system.",
    ),
    ("asa", "show crypto ikev2 sa", EmptyOutputError, "\nThere are no IKEv2 SAs\n"),
    ("junos", "monitor interface traffic", EmptyOutputError, "\n\n{master}"),
    ("juniper_junos", "show log messages", EmptyOutputError, "\n\n\n\n{master}"),
    (
        "juniper_junos",
        "file list filename999",
        EmptyOutputError,
        "\n        root@junos_vmx1> file list filename999\n"
        "        /root/filename999: No such file or directory\n        ",
    ),
    (
        "juniper_junos",
        "show chassis alarms",
        EmptyOutputError,
        "No alarms currently active\n\n",
    ),
    (
        "ios-xr",
        "show rip database",
        EmptyOutputError,
        "Thu Dec 24 16:49:34.368 UTC\n\nNo routes in the RIP database to show\n",
    ),
    (
        "ios-xr",
        "show rip database",
        EmptyOutputError,
        "Thu Dec 24 16:49:34.368 UTC\n\nRoutes held in RIP's topology database:\n",
    ),
    (
        "ios-xr",
        "show rip ipv6 database",
        EmptyOutputError,
        "Thu Dec 24 16:49:34.368 UTC\n\nRoutes held in RIP's topology database:\n",
    ),
    (
        "ios-xr",
        "show rip ipv6 interface",
        EmptyOutputError,
        "Thu Dec 24 19:23:37.921 UTC\n\nNo interfaces to show",
    ),
    (
        "ios-xr",
        "show lpts pifib hardware police location 0/RP0/CPU0",
        EmptyOutputError,
        "Thu Dec 24 16:41:48.569 UTC\nThis command is only supported on LC\n",
    ),
    (
        "ios-xe",
        "show ip igmp snooping groups",
        EmptyOutputError,
        "Flags: I -- IGMP snooping, S -- Static, P -- PIM snooping, A -- ASM "
        "mode\n"
        "       E -- EVPN sync\n"
        "\n"
        "Vlan      Group/source             Type        Version     Port List"
        "\n"
        "--------------------------------------------------------------------"
        "---\n"
        "\n",
    ),
    (
        "ios-xe",
        "show vlan mtu",
        EmptyOutputError,
        "\n"
        "VLAN    SVI_MTU    MinMTU(port)      MaxMTU(port)     MTU_Mismatch\n"
        "---- ------------- ----------------  ---------------  ------------\n",
    ),
    (
        "ios-xe",
        "show license usage",
        EmptyOutputError,
        "Device is in Controller mode\nCheck in the Controller for Information\n\n\n",
    ),
    (
        "ios-xe",
        "show environment power",
        EmptyOutputError,
        "SW  PID                 Serial#     Status           Sys Pwr"
        "  PoE Pwr  Watts\n"
        "--  ------------------  ----------  ---------------  -------"
        "  -------  -----",
    ),
    (
        "ios-xe",
        "show xconnect all",
        EmptyOutputError,
        "Legend:    XC ST=Xconnect State  S1=Segment1 State  S2=Segme"
        "nt2 State\n"
        "  UP=Up       DN=Down            AD=Admin Down      IA=Inact"
        "ive\n"
        "  SB=Standby  HS=Hot Standby     RV=Recovering      NH=No Ha"
        "rdware\n"
        "\n"
        "XC ST  Segment 1                         S1 Segment 2       "
        "                  S2\n"
        "------+---------------------------------+--+----------------"
        "-----------------+--",
    ),
    (
        "ios-xe",
        "show ip igmp groups detail",
        EmptyOutputError,
        "Flags: L - Local, U - User, SG - Static Group, VG - Virtual "
        "Group,\n"
        "       SS - Static Source, VS - Virtual Source,\n"
        "       Ac - Group accounted towards access control limit\n",
    ),
    (
        "ios-xe",
        "show ipv6 pim neighbor",
        EmptyOutputError,
        "No neighbors found.",
    ),
    (
        "ios",
        "show ip mroute",
        EmptyOutputError,
        "IP Multicast Forwarding is not enabled.\n"
        "IP Multicast Routing Table\n"
        "Flags: D - Dense, S - Sparse, B - Bidir Group, s - SSM Group, C - Co"
        "nnected,\n"
        "       L - Local, P - Pruned, R - RP-bit set, F - Register flag,\n"
        "       T - SPT-bit set, J - Join SPT, M - MSDP created entry, E - Ex"
        "tranet,\n"
        "       X - Proxy Join Timer Running, A - Candidate for MSDP Advertis"
        "ement,\n"
        "       U - URD, I - Received Source Specific Host Report, \n"
        "       Z - Multicast Tunnel, z - MDT-data group sender, \n"
        "       Y - Joined MDT-data group, y - Sending to MDT-data group, \n"
        "       G - Received BGP C-Mroute, g - Sent BGP C-Mroute, \n"
        "       N - Received BGP Shared-Tree Prune, n - BGP C-Mroute suppress"
        "ed, \n"
        "       Q - Received BGP S-A Route, q - Sent BGP S-A Route, \n"
        "       V - RD & Vector, v - Vector, p - PIM Joins on route, \n"
        "       x - VxLAN group\n"
        "Outgoing interface flags: H - Hardware switched, A - Assert winner, "
        "p - PIM Join\n"
        " Timers: Uptime/Expires\n"
        " Interface state: Interface, Next-Hop or VCD, State/Mode\n",
    ),
    (
        "ios-xe",
        "show ip igmp snooping groups",
        EmptyOutputError,
        "Flags: I -- IGMP snooping, S -- Static, E -- EVPN sync\n"
        "\n"
        "Vlan      Group                    Type        Version     Port List"
        "\n"
        "--------------------------------------------------------------------"
        "---\n",
    ),
    (
        "ios-xe",
        "show table-map",
        EmptyOutputError,
        "No table maps configured.\n",
    ),
    (
        "ios-xe",
        "show ip mroute",
        EmptyOutputError,
        "IP Multicast Routing Table\n"
        "Flags: D - Dense, S - Sparse, B - Bidir Group, s - SSM Group, C - Co"
        "nnected,\n"
        "       L - Local, P - Pruned, R - RP-bit set, F - Register flag,\n"
        "       T - SPT-bit set, J - Join SPT, M - MSDP created entry, E - Ex"
        "tranet,\n"
        "       X - Proxy Join Timer Running, A - Candidate for MSDP Advertis"
        "ement,\n"
        "       U - URD, I - Received Source Specific Host Report, \n"
        "       Z - Multicast Tunnel, z - MDT-data group sender, \n"
        "       Y - Joined MDT-data group, y - Sending to MDT-data group, \n"
        "       G - Received BGP C-Mroute, g - Sent BGP C-Mroute, \n"
        "       N - Received BGP Shared-Tree Prune, n - BGP C-Mroute suppress"
        "ed, \n"
        "       Q - Received BGP S-A Route, q - Sent BGP S-A Route, \n"
        "       V - RD & Vector, v - Vector, p - PIM Joins on route, \n"
        "       x - VxLAN group, c - PFP-SA cache created entry, \n"
        "       * - determined by Assert, # - iif-starg configured on rpf int"
        "f, \n"
        "       e - encap-helper tunnel flag, l - LISP decap ref count contri"
        "butor\n"
        "Outgoing interface flags: H - Hardware switched, A - Assert winner, "
        "p - PIM Join\n"
        "                          t - LISP transit group\n"
        " Timers: Uptime/Expires\n"
        " Interface state: Interface, Next-Hop or VCD, State/Mode\n"
        "\n"
        "IP Multicast Forwarding is not enabled.\n",
    ),
    (
        "ios-xe",
        "show ip mfib",
        EmptyOutputError,
        "IPv4 Multicast Default Forwarding Table not found\n",
    ),
    (
        "ios-xe",
        "show ip igmp groups",
        EmptyOutputError,
        "IGMP Connected Group Membership\n"
        "Group Address    Interface                Uptime    Expires   Last R"
        "eporter   Group Accounted\n",
    ),
    (
        "ios-xe",
        "show ip msdp sa-cache",
        EmptyOutputError,
        "MSDP Source-Active Cache - 0 entries\n",
    ),
    (
        "ios-xe",
        "show mpls forwarding-table",
        FeatureNotEnabledError,
        "no MPLS apps enabled or MPLS not enabled on any interfaces\n",
    ),
    (
        "ios-xe",
        "show l2vpn evpn mac",
        EmptyOutputError,
        "MAC Address    EVI   BD    ESI                      Ether Tag  Next "
        "Hop(s)\n"
        "-------------- ----- ----- ------------------------ ---------- -----"
        "----------\n",
    ),
    (
        "ios-xe",
        "show l2vpn evpn mac ip",
        EmptyOutputError,
        "IP Address                              EVI   BD    MAC Address    N"
        "ext Hop(s)\n"
        "--------------------------------------- ----- ----- -------------- -"
        "----------\n",
    ),
    (
        "ios-xe",
        "show vrrp brief",
        EmptyOutputError,
        "Interface          Grp Pri Time  Own Pre State   Master addr     Group addr\n",
    ),
    (
        "ios-xe",
        "show mpls l2transport vc",
        EmptyOutputError,
        "Local intf     Local circuit              Dest address    VC ID      Status\n"
        "-------------  -------------------------- --------------- ---------- "
        "----------\n",
    ),
    (
        "ios-xe",
        "show vrrp brief",
        EmptyOutputError,
        "  Interface          Grp  A-F Pri  Time Own Pre State   Master addr/"
        "Group addr\n",
    ),
    (
        "ios-xe",
        "show standby delay",
        EmptyOutputError,
        "Interface          Minimum Reload\n",
    ),
    (
        "ios-xe",
        "show endpoint-tracker records",
        EmptyOutputError,
        "Record Name                      Endpoint                           "
        "   EndPoint Type Threshold(ms) Multiplier Interval(s) Tracker-Type\n",
    ),
    (
        "ios-xr",
        "show evpn ethernet-segment carving detail",
        EmptyOutputError,
        "Thu Dec 24 14:32:58.627 UTC\n"
        "Legend:\n"
        "  B   - No Forwarders EVPN-enabled,\n"
        "  C   - MAC missing (Backbone S-MAC PBB-EVPN / Grouping ES-MAC vES),\n"
        "  RT  - ES-Import Route Target missing,\n"
        "  E   - ESI missing,\n"
        "  H   - Interface handle missing,\n"
        "  I   - Name (Interface or Virtual Access) missing,\n"
        "  M   - Interface in Down state,\n"
        "  O   - BGP End of Download missing,\n"
        "  P   - Interface already Access Protected,\n"
        "  Pf  - Interface forced single-homed,\n"
        "  R   - BGP RID not received,\n"
        "  S   - Interface in redundancy standby state,\n"
        "  X   - ESI-extracted MAC Conflict\n"
        "  SHG - No local split-horizon-group label allocated\n"
        "  Hp  - Interface blocked on peering complete during HA event\n"
        "  Rc  - Recovery timer running during peering sequence\n"
        "\n"
        "Ethernet Segment Id      Interface                          "
        "Nexthops            \n"
        "------------------------ ---------------------------------- "
        "--------------------\n",
    ),
    (
        "ios-xr",
        "show evpn internal-label",
        EmptyOutputError,
        "Thu Dec 24 14:32:58.870 UTC\n"
        "\n"
        "VPN-ID     Encap  Ethernet Segment Id         EtherTag     Label   \n"
        "---------- ------ --------------------------- ----------   --------\n",
    ),
    (
        "ios-xr",
        "show eigrp ipv4 neighbors",
        FeatureNotEnabledError,
        "Thu Dec 24 00:03:43.915 UTC\n\n% EIGRP: EIGRP not configured\n",
    ),
    (
        "ios-xr",
        "show eigrp ipv4 neighbors detail",
        FeatureNotEnabledError,
        "Thu Dec 24 00:03:43.537 UTC\n\n% EIGRP: EIGRP not configured\n",
    ),
    (
        "ios-xr",
        "show msdp statistics peer",
        EmptyOutputError,
        "Thu Dec 24 00:03:43.737 UTC\nNo matching entry found\n",
    ),
    (
        "ios-xe",
        "show endpoint-tracker static-route",
        EmptyOutputError,
        "Tracker Name                   Status          RTT in msec     Probe ID\n",
    ),
    (
        "ios-xe",
        "show endpoint-tracker tracker-group",
        EmptyOutputError,
        "Tracker Name                     Element trackers name              "
        "Address Family   Status                       RTT in msec      "
        "Probe ID       \n",
    ),
    (
        "ios-xe",
        "show vlan private-vlan",
        EmptyOutputError,
        "\n"
        "Primary Secondary Type              Ports\n"
        "------- --------- ----------------- "
        "------------------------------------------\n",
    ),
    (
        "ios-xe",
        "show storm-control",
        EmptyOutputError,
        "Key: U - Unicast, B - Broadcast, M - Multicast, UU - Unknown Unicast\n"
        "Interface       Filter State        Upper        Lower        Current  "
        "    Action   Type\n"
        "---------       -------------       ---------    ---------    "
        "---------   --------  ----\n",
    ),
    (
        "ios-xe",
        "show ip verify source",
        EmptyOutputError,
        "Interface  Filter-type  Filter-mode  IP-address       Mac-address      "
        "  Vlan        EFP ID\n"
        "---------  -----------  -----------  ---------------  "
        "-----------------  ----------  ----------\n",
    ),
    (
        "ios-xe",
        "show interfaces transceiver detail",
        EmptyOutputError,
        "No transceiver present\n",
    ),
    (
        "ios",
        "show isis neighbors",
        EmptyOutputError,
        "\nTag LAB:\n"
        "System Id       Type Interface     IP Address      "
        "State Holdtime Circuit Id\n",
    ),
    (
        "ios",
        "show ip eigrp neighbors",
        EmptyOutputError,
        "EIGRP-IPv4 Neighbors for AS(100)\n",
    ),
    (
        "ios-xr",
        "show lacp",
        EmptyOutputError,
        "Wed Dec 23 17:48:55.655 UTC\nNo data to retrieve\n",
    ),
    (
        "ios-xr",
        "show evpn ethernet-segment",
        EmptyOutputError,
        "Wed Dec 23 17:48:59.203 UTC\n\n"
        "Ethernet Segment Id      Interface                          "
        "Nexthops            \n"
        "------------------------ ---------------------------------- "
        "--------------------\n",
    ),
    (
        "ios-xr",
        "show lldp",
        FeatureNotEnabledError,
        "Wed Dec 23 16:10:45.846 UTC\n% LLDP is not enabled\n",
    ),
    (
        "ios-xe",
        "show nve vni",
        EmptyOutputError,
        "Interface  VNI        Multicast-group  VNI state  Mode  BD    cfg vrf"
        "                      \n",
    ),
    (
        "ios-xe",
        "show nve vni",
        EmptyOutputError,
        "Interface  VNI        Multicast-group  VNI state  Mode  VLAN  cfg vrf"
        "                      \n",
    ),
    (
        "ios-xe",
        "show nve peers",
        EmptyOutputError,
        "'M' - MAC entry download flag  'A' - Adjacency download flag\n"
        "'4' - IPv4 flag  '6' - IPv6 flag\n"
        "Interface  VNI      Type Peer-IP          RMAC/Num_RTs   eVNI     "
        "state flags UP time\n",
    ),
    (
        "ios-xr",
        "show hsrp",
        EmptyOutputError,
        (
            "Wed Dec 23 15:30:05.596 UTC\n"
            "IPv4 Groups:\n"
            "                        P indicates configured to preempt.\n"
            "                        |\n"
            "Interface      Grp  Pri P State   Active addr     "
            "Standby addr   Group addr    \n"
            "IPv6 Groups:\n"
            "                        P indicates configured to preempt.\n"
            "                        |\n"
            "Interface      Grp  Pri P State   Active addr     "
            "Standby addr   Group addr    \n"
        ),
    ),
    (
        "ios-xr",
        "show isis segment-routing srv6 locators",
        EmptyOutputError,
        (
            "Wed Dec 23 15:30:06.560 UTC\n"
            "% No IS-IS instances are configured to run IPv6 Unicast\n"
            "\n"
        ),
    ),
    (
        "ios-xr",
        "show mld interface",
        EmptyOutputError,
        ("Wed Dec 23 15:30:08.373 UTC\nNo interfaces found.\n\n"),
    ),
    (
        "ios-xr",
        "show msdp peer",
        EmptyOutputError,
        ("Wed Dec 23 15:30:08.621 UTC\nPeer not found\n"),
    ),
    (
        "ios-xr",
        "show msdp summary",
        EmptyOutputError,
        ("Wed Dec 23 15:30:08.897 UTC\nNo matching entries for Process summary\n"),
    ),
    (
        "ios-xr",
        "show pce ipv4 peer",
        FeatureNotEnabledError,
        ("Wed Dec 23 15:30:12.168 UTC\nPCE process may not be running\n"),
    ),
    (
        "ios-xr",
        "show pce lsp",
        FeatureNotEnabledError,
        ("Wed Dec 23 15:30:12.344 UTC\nPCE process may not be running\n"),
    ),
    (
        "ios-xr",
        "show pim ipv4 group-map",
        EmptyOutputError,
        ("Wed Dec 23 15:30:12.514 UTC\nNo ranges found.\n"),
    ),
    (
        "ios-xr",
        "show pim ipv4 interface",
        EmptyOutputError,
        ("Wed Dec 23 15:30:12.707 UTC\nNo interfaces found for VRF default.\n"),
    ),
    (
        "ios-xr",
        "show pim ipv4 neighbor",
        EmptyOutputError,
        ("Wed Dec 23 15:30:12.929 UTC\nNo neighbors found for VRF default.\n"),
    ),
    (
        "ios-xr",
        "show pim vrf all ipv4 interface detail",
        EmptyOutputError,
        ("Wed Dec 23 15:30:13.111 UTC\nNo PIM VRFs exist\n"),
    ),
    (
        "ios-xr",
        "show static vrf all ipv6 topology detail",
        EmptyOutputError,
        ("Wed Dec 23 15:30:13.918 UTC\n\nNo routes in this topology\n"),
    ),
    (
        "ios-xe",
        "show dmvpn",
        EmptyOutputError,
        (
            "Legend: Attrb --> S - Static, D - Dynamic, I - Incomplete\n"
            "    N - NATed, L - Local, X - No Socket\n"
            "    T1 - Route Installed, T2 - Nexthop-override, B - BGP\n"
            "    C - CTS Capable, I2 - Temporary\n"
            "    # Ent --> Number of NHRP entries with same NBMA peer\n"
            "    NHS Status: E --> Expecting Replies, R --> Responding, W --> Waiting\n"
            "    UpDn Time --> Up or Down Time for a Tunnel\n"
            "============================================================"
            "==============\n"
            "\n"
        ),
    ),
    (
        "ios-xe",
        "show ip pim rp mapping",
        EmptyOutputError,
        ("PIM Group-to-RP Mappings\n\n"),
    ),
]


# Replies that say the CLI could not carry out a valid command.
FAILURES = [
    (
        "iosxe",
        "acm merge bootflash:empty_file.cfg validate",
        "%Error: Invalid file: flash:empty_file.cfg\n",
    ),
    (
        "iosxe",
        "show meraki migration",
        "Error: show meraki migration - No memory left\n",
    ),
    (
        "junos",
        "show system configuration database usage",
        "Cannot proceed, database is currently being modified\n",
    ),
]


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Return a runtime with the built-in parsers."""
    muninn = Muninn()
    muninn.load_builtin_parsers()
    return muninn


@pytest.mark.parametrize(("os", "command", "error", "reply"), REPLIES)
def test_no_entries(
    runtime: Muninn, os: str, command: str, error: type[EmptyOutputError], reply: str
) -> None:
    """Raise the exact exception for each reply."""
    with pytest.raises(EmptyOutputError) as raised:
        runtime.parse(os, command, reply)
    assert type(raised.value) is error


@pytest.mark.parametrize(("os", "command", "error", "reply"), REPLIES)
def test_unrecognized_line_is_an_error(
    runtime: Muninn, os: str, command: str, error: type[EmptyOutputError], reply: str
) -> None:
    """One unfamiliar line keeps the reply from counting as empty."""
    with pytest.raises(ParseError):
        runtime.parse(os, command, reply + "unfamiliar line\n")


@pytest.mark.parametrize(
    ("command", "old", "new"),
    [
        ("show pim ipv4 interface", "default", "RED"),
        ("show pim ipv4 neighbor", "default", "RED"),
        ("show isis segment-routing srv6 locators", "IPv6", "IPv4"),
    ],
)
def test_other_names(runtime: Muninn, command: str, old: str, new: str) -> None:
    """The VRF and address family in a reply can vary."""
    reply = next(reply for _, name, _, reply in REPLIES if name == command)
    assert old in reply
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xr", command, reply.replace(old, new))


@pytest.mark.usefixtures("steady_timing")
@pytest.mark.parametrize("os", ["ios", "ios-xe"])
def test_repeated_headings_are_checked_quickly(runtime: Muninn, os: str) -> None:
    """Many EIGRP headings before an unfamiliar line don't slow the check down."""
    heading = "EIGRP-IPv4 Neighbors for AS(1) H Address x (sec) x Cnt Num "
    table = "EIGRP-IPv4 Neighbors for AS(1)\nH Address x\n (sec) x Cnt Num\n"
    start = time.perf_counter()
    for reply in (heading * 24, table * 24):
        with pytest.raises(ParseError):
            runtime.parse(os, "show ip eigrp neighbors", reply + "unfamiliar line")
    assert time.perf_counter() - start < 1


@pytest.mark.usefixtures("steady_timing")
def test_long_legend_is_checked_quickly(runtime: Muninn) -> None:
    """Indented lines after the legend don't slow the check down."""
    reply = "Legend: Attrb --> S\n" + (" " * 60 + "x\n") * 20 + "unfamiliar line"
    start = time.perf_counter()
    with pytest.raises(ParseError):
        runtime.parse("ios-xe", "show dmvpn", reply)
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize(("os", "command", "reply"), FAILURES)
def test_failed_commands(runtime: Muninn, os: str, command: str, reply: str) -> None:
    """A command that failed is not reported as having no entries."""
    with pytest.raises(CommandRejectedError):
        runtime.parse(os, command, reply)
