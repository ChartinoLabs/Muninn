"""Commands with an argument reach the parser of the plain command."""

import pytest

from muninn.runtime import _shared_builtin_registry

FORMS = [
    ("ios iosxe", "show ip arp", "show ip arp 10.0.0.1"),
    ("ios iosxe", "show ip arp", "show ip arp GigabitEthernet 1/0/1"),
    ("ios iosxe", "show ip arp", "show ip arp vrf 10 10.0.0.1"),
    ("ios iosxe", "show mac address-table", "show mac address-table vlan 10"),
    (
        "ios iosxe",
        "show mac address-table",
        "show mac address-table interface GigabitEthernet 1/0/1",
    ),
    (
        "ios iosxe",
        "show mac address-table",
        "show mac address-table interface GigabitEthernet 1/0/1 vlan 10",
    ),
    (
        "ios iosxe",
        "show mac address-table",
        "show mac address-table address 0011.2233.4455",
    ),
    (
        "iosxe",
        "show mac address-table dynamic",
        "show mac address-table dynamic vlan 10",
    ),
    (
        "iosxe",
        "show mac address-table dynamic",
        "show mac address-table dynamic interface GigabitEthernet 1/0/1",
    ),
    (
        "iosxe",
        "show mac address-table dynamic",
        "show mac address-table dynamic interface GigabitEthernet 1/0/1 vlan 10",
    ),
    (
        "iosxe",
        "show mac address-table dynamic",
        "show mac address-table dynamic address 0011.2233.4455",
    ),
    (
        "ios iosxe",
        "show interfaces switchport",
        "show interfaces GigabitEthernet 1/0/1 switchport",
    ),
    ("iosxe", "show interfaces trunk", "show interfaces GigabitEthernet 1/0/1 trunk"),
    (
        "ios iosxe",
        "show interfaces status",
        "show interfaces GigabitEthernet 1/0/1 status",
    ),
    ("ios iosxe", "show interfaces status", "show interfaces status module 10"),
    (
        "ios iosxe iosxr",
        "show interfaces description",
        "show interfaces GigabitEthernet 1/0/1 description",
    ),
    ("ios iosxe", "show ip bgp neighbors", "show ip bgp neighbors 10.0.0.1"),
    ("ios iosxe", "show ip bgp neighbors", "show ip bgp ipv4 unicast neighbors"),
    (
        "ios iosxe",
        "show ip bgp neighbors",
        "show ip bgp ipv4 unicast neighbors 10.0.0.1",
    ),
    ("ios iosxe", "show ip bgp neighbors", "show ip bgp vpnv4 vrf 10 neighbors"),
    (
        "ios iosxe",
        "show ip bgp neighbors",
        "show ip bgp vpnv4 vrf 10 neighbors 10.0.0.1",
    ),
    ("iosxe iosxr", "show bgp neighbors", "show bgp neighbors 10.0.0.1"),
    ("iosxe", "show bgp neighbors", "show bgp ipv4 unicast neighbors"),
    ("iosxe", "show bgp neighbors", "show bgp ipv4 unicast neighbors 10.0.0.1"),
    ("iosxe", "show bgp neighbors", "show bgp vpnv4 unicast vrf 10 neighbors"),
    ("iosxe", "show bgp neighbors", "show bgp vpnv4 unicast vrf 10 neighbors 10.0.0.1"),
    ("iosxe", "show bgp all neighbors", "show bgp all neighbors 10.0.0.1"),
    ("ios iosxe", "show ip bgp summary", "show ip bgp vpnv4 vrf 10 summary"),
    ("ios iosxe", "show ip bgp summary", "show ip bgp ipv4 unicast summary"),
    (
        "ios iosxe iosxr",
        "show cdp neighbors detail",
        "show cdp neighbors GigabitEthernet 1/0/1 detail",
    ),
    (
        "ios iosxr",
        "show lldp neighbors detail",
        "show lldp neighbors GigabitEthernet 1/0/1 detail",
    ),
    (
        "ios iosxe",
        "show ip ospf neighbor",
        "show ip ospf neighbor GigabitEthernet 1/0/1",
    ),
    ("ios iosxe", "show ip ospf neighbor", "show ip ospf 10 neighbor"),
    (
        "ios iosxe",
        "show ip ospf interface",
        "show ip ospf interface GigabitEthernet 1/0/1",
    ),
    ("ios iosxe", "show ip ospf interface", "show ip ospf 10 interface"),
    ("ios iosxe", "show ip eigrp neighbors", "show ip eigrp vrf 10 neighbors"),
    (
        "ios iosxe",
        "show ip eigrp neighbors",
        "show ip eigrp neighbors GigabitEthernet 1/0/1",
    ),
    (
        "ios iosxe",
        "show ip eigrp neighbors detail",
        "show ip eigrp vrf 10 neighbors detail",
    ),
    (
        "ios iosxe",
        "show ip eigrp interfaces detail",
        "show ip eigrp interfaces detail GigabitEthernet 1/0/1",
    ),
    ("iosxe", "show ip eigrp interfaces", "show ip eigrp vrf 10 interfaces"),
    ("ios iosxe", "show vrf detail", "show vrf detail 10"),
    ("ios iosxe", "show vrf detail", "show ip vrf detail 10"),
    ("iosxe", "show ip protocols", "show ip protocols vrf 10"),
    ("ios iosxe", "show ipv6 route", "show ipv6 route vrf 10"),
    ("iosxe", "show ipv6 interface", "show ipv6 interface GigabitEthernet 1/0/1"),
    ("ios iosxe iosxr", "show ipv6 neighbors", "show ipv6 neighbors vrf 10"),
    ("ios iosxr", "show ipv6 neighbors", "show ipv6 neighbors GigabitEthernet 1/0/1"),
    (
        "iosxe",
        "show crypto ipsec sa",
        "show crypto ipsec sa interface GigabitEthernet 1/0/1",
    ),
    ("iosxe", "show crypto ipsec sa", "show crypto ipsec sa peer 10.0.0.1"),
    (
        "ios iosxe",
        "show bfd neighbors details",
        "show bfd neighbors interface GigabitEthernet 1/0/1 details",
    ),
    (
        "ios iosxe",
        "show bfd neighbors details",
        "show bfd neighbors client ospf details",
    ),
    (
        "ios iosxe",
        "show bfd neighbors details",
        "show bfd neighbors ipv4 10.0.0.1 details",
    ),
    (
        "ios iosxe",
        "show bfd neighbors details",
        "show bfd neighbors ipv6 2001:db8::1 details",
    ),
    ("iosxe", "show ip nhrp", "show ip nhrp vrf 10"),
    ("ios iosxe", "show ip source binding", "show ip source binding vlan 10"),
    (
        "ios iosxe",
        "show ip source binding",
        "show ip source binding interface GigabitEthernet 1/0/1",
    ),
    (
        "ios iosxe",
        "show ip dhcp snooping binding",
        "show ip dhcp snooping binding interface GigabitEthernet 1/0/1",
    ),
    (
        "ios iosxe",
        "show ip dhcp snooping binding",
        "show ip dhcp snooping binding vlan 10",
    ),
    ("ios iosxe", "show ip dhcp binding", "show ip dhcp binding 10.0.0.1"),
    ("iosxe", "show nve peers", "show nve peers peer-ip 10.0.0.1"),
    ("iosxe", "show nve peers", "show nve peers vni 10"),
    ("iosxe", "show nve peers", "show nve peers interface nve 10"),
    ("iosxe", "show nve vni", "show nve vni 10"),
    ("ios iosxe", "show power inline", "show power inline GigabitEthernet 1/0/1"),
    ("ios iosxe", "show power inline", "show power inline module 10"),
    ("iosxe", "show isis flex-algo", "show isis flex-algo 10"),
    ("ios", "show spanning-tree", "show spanning-tree vlan 10"),
    (
        "iosxe",
        "show policy-map interface",
        "show policy-map interface GigabitEthernet 1/0/1",
    ),
    ("ios iosxe", "show etherchannel summary", "show etherchannel 10 summary"),
    ("iosxe", "show device-tracking database", "show device-tracking database vlan 10"),
    (
        "iosxe",
        "show device-tracking database",
        "show device-tracking database interface GigabitEthernet 1/0/1",
    ),
    ("iosxe", "show environment temperature", "show environment temperature all"),
    ("ios iosxe", "show inventory", "show inventory raw"),
    ("ios iosxe", "show ip mroute", "show ip mroute 10.0.0.1"),
    ("iosxe", "show vrrp all", "show vrrp interface GigabitEthernet 1/0/1 all"),
    ("iosxe", "show vrrp brief", "show vrrp interface GigabitEthernet 1/0/1 brief"),
    ("iosxe", "show sdwan omp routes", "show sdwan omp routes vpn 10"),
    ("iosxe", "show sdwan omp routes", "show sdwan omp routes 10.0.0.0/24"),
    (
        "iosxe",
        "show crypto pki certificates verbose",
        "show crypto pki certificates verbose SLA-TrustPoint",
    ),
    (
        "iosxe",
        "show crypto session detail",
        "show crypto session interface GigabitEthernet 1/0/1 detail",
    ),
    (
        "iosxe",
        "show crypto session detail",
        "show crypto session remote 10.0.0.1 detail",
    ),
    ("iosxe", "show crypto ikev2 sa", "show crypto ikev2 sa remote 10.0.0.1"),
    ("iosxe", "show crypto ikev2 sa", "show crypto ikev2 sa local 10.0.0.1"),
    (
        "iosxe",
        "show cts role-based permissions",
        "show cts role-based permissions from 10 to 10",
    ),
    ("iosxe", "show l2vpn evpn mac", "show l2vpn evpn mac vlan 10"),
    ("iosxe", "show l2vpn evpn mac", "show l2vpn evpn mac evi 10"),
    ("iosxe", "show l2vpn evpn mac", "show l2vpn evpn mac bridge-domain 10"),
    ("iosxe", "show l2vpn evpn mac ip", "show l2vpn evpn mac ip vlan 10"),
    ("iosxe", "show l2vpn evpn mac ip", "show l2vpn evpn mac ip evi 10"),
    ("iosxe", "show l2vpn evpn mac ip", "show l2vpn evpn mac ip bridge-domain 10"),
    ("iosxr", "show isis neighbors", "show isis instance 10 neighbors"),
    ("iosxr", "show ospf neighbor", "show ospf 10 neighbor"),
    ("iosxr", "show ospf neighbor", "show ospf vrf 10 neighbor"),
    ("iosxr", "show ospf interface", "show ospf interface GigabitEthernet 1/0/1"),
    ("iosxr", "show ospf interface", "show ospf 10 interface"),
    ("iosxr", "show route ipv4", "show route ipv4 next-hop 10.0.0.1"),
    ("iosxr", "show rsvp session", "show rsvp session destination 10.0.0.1"),
    ("iosxr", "show mpls forwarding", "show mpls forwarding prefix 10.0.0.0/24"),
    ("iosxr", "show hsrp detail", "show hsrp GigabitEthernet 1/0/1 detail"),
    (
        "iosxr",
        "show lldp neighbors detail",
        "show lldp neighbors detail GigabitEthernet 1/0/1",
    ),
]


@pytest.mark.parametrize(
    ("os_name", "plain", "command"),
    [(o, plain, command) for names, plain, command in FORMS for o in names.split()],
)
def test_argument_form_uses_the_plain_parser(
    os_name: str, plain: str, command: str
) -> None:
    """Each form resolves, and to one parser only."""
    registry, _ = _shared_builtin_registry()
    parsers = [
        [c.parser_cls for c in registry.get_parser_candidates(os_name, text)]
        for text in (plain, command)
    ]
    assert parsers[0] == parsers[1]
