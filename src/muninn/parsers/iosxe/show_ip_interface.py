"""Parser for 'show ip interface' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset, output_lines
from muninn.parsers.iosxe._routing import add, blocks
from muninn.patterns import INTERFACE_ARGUMENT, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_interface import ShowIpInterfaceResultWithNulls


TopologyType = Annotated[str, SchemaDoc("Routing topology type, such as unicast.")]
TopologyName = Annotated[str, SchemaDoc("Routing topology name.")]


class VerifySource(TypedDict, total=False):
    """Source verification mode, access list, and drop statistics."""

    reachable_via: str
    acl: str
    verification_drops: int
    suppressed_verification_drops: int
    verification_drop_rate: int


class InterfaceEntry(TypedDict):
    """Schema for a single interface entry from 'show ip interface'."""

    status: str
    line_protocol: str
    vrf: NotRequired[str]
    tunnel_vrf: NotRequired[str]
    policy_route_map: NotRequired[str]
    outgoing_inspection_rule: NotRequired[str]
    inbound_ips_rule: NotRequired[str]
    ip_address: NotRequired[str]
    prefix_length: NotRequired[int]
    broadcast_address: NotRequired[str]
    address_determined_by: NotRequired[str]
    mtu: NotRequired[int]
    helper_addresses: NotRequired[list[str]]
    directed_broadcast_forwarding: NotRequired[bool]
    multicast_groups: NotRequired[list[str]]
    outgoing_common_access_list: NotRequired[str]
    outgoing_access_list: NotRequired[str]
    inbound_common_access_list: NotRequired[str]
    inbound_access_list: NotRequired[str]
    proxy_arp: NotRequired[bool]
    local_proxy_arp: NotRequired[bool]
    security_level: NotRequired[str]
    split_horizon: NotRequired[bool]
    icmp_redirects: NotRequired[str]
    icmp_unreachables: NotRequired[str]
    icmp_mask_replies: NotRequired[str]
    ip_fast_switching: NotRequired[bool]
    ip_flow_switching: NotRequired[bool]
    ip_cef_switching: NotRequired[bool]
    ip_multicast_fast_switching: NotRequired[bool]
    ip_multicast_distributed_fast_switching: NotRequired[bool]
    router_discovery: NotRequired[bool]
    ip_output_packet_accounting: NotRequired[bool]
    ip_access_violation_accounting: NotRequired[bool]
    tcp_ip_header_compression: NotRequired[bool]
    rtp_ip_header_compression: NotRequired[bool]
    probe_proxy_name_replies: NotRequired[bool]
    policy_routing: NotRequired[bool]
    network_address_translation: NotRequired[bool]
    bgp_policy_mapping: NotRequired[bool]
    input_features: NotRequired[list[str]]
    output_features: NotRequired[list[str]]
    ipv4_wccp_redirect_outbound: NotRequired[bool]
    ipv4_wccp_redirect_inbound: NotRequired[bool]
    ipv4_wccp_redirect_exclude: NotRequired[bool]
    ip_clear_dont_fragment: NotRequired[bool]
    ip_verify_source: NotRequired[VerifySource]
    ip_turbo_vectors: NotRequired[list[str]]
    ip_route_cache_flags: NotRequired[list[str]]
    routing_topologies: NotRequired[dict[TopologyType, dict[TopologyName, str]]]
    internet_protocol_processing: NotRequired[str]
    address_negotiation: NotRequired[str]
    secondary_addresses: NotRequired[list[str]]
    peer_address: NotRequired[str]
    unnumbered_interface: NotRequired[str]
    dialer_interface: NotRequired[str]
    proxy_arp_scope: NotRequired[str]
    local_proxy_arp_mode: NotRequired[str]
    nat_domain: NotRequired[str]
    ip_fast_switching_same_interface: NotRequired[str]
    ip_multicast_multilayer_switching: NotRequired[str]
    ip_bridged_flow_creation: NotRequired[str]
    ip_routed_flow_creation: NotRequired[str]
    sampled_netflow: NotRequired[str]
    post_encapsulation_features: NotRequired[list[str]]
    wccp_redirect_outbound: NotRequired[str]
    wccp_redirect_inbound: NotRequired[str]
    wccp_redirect_exclude: NotRequired[str]


class ShowIpInterfaceResult(TypedDict):
    """Schema for 'show ip interface' parsed output."""

    interfaces: dict[InterfaceName, InterfaceEntry]


# "GigabitEthernet2 is up, line protocol is up"
_HEADER_RE = re.compile(
    r"^(?P<interface>\S+)\s+is\s+(?P<status>[^,]+),"
    r"\s+line\s+protocol\s+is\s+(?P<protocol>\S+)\s*$",
    re.IGNORECASE,
)

# "  Internet address is 10.12.0.1/30"
_INTERNET_ADDRESS_RE = re.compile(
    rf"^\s*Internet address is (?P<ip>{IPV4_ADDRESS})/(?P<prefix>\d{{1,2}})\s*$"
)

# "  Broadcast address is 255.255.255.255"
_BROADCAST_ADDRESS_RE = re.compile(
    rf"^\s*Broadcast address is (?P<addr>{IPV4_ADDRESS})\s*$"
)

# "  Address determined by non-volatile memory"
_ADDRESS_DETERMINED_BY_RE = re.compile(r"^\s*Address determined by (?P<source>.+?)\s*$")

# "  MTU is 1500 bytes"
_MTU_RE = re.compile(rf"^\s*MTU is (?P<mtu>{NUMBER}) bytes\s*$")

# "  Helper address is not set", "  Helper address is 10.0.0.1" (may repeat),
# or "  Helper addresses are 10.0.0.1" followed by one address per line
_HELPER_ADDRESS_RE = re.compile(
    rf"^\s*Helper address(?:es)? (?:is|are) (?P<addr>not set|{IPV4_ADDRESS})\s*$"
)

# "                       10.68.56.119" or "      224.0.0.5 224.0.0.6": wrapped
# continuation of the "Helper addresses are" or "Multicast reserved groups
# joined" list on the preceding line
_ADDRESS_CONTINUATION_RE = re.compile(
    rf"^(?P<addrs>{IPV4_ADDRESS}(?:\s+{IPV4_ADDRESS})*)\s*$"
)

# "  Directed broadcast forwarding is disabled"
_DIRECTED_BCAST_RE = re.compile(
    r"^\s*Directed broadcast forwarding is (?P<state>enabled|disabled)\s*$"
)

# "  Multicast reserved groups joined: 224.0.0.5 224.0.0.6"
_MULTICAST_GROUPS_RE = re.compile(
    r"^\s*Multicast reserved groups joined:\s*"
    rf"(?P<groups>(?:{IPV4_ADDRESS}(?:\s+{IPV4_ADDRESS})*)?)$"
)

# '  VPN Routing/Forwarding "RED"'
_VRF_RE = re.compile(r'^\s*VPN Routing/Forwarding\s+"(?P<vrf>[^"]+)"\s*$')

# ACL lines: "  Outgoing access list is not set" / "... is FOO"
_ACL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"^\s*Outgoing Common access list is (?P<value>.+?)\s*$"),
        "outgoing_common_access_list",
    ),
    (
        re.compile(r"^\s*Outgoing access list is (?P<value>.+?)\s*$"),
        "outgoing_access_list",
    ),
    (
        re.compile(r"^\s*Inbound Common access list is (?P<value>.+?)\s*$"),
        "inbound_common_access_list",
    ),
    (
        re.compile(r"^\s*Inbound\s+access list is (?P<value>.+?)\s*$"),
        "inbound_access_list",
    ),
)

# "  Security level is default"
_SECURITY_LEVEL_RE = re.compile(r"^\s*Security level is (?P<level>.+?)\s*$")

# ICMP lines: "  ICMP redirects are always sent"
_ICMP_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"^\s*ICMP redirects are (?P<value>.+?)\s*$"),
        "icmp_redirects",
    ),
    (
        re.compile(r"^\s*ICMP unreachables are (?P<value>.+?)\s*$"),
        "icmp_unreachables",
    ),
    (
        re.compile(r"^\s*ICMP mask replies are (?P<value>.+?)\s*$"),
        "icmp_mask_replies",
    ),
)

# Boolean lines matching "<label> is enabled|disabled"
_BOOLEAN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"^\s*Proxy ARP is (?P<state>enabled|disabled)\s*$"),
        "proxy_arp",
    ),
    (
        re.compile(r"^\s*Local Proxy ARP is (?P<state>enabled|disabled)\s*$"),
        "local_proxy_arp",
    ),
    (
        re.compile(r"^\s*Split horizon is (?P<state>enabled|disabled)\s*$"),
        "split_horizon",
    ),
    (
        re.compile(r"^\s*IP fast switching is (?P<state>enabled|disabled)\s*$"),
        "ip_fast_switching",
    ),
    (
        re.compile(r"^\s*IP Flow switching is (?P<state>enabled|disabled)\s*$"),
        "ip_flow_switching",
    ),
    (
        re.compile(r"^\s*IP CEF switching is (?P<state>enabled|disabled)\s*$"),
        "ip_cef_switching",
    ),
    (
        re.compile(
            r"^\s*IP multicast fast switching is (?P<state>enabled|disabled)\s*$"
        ),
        "ip_multicast_fast_switching",
    ),
    (
        re.compile(
            r"^\s*IP multicast distributed fast switching is "
            r"(?P<state>enabled|disabled)\s*$"
        ),
        "ip_multicast_distributed_fast_switching",
    ),
    (
        re.compile(r"^\s*Router Discovery is (?P<state>enabled|disabled)\s*$"),
        "router_discovery",
    ),
    (
        re.compile(
            r"^\s*IP output packet accounting is (?P<state>enabled|disabled)\s*$"
        ),
        "ip_output_packet_accounting",
    ),
    (
        re.compile(
            r"^\s*IP access violation accounting is (?P<state>enabled|disabled)\s*$"
        ),
        "ip_access_violation_accounting",
    ),
    (
        re.compile(r"^\s*TCP/IP header compression is (?P<state>enabled|disabled)\s*$"),
        "tcp_ip_header_compression",
    ),
    (
        re.compile(r"^\s*RTP/IP header compression is (?P<state>enabled|disabled)\s*$"),
        "rtp_ip_header_compression",
    ),
    (
        re.compile(r"^\s*Probe proxy name replies are (?P<state>enabled|disabled)\s*$"),
        "probe_proxy_name_replies",
    ),
    (
        re.compile(r"^\s*Policy routing is (?P<state>enabled|disabled)\s*$"),
        "policy_routing",
    ),
    (
        re.compile(
            r"^\s*Network address translation is (?P<state>enabled|disabled)\s*$"
        ),
        "network_address_translation",
    ),
    (
        re.compile(r"^\s*BGP Policy Mapping is (?P<state>enabled|disabled)\s*$"),
        "bgp_policy_mapping",
    ),
    (
        re.compile(
            r"^\s*IPv4 WCCP Redirect outbound is (?P<state>enabled|disabled)\s*$"
        ),
        "ipv4_wccp_redirect_outbound",
    ),
    (
        re.compile(
            r"^\s*IPv4 WCCP Redirect inbound is (?P<state>enabled|disabled)\s*$"
        ),
        "ipv4_wccp_redirect_inbound",
    ),
    (
        re.compile(
            r"^\s*IPv4 WCCP Redirect exclude is (?P<state>enabled|disabled)\s*$"
        ),
        "ipv4_wccp_redirect_exclude",
    ),
    (
        re.compile(r"^\s*IP Clear Dont Fragment is (?P<state>enabled|disabled)\s*$"),
        "ip_clear_dont_fragment",
    ),
)

# "  Input features: MCI Check, TCP Adjust MSS"
_INPUT_FEATURES_RE = re.compile(r"^\s*Input features:\s*(?P<features>.+?)\s*$")

# "  Output features: Access List"
_OUTPUT_FEATURES_RE = re.compile(r"^\s*Output features:\s*(?P<features>.+?)\s*$")


_DETAILS = (
    (r"Outgoing inspection rule is (\S+)", "outgoing_inspection_rule"),
    (r"Inbound IPS rule is (\S+)", "inbound_ips_rule"),
    (r'Tunnel VPN Routing/Forwarding "([^"]+)"', "tunnel_vrf"),
    (r"Internet protocol processing (.+)", "internet_protocol_processing"),
    (r"Internet address will be negotiated using (.+)", "address_negotiation"),
    (rf"Peer address is ({IPV4_ADDRESS})", "peer_address"),
    (
        r"IP fast switching on the same interface is (\S+)",
        "ip_fast_switching_same_interface",
    ),
    (
        r"IP multicast multilayer switching is (\S+)",
        "ip_multicast_multilayer_switching",
    ),
    (r"IP Bridged Flow creation is (\S+) in netflow table", "ip_bridged_flow_creation"),
    (r"IP Routed Flow creation is (\S+) in netflow table", "ip_routed_flow_creation"),
    (r"Sampled Netflow is (\S+)", "sampled_netflow"),
    (r"WCCP Redirect outbound is (\S+)", "wccp_redirect_outbound"),
    (r"WCCP Redirect inbound is (\S+)", "wccp_redirect_inbound"),
    (r"WCCP Redirect exclude is (\S+)", "wccp_redirect_exclude"),
)

_VERIFY = re.compile(r"IP verify source reachable-via ([^\s,]+)(?:,\s+ACL (\S+))?")
_COUNTER = (
    rf"({NUMBER})\s+(verification drops|suppressed verification drops|"
    r"verification drop-rate)"
)


def _verification(header: re.Match[str]) -> VerifySource:
    entry = VerifySource()
    if not is_unset(header[1]):
        entry["reachable_via"] = header[1]
    if header[2] and not is_unset(header[2]):
        entry["acl"] = header[2]
    return entry


def _routing_details(entry: InterfaceEntry, line: str, counters: set[str]) -> bool:
    if row := _VERIFY.fullmatch(line):
        if "ip_verify_source" in entry:
            raise ValueError(f"Duplicate source verification: {line}")
        entry["ip_verify_source"] = _verification(row)
    elif row := re.fullmatch(_COUNTER, line):
        if "ip_verify_source" not in entry or row[2] in counters:
            raise ValueError(f"Orphaned or duplicate verification counter: {line}")
        counters.add(row[2])
        if not is_unset(row[1]):
            key = row[2].replace(" ", "_").replace("-", "_")
            cast(dict, entry["ip_verify_source"])[key] = int(row[1])
    elif line.startswith("IP verify source reachable-via ") or re.fullmatch(
        r"\S+ (?:suppressed )?verification (?:drops|drop-rate)", line
    ):
        raise ValueError(f"Invalid source verification: {line}")
    elif row := re.fullmatch(r"IP (.+) turbo vector", line):
        entry.setdefault("ip_turbo_vectors", []).append(row[1])
    elif row := re.fullmatch(r"IP route-cache flags are ([^,]+(?:,\s*[^,]+)*)", line):
        if "ip_route_cache_flags" in entry:
            raise ValueError(f"Repeated route-cache flags: {line}")
        entry["ip_route_cache_flags"] = [
            flag.strip() for flag in row[1].split(",") if not is_unset(flag.strip())
        ]
    else:
        return False
    return True


def _topology(states: dict[str, str] | None, seen: set[str], line: str) -> None:
    row = re.fullmatch(r'Topology "([^"]+)", operation state is (\S+)', line)
    if not row or states is None or row[1] in seen:
        raise ValueError(f"Invalid or duplicate topology: {line}")
    seen.add(row[1])
    if not is_unset(row[2]):
        states[row[1]] = row[2]


def _other_details(entry: InterfaceEntry, line: str) -> bool:
    if row := re.fullmatch(rf"Secondary address ({IPV4_PREFIX})", line):
        entry.setdefault("secondary_addresses", []).append(row[1])
    elif row := re.fullmatch(r"Dialer interface is (\S+)", line):
        entry["dialer_interface"] = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
    elif row := re.fullmatch(
        rf"Interface is unnumbered\. Using address of (\S+) \(({IPV4_ADDRESS})\)", line
    ):
        entry["unnumbered_interface"] = canonical_interface_name(
            row[1], os=OS.CISCO_IOSXE
        )
        entry["ip_address"] = row[2]
    elif row := re.fullmatch(
        r"(Local )?Proxy ARP is (enabled|disabled) \((.+)\)", line
    ):
        if row[1]:
            entry["local_proxy_arp"] = row[2] == "enabled"
            entry["local_proxy_arp_mode"] = row[3]
        else:
            entry["proxy_arp"] = row[2] == "enabled"
            entry["proxy_arp_scope"] = row[3]
    elif row := re.fullmatch(
        r"Network address translation is (enabled|disabled), interface in domain (\S+)",
        line,
    ):
        entry["network_address_translation"] = row[1] == "enabled"
        entry["nat_domain"] = row[2]
    elif row := re.fullmatch(r"Policy routing is enabled, using route map (\S+)", line):
        entry["policy_routing"] = True
        if not is_unset(row[1]):
            entry["policy_route_map"] = row[1]
    elif row := re.fullmatch(r"Post encapsulation features: (.+)", line):
        entry["post_encapsulation_features"] = [f.strip() for f in row[1].split(",")]
    else:
        return False
    return True


_SELECTED = rf"show ip interface (?P<interface>{INTERFACE_ARGUMENT})"


@register(OS.CISCO_IOS, "show ip interface")
@register(OS.CISCO_IOSXE, "show ip interface")
@register(OS.CISCO_IOS, _SELECTED, doc_template="show ip interface <interface>")
@register(OS.CISCO_IOSXE, _SELECTED, doc_template="show ip interface <interface>")
class ShowIpInterfaceParser(
    BaseParser[ShowIpInterfaceResult, "ShowIpInterfaceResultWithNulls"]
):
    """Parser for 'show ip interface' command.

    Parses per-interface IP configuration details including IP MTU,
    addressing, ACLs, ICMP behavior, and feature states.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @staticmethod
    def _new_entry(status: str, protocol: str) -> InterfaceEntry:
        return InterfaceEntry(
            status=status,
            line_protocol=protocol,
        )

    @staticmethod
    def _apply_addressing(entry: InterfaceEntry, line: str) -> bool:
        m = _INTERNET_ADDRESS_RE.match(line)
        if m:
            entry["ip_address"] = m.group("ip")
            entry["prefix_length"] = int(m.group("prefix"))
            return True

        m = _BROADCAST_ADDRESS_RE.match(line)
        if m:
            entry["broadcast_address"] = m.group("addr")
            return True

        m = _ADDRESS_DETERMINED_BY_RE.match(line)
        if m:
            entry["address_determined_by"] = m.group("source")
            return True

        m = _MTU_RE.match(line)
        if m:
            if not is_unset(m["mtu"]):
                entry["mtu"] = int(m["mtu"])
            return True

        m = _HELPER_ADDRESS_RE.match(line)
        if m:
            addr = m.group("addr")
            helpers = entry.setdefault("helper_addresses", [])
            if addr != "not set":
                helpers.append(addr)
            return True

        return False

    @staticmethod
    def _apply_scalars(entry: InterfaceEntry, line: str) -> bool:
        m = _DIRECTED_BCAST_RE.match(line)
        if m:
            entry["directed_broadcast_forwarding"] = m.group("state") == "enabled"
            return True

        m = _MULTICAST_GROUPS_RE.match(line)
        if m:
            groups = m.group("groups").strip()
            entry.setdefault("multicast_groups", []).extend(groups.split())
            return True

        m = _VRF_RE.match(line)
        if m:
            entry["vrf"] = m.group("vrf")
            return True

        m = _SECURITY_LEVEL_RE.match(line)
        if m:
            entry["security_level"] = m.group("level")
            return True

        return False

    @staticmethod
    def _apply_features(entry: InterfaceEntry, line: str) -> bool:
        m = _INPUT_FEATURES_RE.match(line)
        if m:
            features = [f.strip() for f in m.group("features").split(",") if f.strip()]
            entry.setdefault("input_features", []).extend(features)
            return True

        m = _OUTPUT_FEATURES_RE.match(line)
        if m:
            entry["output_features"] = [
                f.strip() for f in m.group("features").split(",") if f.strip()
            ]
            return True

        return False

    @staticmethod
    def _apply_table_driven(entry: InterfaceEntry, line: str) -> bool:
        mutable = cast("dict[str, Any]", entry)
        for pattern, key in _DETAILS:
            if row := re.fullmatch(pattern, line):
                if not is_unset(row[1]):
                    mutable[key] = row[1]
                return True

        for pattern, key in (*_ACL_PATTERNS, *_ICMP_PATTERNS):
            m = pattern.match(line)
            if m:
                value = m.group("value")
                if value != "not set" or key.startswith("icmp_"):
                    mutable[key] = value
                return True

        for pattern, key in _BOOLEAN_PATTERNS:
            m = pattern.match(line)
            if m:
                mutable[key] = m.group("state") == "enabled"
                return True

        return False

    @staticmethod
    def _continuation_target(entry: InterfaceEntry, line: str) -> list[str] | None:
        """Return the list a wrapped address line after ``line`` belongs to."""
        if _HELPER_ADDRESS_RE.match(line):
            return entry["helper_addresses"]
        if _MULTICAST_GROUPS_RE.match(line):
            return entry["multicast_groups"]
        return None

    @classmethod
    def _apply_detail(cls, entry: InterfaceEntry, line: str) -> bool:
        fields = cast(InterfaceEntry, {})
        if not (
            cls._apply_addressing(fields, line)
            or cls._apply_scalars(fields, line)
            or cls._apply_features(fields, line)
            or cls._apply_table_driven(fields, line)
            or _other_details(fields, line)
        ):
            return False
        values = cast(dict, entry)
        for key, value in fields.items():
            if isinstance(value, list):
                values.setdefault(key, []).extend(value)
            else:
                add(values, key, value, line)

        return True

    @classmethod
    def _details(cls, entry: InterfaceEntry, rows: list[str]) -> None:
        target = None
        states: dict[str, str] | None = None
        topologies: set[str] = set()
        counters: set[str] = set()
        for line in rows:
            if target is not None and (row := _ADDRESS_CONTINUATION_RE.fullmatch(line)):
                target.extend(row["addrs"].split())
            elif row := re.fullmatch(r"Associated (\S+) routing topologies:", line):
                states = {}
                add(entry.setdefault("routing_topologies", {}), row[1], states, line)
                topologies.clear()
                target = None
            elif line.startswith('Topology "'):
                _topology(states, topologies, line)
            elif _routing_details(entry, line, counters) or cls._apply_detail(
                entry, line
            ):
                target = cls._continuation_target(entry, line)
                states = None

    @classmethod
    def parse(cls, output: str) -> ShowIpInterfaceResult:
        """Parse each interface independently, including wrapped address lists."""
        interfaces: dict[str, InterfaceEntry] = {}
        rows = [row.strip() for row in output_lines(output, r"ip interface(?: .+)?")]
        while rows and not _HEADER_RE.fullmatch(rows[0]):
            rows.pop(0)
        for header, body in blocks(rows, _HEADER_RE):
            name = canonical_interface_name(header["interface"], os=OS.CISCO_IOSXE)
            entry = cls._new_entry(header["status"].lower(), header["protocol"].lower())
            add(interfaces, name, entry, header[0])
            cls._details(entry, body)
        return ShowIpInterfaceResult(interfaces=interfaces)
