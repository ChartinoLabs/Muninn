"""Parse NX-OS 'show isis interface' output."""

import re
from typing import TYPE_CHECKING, ClassVar, Required, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, IsisInstance, Prefix, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._isis import Authentication, Level, TopologyId, authentication, process_tables
from ._tables import NUMBER, blocks, check_new, fields, insert, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_isis_interface import ShowIsisInterfaceResultWithNulls


class Topology(TypedDict, total=False):
    """Forwarding and address family states for one topology."""

    metric: int
    metric_cfg: str
    forwarding: str
    ipv4_mt: str
    ipv4_cfg: str
    ipv6_mt: str
    ipv6_cfg: str


class CircuitLevel(Authentication, total=False):
    """Level settings, LAN timers, and enabled topologies."""

    advertise_passive_only: dict[AddressFamily, str]
    mtu_check: str
    designated_is: str
    metric: int
    metric_0: int
    metric_2: int
    csnp: int
    next_csnp: str
    hello: int
    multiplier: int
    next_iih: str
    adjacencies: int
    adjacencies_up: int
    priority: int
    circuit_id: str
    marker: str
    since: str
    topologies: dict[TopologyId, Topology]


class P2pTopology(TypedDict, total=False):
    """Point-to-point MT table row."""

    adjacencies: int
    adjacencies_up: int
    metric: int
    csnp: int
    next_csnp: str
    last_lsp_id: str


class IsisInterface(Authentication, total=False):
    """Addressing, circuit settings, and per-level interface tables."""

    status: Required[str]
    ip_address: str
    ip_subnet: str
    ipv4_routing: str
    ipv6_routing: str
    ipv6_addresses: dict[Prefix, str]
    ipv6_subnet: str
    ipv6_link_local_address: str
    index: str
    local_circuit_id: str
    circuit_type: str
    prefix_suppress: str
    bfd: dict[AddressFamily, str]
    bfd_unsupported_families: list[str]
    mtr: str
    passive_level: str
    extended_local_circuit_id: str
    p2p_circuit_id: str
    retx_interval: int
    retx_throttle_interval_ms: int
    lsp_interval_ms: int
    mtu: int
    p2p_mtu_check: str
    p2p_adjacencies: int
    p2p_adjacencies_up: int
    priority: int
    hello_interval: int
    multiplier: int
    next_iih: str
    p2p_topologies: dict[TopologyId, P2pTopology]
    levels: dict[Level, CircuitLevel]


class IsisVrf(TypedDict):
    """Interfaces in one VRF."""

    interfaces: dict[InterfaceName, IsisInterface]


class IsisProcess(TypedDict):
    """Interface tables by VRF."""

    vrfs: dict[VrfName, IsisVrf]


class ShowIsisInterfaceResult(TypedDict):
    """IS-IS interfaces by process."""

    processes: dict[IsisInstance, IsisProcess]


_DETAILS = (
    r"IP address: (?P<ip_address>\S+), IP subnet: (?P<ip_subnet>\S+)",
    r"IPv4 routing is (?P<ipv4_routing>.+)",
    r"IPv6 routing is (?P<ipv6_routing>.+)",
    r"IPv6 subnet: (?P<ipv6_subnet>\S+)",
    r"IPv6 link-local address: (?P<ipv6_link_local_address>\S+)",
    r"Index: (?P<index>\S+), Local Circuit ID: (?P<local_circuit_id>\S+), "
    r"Circuit Type: (?P<circuit_type>\S+)",
    r"MTR is (?P<mtr>.+)",
    r"Passive level: (?P<passive_level>\S+)",
    r"Extended Local Circuit ID: (?P<extended_local_circuit_id>\S+), "
    r"P2P Circuit ID: (?P<p2p_circuit_id>\S+)",
    rf"Retx interval: (?P<retx_interval>{NUMBER}), Retx throttle interval: "
    rf"(?P<retx_throttle_interval_ms>{NUMBER}) ms",
    rf"LSP interval: (?P<lsp_interval_ms>{NUMBER}) ms, MTU: (?P<mtu>{NUMBER})",
    r"MTU check (?P<p2p_mtu_check>\S+) on P2P interface",
    rf"P2P Adjs: (?P<p2p_adjacencies>{NUMBER}), "
    rf"AdjsUp: (?P<p2p_adjacencies_up>{NUMBER}), "
    rf"Priority (?P<priority>{NUMBER})",
    rf"Hello Interval: (?P<hello_interval>{NUMBER}), Multi: (?P<multiplier>{NUMBER}), "
    r"Next IIH: (?P<next_iih>\S+)",
)
_NUMBERS = {
    "retx_interval",
    "retx_throttle_interval_ms",
    "lsp_interval_ms",
    "mtu",
    "p2p_adjacencies",
    "p2p_adjacencies_up",
    "priority",
    "hello_interval",
    "multiplier",
}
# Offsets from the first data column, including left padding for numbers.
_COLUMNS = {
    "Level Metric-0 Metric-2 CSNP Next CSNP Hello Multi Next IIH": (
        0,
        8,
        18,
        26,
        32,
        43,
        51,
        56,
    ),
    "MT Adjs AdjsUp Metric CSNP Next CSNP Last LSP ID": (0, 6, 13, 21, 30, 37, 47),
    "L MT Metric MetricCfg Fwdng IPV4-MT IPV4Cfg IPV6-MT IPV6Cfg": (
        0,
        3,
        7,
        15,
        24,
        30,
        38,
        47,
        56,
    ),
}
_TABLES = {
    "Level Metric": rf"(?P<metric>{NUMBER})",
    "Level Metric-0 Metric-2 CSNP Next CSNP Hello Multi Next IIH": (
        rf"(?P<metric_0>{NUMBER}) (?P<metric_2>{NUMBER}) (?P<csnp>{NUMBER}) "
        rf"(?P<next_csnp>\S+) (?P<hello>{NUMBER}) (?P<multiplier>{NUMBER})"
        r"(?: (?P<next_iih>\S+))?"
    ),
    "Level Adjs AdjsUp Pri Circuit ID Since": (
        rf"(?P<adjacencies>{NUMBER}) (?P<adjacencies_up>{NUMBER}) "
        rf"(?P<priority>{NUMBER}) (?P<circuit_id>\S+)"
        r"(?: (?P<marker>\*))?(?: (?P<since>\S+))?"
    ),
    "MT Adjs AdjsUp Metric CSNP Next CSNP Last LSP ID": (
        rf"(?P<adjacencies>{NUMBER}) (?P<adjacencies_up>{NUMBER}) "
        rf"(?P<metric>{NUMBER}) (?P<csnp>{NUMBER})"
        r"(?: (?P<next_csnp>\S+))?(?: (?P<last_lsp_id>\S+))?"
    ),
    "L MT Metric MetricCfg Fwdng IPV4-MT IPV4Cfg IPV6-MT IPV6Cfg": (
        rf"(?P<metric>{NUMBER}) (?P<metric_cfg>\S+) (?P<forwarding>\S+) "
        r"(?P<ipv4_mt>\S+) (?P<ipv4_cfg>\S+) (?P<ipv6_mt>\S+)(?: (?P<ipv6_cfg>\S+))?"
    ),
}
_TABLE_NUMBERS = {
    "metric",
    "metric_0",
    "metric_2",
    "csnp",
    "hello",
    "multiplier",
    "adjacencies",
    "adjacencies_up",
    "priority",
}


def _level(entry: IsisInterface, number: str) -> CircuitLevel:
    return entry.setdefault("levels", {}).setdefault(number, {})


def _table_row(entry: IsisInterface, heading: str, line: str) -> None:
    number, _, data = line.partition(" ")
    if not number.isdecimal():
        raise ValueError(f"Invalid {heading} row: {line}")
    target: P2pTopology | Topology | CircuitLevel
    if heading.startswith("MT "):
        target = insert(entry.setdefault("p2p_topologies", {}), number, P2pTopology())
    elif heading.startswith("L MT"):
        topology, _, data = data.partition(" ")
        if not topology.isdecimal():
            raise ValueError(f"Invalid topology: {line}")
        level = _level(entry, number)
        target = insert(level.setdefault("topologies", {}), topology, Topology())
    else:
        target = _level(entry, number)
    if not fields(data, (_TABLES[heading],), target, _TABLE_NUMBERS):
        raise ValueError(f"Invalid {heading} row: {line}")


def _settings(entry: IsisInterface, name: str, line: str) -> bool:
    if m := re.fullmatch(r"([a-fA-F0-9:]+/\d+) \[(.+)\]", line):
        insert(entry.setdefault("ipv6_addresses", {}), m[1], m[2])
    elif m := re.fullmatch(
        rf"Prefix suppress is (.+) on interface {re.escape(name)}", line
    ):
        check_new(entry, "prefix_suppress", line)
        entry["prefix_suppress"] = m[1]
    elif m := re.fullmatch(rf"BFD (\S+) is (.+) for Interface {re.escape(name)}", line):
        insert(entry.setdefault("bfd", {}), m[1], m[2])
    elif m := re.fullmatch(r"BFD does not support AF (\S+)", line):
        entry.setdefault("bfd_unsupported_families", []).append(m[1])
    elif m := re.fullmatch(r"MTU check (\S+) on LAN interface level-(\d+)", line):
        check_new(_level(entry, m[2]), "mtu_check", line)
        _level(entry, m[2])["mtu_check"] = m[1]
    elif m := re.fullmatch(r"Level-(\d+) Designated IS: (\S+)", line):
        if present(m[2]):
            check_new(_level(entry, m[1]), "designated_is", line)
            _level(entry, m[1])["designated_is"] = m[2]
    else:
        return fields(line, _DETAILS, entry, _NUMBERS)
    return True


def _interface(name: str, status: str, rows: list[str]) -> IsisInterface:
    entry = IsisInterface(status=status)
    level = None
    heading = ""
    for line in rows:
        if line in {"IPv6 address:", "Topologies enabled:"}:
            heading = ""
        elif line in _TABLES:
            heading = line
        elif heading:
            _table_row(entry, heading, line)
        elif m := re.fullmatch(r"Level ?(\d+)", line):
            level = _level(entry, m[1])
        elif level is not None and (
            m := re.fullmatch(
                r"Address-family (\S+) Advertise Passive only is (.+)", line
            )
        ):
            insert(level.setdefault("advertise_passive_only", {}), m[1], m[2])
        elif not authentication(
            line, entry if level is None else level
        ) and not _settings(entry, name, line):
            raise ValueError(f"Invalid IS-IS interface detail: {line}")
    return entry


@register(
    OS.CISCO_NXOS,
    r"show isis interface(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show isis interface [vrf <vrf>]",
)
class ShowIsisInterfaceParser(
    BaseParser[ShowIsisInterfaceResult, "ShowIsisInterfaceResultWithNulls"]
):
    """Parse show isis interface on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisInterfaceResult:
        """Parse the CLI output."""
        processes: dict[str, IsisProcess] = {}
        for process, vrf, rows in process_tables(output, columns=_COLUMNS):
            vrfs = processes.setdefault(process, {"vrfs": {}})["vrfs"]
            table = IsisVrf(interfaces={})
            insert(vrfs, vrf, table)
            if not rows:
                continue
            for header, body in blocks(
                rows, rf"({INTERFACE_NAME}), Interface status: (.+)"
            ):
                name = canonical_interface_name(header[1], os=OS.CISCO_NXOS)
                insert(
                    table["interfaces"], name, _interface(header[1], header[2], body)
                )
        return {"processes": processes}
