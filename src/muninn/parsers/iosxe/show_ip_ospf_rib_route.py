"""Parser for 'show ip ospf rib <route>' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import (
    NUMBER,
    PLACEHOLDER,
    TopologyId,
    check_key,
    join_wrapped,
    processes,
    reported,
    sections,
    table_rows,
    topologies,
)
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, OspfProcessId, Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_rib_route import (
        ShowIpOspfRibRouteResultWithNulls,
    )


NextHop = Annotated[str, SchemaDoc("Next-hop IPv4 address.")]


class LsaEntry(TypedDict):
    """LSA type, link state ID, and originator."""

    type: int | str
    link_state_id: str
    originator: str
    area: NotRequired[str]


class SidEntry(TypedDict):
    """Segment ID and its properties."""

    sid: NotRequired[int]
    properties: NotRequired[list[str]]


class PathEntry(TypedDict):
    """Labels and attributes shared by primary and repair paths."""

    label: NotRequired[int]
    strict_label: NotRequired[int]
    flags: NotRequired[list[str]]
    lsa: NotRequired[LsaEntry]


class RepairPath(PathEntry):
    """Repair path for the preceding next hop."""

    cost: NotRequired[int]
    post_convergence: NotRequired[bool]


class PrimaryPath(PathEntry):
    """Next hop with its source and any repair paths."""

    source: NotRequired[str]
    area: NotRequired[str]
    repair_paths: NotRequired[dict[NextHop, dict[InterfaceName, RepairPath]]]


class RouteEntry(TypedDict):
    """Route from the OSPF local RIB."""

    best: NotRequired[bool]
    installed_in_global_rib: NotRequired[bool]
    type: NotRequired[str]
    cost: NotRequired[int]
    area: NotRequired[str]
    fwd_cost: NotRequired[int]
    tag: NotRequired[int]
    spf_instance: NotRequired[int]
    age: NotRequired[str]
    contributing_lsa: NotRequired[LsaEntry]
    sid: NotRequired[SidEntry]
    strict_spf_sid: NotRequired[SidEntry]
    flags: NotRequired[list[str]]
    paths: NotRequired[dict[NextHop, dict[InterfaceName, PrimaryPath]]]


class TopologyEntry(TypedDict):
    """Routes in an OSPF topology."""

    name: str
    routes: dict[Prefix, RouteEntry]


class ProcessEntry(TypedDict):
    """Local RIB by topology."""

    router_id: str
    topologies: dict[TopologyId, TopologyEntry]


class ShowIpOspfRibRouteResult(TypedDict):
    """OSPF local RIB routes by process."""

    processes: dict[OspfProcessId, ProcessEntry]


_HEADINGS = (
    "OSPF local RIB",
    "Codes: * - Best, > - Installed in global RIB",
    "LSA: type/LSID/originator",
)
_ROUTE = re.compile(
    rf"(\*?>?)\s*({IPV4_PREFIX}), ([^,]+), cost ({NUMBER})"
    rf"(?:, area (\S+)|, fwd cost ({NUMBER})(?:, tag ({NUMBER}))?)"
)
_SPF = re.compile(rf"SPF Instance ({NUMBER}), age ({PLACEHOLDER}|\S+)")
_SID = re.compile(rf"(Strict SPF )?SID: ({NUMBER}), Properties: (.+)")
_FLAGS = re.compile(r"Flags: (.+)")
_LSA = rf"LSA: ([^/\s]+)/({IPV4_ADDRESS})/({IPV4_ADDRESS})(?: \(area (\S+)\))?"
_CONTRIBUTING = re.compile("contributing " + _LSA)
_PATH_LSA = re.compile(_LSA)
_VIA = rf"via ({IPV4_ADDRESS}), ({INTERFACE_NAME})"
_WRAP = re.compile(rf"(?:(?:PostConvrg )?repair path )?{_VIA},")
_VIA += rf"(?:, label ({NUMBER}))?(?:, strict label ({NUMBER}))?"
_PRIMARY = re.compile(_VIA)
_REPAIR = re.compile(r"(PostConvrg )?repair path " + _VIA + rf", cost ({NUMBER})")
_SOURCE = re.compile(rf"Source: ({IPV4_ADDRESS}) \(area (\S+)\)")


def _lsa(match: re.Match[str]) -> LsaEntry:
    kind, link_id, originator, area = match.groups()
    entry: LsaEntry = {
        "type": int(kind) if kind.isdecimal() else kind,
        "link_state_id": link_id,
        "originator": originator,
    }
    if reported(area):
        entry["area"] = area
    return entry


def _route(header: re.Match[str]) -> RouteEntry:
    codes, _, kind, cost, area, fwd_cost, tag = header.groups()
    entry: RouteEntry = {}
    if reported(kind):
        entry["type"] = kind
    if reported(cost):
        entry["cost"] = int(cost)
    if "*" in codes:
        entry["best"] = True
    if ">" in codes:
        entry["installed_in_global_rib"] = True
    if reported(area):
        entry["area"] = area
    if reported(fwd_cost):
        entry["fwd_cost"] = int(fwd_cost)
    if reported(tag):
        entry["tag"] = int(tag)
    return entry


def _route_detail(route: RouteEntry, line: str) -> None:
    if match := _SPF.fullmatch(line):
        check_key(route, "spf_instance", line)
        check_key(route, "age", line)
        if reported(match[1]):
            route["spf_instance"] = int(match[1])
        if reported(match[2]):
            route["age"] = match[2]
    elif match := _CONTRIBUTING.fullmatch(line):
        check_key(route, "contributing_lsa", line)
        route["contributing_lsa"] = _lsa(match)
    elif match := _SID.fullmatch(line):
        sid: SidEntry = {}
        if reported(match[2]):
            sid["sid"] = int(match[2])
        if reported(match[3]):
            sid["properties"] = match[3].split(", ")
        if match[1]:
            check_key(route, "strict_spf_sid", line)
            route["strict_spf_sid"] = sid
        else:
            check_key(route, "sid", line)
            route["sid"] = sid
    elif match := _FLAGS.fullmatch(line):
        check_key(route, "flags", line)
        route["flags"] = match[1].split(", ")
    else:
        raise ValueError(f"Invalid OSPF route detail: {line}")


def _labels(path: PathEntry, label: str, strict: str) -> None:
    if reported(label):
        path["label"] = int(label)
    if reported(strict):
        path["strict_label"] = int(strict)


def _primary(route: RouteEntry, match: re.Match[str]) -> PrimaryPath:
    address, name, label, strict = match.groups()
    interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    interfaces = route.setdefault("paths", {}).setdefault(address, {})
    check_key(interfaces, interface, match[0])
    path: PrimaryPath = {}
    _labels(path, label, strict)
    interfaces[interface] = path
    return path


def _repair(primary: PrimaryPath, match: re.Match[str]) -> RepairPath:
    post, address, name, label, strict, cost = match.groups()
    interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    interfaces = primary.setdefault("repair_paths", {}).setdefault(address, {})
    check_key(interfaces, interface, match[0])
    path: RepairPath = {}
    if reported(cost):
        path["cost"] = int(cost)
    if post:
        path["post_convergence"] = True
    _labels(path, label, strict)
    interfaces[interface] = path
    return path


def _details(route: RouteEntry, lines: list[str]) -> None:
    primary: PrimaryPath | None = None
    path: PathEntry | None = None
    for line in join_wrapped(lines, _WRAP, re.compile(r"(?:strict )?label |cost ")):
        if match := _PRIMARY.fullmatch(line):
            primary = _primary(route, match)
            path = primary
        elif primary is None or path is None:
            _route_detail(route, line)
        elif match := _REPAIR.fullmatch(line):
            path = _repair(primary, match)
        elif match := _FLAGS.fullmatch(line):
            check_key(path, "flags", line)
            path["flags"] = match[1].split(", ")
        elif match := _PATH_LSA.fullmatch(line):
            check_key(path, "lsa", line)
            path["lsa"] = _lsa(match)
        elif path is primary and (match := _SOURCE.fullmatch(line)):
            check_key(primary, "source", line)
            primary["source"] = match[1]
            primary["area"] = match[2]
        else:
            raise ValueError(f"Invalid OSPF path detail: {line}")


def _routes(lines: list[str]) -> dict[str, RouteEntry]:
    routes: dict[str, RouteEntry] = {}
    for header, rows in sections(table_rows(lines, *_HEADINGS), _ROUTE):
        prefix = header[2]
        check_key(routes, prefix, header[0])
        route = _route(header)
        _details(route, rows)
        routes[prefix] = route
    return routes


@register(
    OS.CISCO_IOSXE,
    rf"show ip ospf (?P<process_id>\d+) rib (?P<route>{IPV4_ADDRESS})",
    doc_template="show ip ospf <process-id> rib <route>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ip ospf rib (?P<route>{IPV4_ADDRESS})",
    doc_template="show ip ospf rib <route>",
)
class ShowIpOspfRibRouteParser(
    BaseParser[ShowIpOspfRibRouteResult, "ShowIpOspfRibRouteResultWithNulls"]
):
    """Parse 'show ip ospf rib <route>' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfRibRouteResult:
        """Parse the OSPF rib <route> output."""
        return {
            "processes": {
                pid: {
                    "router_id": router,
                    "topologies": {
                        mtid: {"name": name, "routes": _routes(rows)}
                        for mtid, name, rows in topologies(lines)
                    },
                }
                for pid, router, lines in processes(output)
            }
        }
