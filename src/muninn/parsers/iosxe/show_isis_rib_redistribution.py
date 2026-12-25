"""Parse IOS-XE show isis rib redistribution output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines, labeled_field, reported
from muninn.parsers.iosxe._isis import (
    NUMBER,
    PREFIX_ATTR,
    SID_FLAGS,
    Algorithm,
    Level,
    PrefixAttributes,
    Sid,
    fields,
    number,
    prefix_attributes,
    sid,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    IsisInstance,
    Prefix,
    SchemaDoc,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_rib_redistribution import (
        ShowIsisRibRedistributionResultWithNulls,
    )


TopologyId = Annotated[str, SchemaDoc("IS-IS topology ID (TID).")]


class FlexSid(Sid):
    """Flex algorithm SID, map, metric, and advertisement state."""

    map: NotRequired[str]
    prefix_metric: NotRequired[int]
    advertisement: NotRequired[str]


class RouteEntry(TypedDict, total=False):
    """Redistributed route and any advertised segment identifiers."""

    protocol: str
    metric: int | str
    type: str
    prefix_sid: Sid
    strict_spf_sid: Sid
    flex_algorithms: dict[Algorithm, FlexSid]
    prefix_attributes: PrefixAttributes
    source_router_id: str


class TopologyEntry(TypedDict):
    """Per-level routes in a named topology."""

    name: str
    topoid: str
    levels: dict[Level, dict[Prefix, RouteEntry]]


class FamilyEntry(TypedDict):
    """Topologies for a redistribution RIB."""

    topologies: dict[TopologyId, TopologyEntry]


class ProcessEntry(TypedDict):
    """Redistribution RIBs for one IS-IS instance."""

    address_families: dict[AddressFamily, FamilyEntry]


class ShowIsisRibRedistributionResult(TypedDict):
    """IS-IS redistribution by process and address family."""

    processes: dict[IsisInstance, ProcessEntry]


_RIB = r"(\S+) redistribution RIB for IS-IS process (\S+)"
_TOPOLOGY = r"(.+) topology \(TID (\d+), TOPOID (\S+)\) =+"
_LEVEL = r"=+ Level (\d+) =+"
_SOURCE = re.compile(r"\[([^/]+)/([^\]]+)\](?:\s+(\S+))?(?:\s+prefix-SID index: (.+))?")


def _sid(value: str, line: str) -> Sid:
    match = re.fullmatch(rf"(\d+), {SID_FLAGS}", value)
    if not match:
        raise ValueError(f"Invalid SID: {line}")
    return sid(*match.groups())


def _source(line: str) -> dict:
    match = _SOURCE.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid route source: {line}")
    entry: dict = {}
    if reported(match[1]):
        entry["protocol"] = match[1]
    if reported(match[2]):
        entry["metric"] = int(match[2]) if match[2].isdecimal() else match[2]
    if reported(match[3]):
        entry["type"] = match[3]
    if match[4]:
        entry["prefix_sid"] = _sid(match[4], line)
    return entry


def _route(lines: list[str]) -> RouteEntry:
    if not lines:
        raise ValueError("Missing redistribution source")
    entry = _source(lines[0])
    flex: dict | None = None
    for line in lines[1:]:
        if match := re.fullmatch(r"flex-algo (\d+) SID index: (.+) map (\S+)", line):
            flex = dict(_sid(match[2], line))
            fields(flex, line, map=match[3])
            add(entry.setdefault("flex_algorithms", {}), match[1], flex, line)
        elif flex is not None and (
            match := re.fullmatch(rf"prefix-metric: ({NUMBER}), (.+)", line)
        ):
            fields(flex, line, prefix_metric=number(match[1]), advertisement=match[2])
            flex = None
        else:
            _route_field(entry, line)
            flex = None
    return cast(RouteEntry, entry)


def _route_field(entry: dict, line: str) -> None:
    if match := re.fullmatch(r"strict-SPF SID index: (.+)", line):
        add(entry, "strict_spf_sid", _sid(match[1], line), line)
    elif match := re.fullmatch(rf"prefix attr: {PREFIX_ATTR}", line):
        attrs = prefix_attributes(*match.groups())
        add(entry, "prefix_attributes", attrs, line)
    else:
        labeled_field(entry, line, {"source router id": "source_router_id"}, set())


def _topology(header: re.Match[str], lines: list[str]) -> TopologyEntry:
    entry = TopologyEntry(name=header[1], topoid=header[3], levels={})
    for level, body in blocks(lines, _LEVEL):
        routes: dict[str, RouteEntry] = {}
        for prefix, rows in blocks(body, IPV4_PREFIX):
            add(routes, prefix[0], _route(rows), prefix[0])
        add(entry["levels"], level[1], routes, level[0])
    return entry


@register(OS.CISCO_IOSXE, "show isis rib redistribution")
class ShowIsisRibRedistributionParser(
    BaseParser[
        ShowIsisRibRedistributionResult, "ShowIsisRibRedistributionResultWithNulls"
    ]
):
    """Parse show isis rib redistribution."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisRibRedistributionResult:
        """Read the reported isis rib redistribution data."""
        result = ShowIsisRibRedistributionResult(processes={})
        for header, lines in blocks(cli_lines(output), _RIB):
            process = result["processes"].setdefault(
                header[2], {"address_families": {}}
            )
            family = FamilyEntry(topologies={})
            for topology, body in blocks(lines, _TOPOLOGY):
                add(
                    family["topologies"],
                    topology[2],
                    _topology(topology, body),
                    topology[0],
                )
            add(process["address_families"], header[1], family, header[0])
        if not result["processes"]:
            raise ValueError("Missing redistribution RIB")
        return result
