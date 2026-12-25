"""Parser for 'show ip ospf database router' command on IOS and IOS-XE."""

import re
from itertools import pairwise
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios._ospf_database import split_processes
from muninn.parsers.iosxe._fields import CpuLoad, cpu_load, reported
from muninn.registry import register
from muninn.schema import AdvertisingRouter, AreaId, OspfProcessId, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_ip_ospf_database_router import (
        ShowIpOspfDatabaseRouterResultWithNulls,
    )

TopologyId = Annotated[str, SchemaDoc("OSPF multi-topology ID.")]
LinkId = Annotated[
    str,
    SchemaDoc("Neighbor's router ID, designated router's address or subnet number."),
]


class LinkEntry(TypedDict):
    """A single link within a router LSA."""

    type: str
    link_id: str
    link_data: NotRequired[str]
    tos_metrics: NotRequired[int]
    mtid_count: NotRequired[int]
    mtid_metrics: NotRequired[dict[TopologyId, int]]
    metric: NotRequired[int]


class RouterLsaEntry(TypedDict):
    """A single router LSA entry."""

    exception_flag: NotRequired[str]
    ls_age: int
    options: NotRequired[str]
    ls_type: NotRequired[str]
    link_state_id: NotRequired[str]
    advertising_router: str
    ls_seq_number: NotRequired[str]
    checksum: NotRequired[str]
    length: NotRequired[int]
    num_links: NotRequired[int]
    area_border_router: NotRequired[bool]
    as_boundary_router: NotRequired[bool]
    links: NotRequired[dict[LinkId, LinkEntry]]


class AreaEntry(TypedDict):
    """Router LSAs within a single OSPF area."""

    routers: dict[AdvertisingRouter, RouterLsaEntry]


class ProcessEntry(TypedDict):
    """Router LSAs for one OSPF process."""

    router_id: str
    areas: NotRequired[dict[AreaId, AreaEntry]]


class ShowIpOspfDatabaseRouterResult(TypedDict):
    """OSPF processes keyed by process ID."""

    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    processes: dict[OspfProcessId, ProcessEntry]


_AREA_HEADER_RE = re.compile(
    r"^\s*(?:Displaying\s+)?Router Link States\s*\(Area (\S+)\)\s*$"
)

# --- LSA field patterns ---
_LS_AGE_RE = re.compile(r"^\s*LS age:\s*(\d+)\s*$")
_OPTIONS_RE = re.compile(r"^\s*Options:\s*\((.+?)\)\s*$")
_LS_TYPE_RE = re.compile(r"^\s*LS Type:\s*(.+?)\s*$")
_LINK_STATE_ID_RE = re.compile(r"^\s*Link State ID:\s*(\S+)\s*$")
_ADV_ROUTER_RE = re.compile(r"^\s*Advertising Router:\s*(\S+)\s*$")
_LS_SEQ_RE = re.compile(r"^\s*LS Seq Number:\s*(\S+)\s*$")
_CHECKSUM_RE = re.compile(r"^\s*Checksum:\s*(\S+)\s*$")
_LENGTH_RE = re.compile(r"^\s*Length:\s*(\d+)\s*$")
_NUM_LINKS_RE = re.compile(r"^(?:.*?)Number of Links:\s*(\d+)\s*$")
_ABR_RE = re.compile(r"^\s*Area Border Router\s*$")
_ASBR_RE = re.compile(r"^\s*AS Boundary Router\s*$")

# --- Link entry patterns ---
_LINK_TYPE_RE = re.compile(r"^\s*Link connected to:\s*(.+?)\s*$")
_LINK_ID_RE = re.compile(r"^\s*\((?:link|Link) ID\)\s*(.+?):\s*(\S+)\s*$")
_LINK_DATA_RE = re.compile(r"^\s*\(Link Data\)\s*(.+?):\s*(\S+)\s*$")
_TOS_COUNT_RE = re.compile(r"^\s*Number of TOS metrics:\s*(\d+)\s*$")
_MTID_COUNT_RE = re.compile(r"Number of MTID metrics: (\d+)")
_MTID_METRIC_RE = re.compile(r"MTID (\d+) Metrics: (\d+)")
_TOS_METRIC_RE = re.compile(r"^\s*TOS \d+ Metrics:\s*(\d+)\s*$")

# Map raw link type text to normalized type names
_LINK_TYPE_MAP = {
    "a transit network": "transit",
    "a stub network": "stub",
    "another router (point-to-point)": "point-to-point",
    "a virtual link": "virtual_link",
}

# Ordered matchers for LSA header fields: (pattern, key, converter)
_LSA_FIELD_MATCHERS: tuple[tuple[re.Pattern[str], str, type], ...] = (
    (_LS_AGE_RE, "ls_age", int),
    (_OPTIONS_RE, "options", str),
    (_LS_TYPE_RE, "ls_type", str),
    (_LINK_STATE_ID_RE, "link_state_id", str),
    (_ADV_ROUTER_RE, "advertising_router", str),
    (_LS_SEQ_RE, "ls_seq_number", str),
    (_CHECKSUM_RE, "checksum", str),
    (_LENGTH_RE, "length", int),
    (_NUM_LINKS_RE, "num_links", int),
)


def _normalize_link_type(raw_type: str) -> str:
    """Normalize the link type string from CLI output."""
    normalized = _LINK_TYPE_MAP.get(raw_type.lower())
    if normalized is not None:
        return normalized
    return raw_type.lower().replace(" ", "_")


def _split_lsa_blocks(lines: list[str]) -> list[list[str]]:
    """Split lines into individual LSA blocks based on LS age markers."""
    blocks: list[list[str]] = []
    current: list[str] | None = None

    flag = None
    for line in lines:
        if line.startswith("Exception Flag:"):
            flag = line
        elif _LS_AGE_RE.match(line):
            if current is not None:
                blocks.append(current)
            current = [flag, line] if flag else [line]
            flag = None
        elif current is not None:
            current.append(line)

    if current is not None:
        blocks.append(current)

    return blocks


def _parse_lsa_header(lines: list[str], entry: dict) -> None:
    """Extract LSA header fields and router flags from lines."""
    for line in lines:
        if line.startswith("Exception Flag:"):
            flag = line.partition(":")[2].strip()
            if reported(flag):
                entry["exception_flag"] = flag
            continue
        for pattern, key, converter in _LSA_FIELD_MATCHERS:
            m = pattern.match(line)
            if m:
                entry[key] = converter(m.group(1))
                break
        else:
            if _ABR_RE.match(line):
                entry["area_border_router"] = True
            elif _ASBR_RE.match(line):
                entry["as_boundary_router"] = True


def _parse_link(lines: list[str]) -> LinkEntry | None:
    """Parse one router link with its TOS or MTID metrics."""
    fields: dict = {"type": _normalize_link_type(lines[0].split(":", 1)[1].strip())}
    for line in lines[1:]:
        if m := _LINK_ID_RE.match(line):
            fields["link_id"] = m[2]
        elif m := _LINK_DATA_RE.match(line):
            fields["link_data"] = m[2]
        elif m := _TOS_COUNT_RE.match(line):
            fields["tos_metrics"] = int(m[1])
        elif m := _MTID_COUNT_RE.fullmatch(line):
            fields["mtid_count"] = int(m[1])
        elif m := _TOS_METRIC_RE.match(line):
            fields["metric"] = int(m[1])
        elif m := _MTID_METRIC_RE.fullmatch(line):
            fields.setdefault("mtid_metrics", {})[m[1]] = int(m[2])
    if "link_id" not in fields:
        return None
    return cast(LinkEntry, fields)


def _parse_single_lsa(lines: list[str]) -> RouterLsaEntry:
    starts = [i for i, line in enumerate(lines) if _LINK_TYPE_RE.match(line)]
    starts.append(len(lines))
    entry: dict = {}
    _parse_lsa_header(lines[: starts[0]], entry)
    links: dict[str, LinkEntry] = {}
    for start, end in pairwise(starts):
        link = _parse_link(lines[start:end])
        if link:
            links[link["link_id"]] = link
    if links or entry.get("num_links") == 0:
        entry["links"] = links
    return cast(RouterLsaEntry, entry)


def _split_area_sections(
    lines: list[str],
) -> list[tuple[str, list[str]]]:
    """Split output lines into (area, lines) sections."""
    sections: list[tuple[str, list[str]]] = []
    current_area: str | None = None
    area_lines: list[str] = []

    for line in lines:
        m = _AREA_HEADER_RE.match(line)
        if m:
            if current_area is not None:
                sections.append((current_area, area_lines))
            current_area = m.group(1)
            area_lines = []
        elif current_area is not None:
            area_lines.append(line)

    if current_area is not None:
        sections.append((current_area, area_lines))

    return sections


def _parse_areas(lines: list[str]) -> dict[str, AreaEntry]:
    areas: dict[str, AreaEntry] = {}
    for area, area_lines in _split_area_sections(lines):
        routers = areas.setdefault(area, {"routers": {}})["routers"]
        for block in _split_lsa_blocks(area_lines):
            lsa = _parse_single_lsa(block)
            if router := lsa.get("advertising_router"):
                routers[router] = lsa
    return areas


@register(OS.CISCO_IOSXE, "show ip ospf database router self-originate")
@register(OS.CISCO_IOSXE, "show ip ospf database router")
@register(OS.CISCO_IOS, "show ip ospf database router")
class ShowIpOspfDatabaseRouterParser(
    BaseParser[
        "ShowIpOspfDatabaseRouterResult", "ShowIpOspfDatabaseRouterResultWithNulls"
    ],
):
    """Parser for 'show ip ospf database router' on IOS and IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.OSPF,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfDatabaseRouterResult:
        """Parse 'show ip ospf database router' output."""
        result = ShowIpOspfDatabaseRouterResult(processes={})
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("OSPF Router with"):
                break
            if line.startswith("Load for "):
                if load := cpu_load(line.removeprefix("Load for ")):
                    result["load"] = load
            elif line.startswith("Time source is "):
                result["time_source"] = line.removeprefix("Time source is ")
        for router_id, pid, lines in split_processes(output):
            process = ProcessEntry(router_id=router_id)
            if areas := _parse_areas(lines):
                process["areas"] = areas
            result["processes"][str(pid)] = process
        return result
