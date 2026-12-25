"""Parser for 'show ip ospf database router detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    AdvertisingRouter,
    AreaId,
    LinkStateId,
    OspfProcessId,
    SchemaDoc,
    VrfName,
)
from muninn.tags import ParserTag

from ._ospf_database import PROCESS, Lsa, lsas
from ._routing import MISSING, blocks, fields, insert, lines_of, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf_database_router_detail import (
        ShowIpOspfDatabaseRouterDetailResultWithNulls,
    )


LinkId = Annotated[str, SchemaDoc("Router LSA link ID.")]
LinkData = Annotated[str, SchemaDoc("Network mask or router interface address.")]
Tos = Annotated[str, SchemaDoc("Type of service number.")]


class RouterLink(TypedDict):
    """One connection advertised in a router LSA."""

    connected_to: str
    link_id_type: str
    link_data_type: str
    tos_metric_count: NotRequired[int]
    tos_metrics: NotRequired[dict[Tos, int]]


class RouterLsa(Lsa):
    """Router LSA flags and links."""

    area_border_router: NotRequired[bool]
    as_border_router: NotRequired[bool]
    link_count: NotRequired[int]
    links: NotRequired[dict[LinkId, dict[LinkData, RouterLink]]]


class AreaEntry(TypedDict):
    """Router link states for one area."""

    router: dict[LinkStateId, dict[AdvertisingRouter, RouterLsa]]


class ProcessEntry(TypedDict):
    """Router ID and area databases."""

    router_id: str
    areas: dict[AreaId, AreaEntry]


class VrfEntry(TypedDict):
    """OSPF processes in this VRF."""

    processes: dict[OspfProcessId, ProcessEntry]


_AREA = re.compile(r"Router Link States \(Area (\S+)\)")
_FLAGS = (
    r"(?P<area_border_router>Area border router)",
    r"(?P<as_border_router>AS border router)",
    r"Number of links: (?P<link_count>\S+)",
)
_LINK = re.compile(r"Link connected to: (.+)")
_ID = re.compile(rf"\(Link ID\) (.+): ({IPV4_ADDRESS})")
_DATA = re.compile(rf"\(Link Data\) (.+): ({IPV4_ADDRESS})")
_METRIC = re.compile(rf"TOS\s+(\d+) Metric: (\d+|{MISSING})")


def _link(header: re.Match[str], body: list[str]) -> tuple[str, str, RouterLink]:
    if (
        len(body) < 2
        or not (link_id := _ID.fullmatch(body[0]))
        or not (data := _DATA.fullmatch(body[1]))
    ):
        raise ValueError(f"Missing link ID or data: {header[0]} {body[:2]}")
    link: RouterLink = {
        "connected_to": header[1],
        "link_id_type": link_id[1],
        "link_data_type": data[1],
    }
    for line in body[2:]:
        if count := re.fullmatch(rf"Number of TOS metrics: (\d+|{MISSING})", line):
            if "tos_metric_count" in link:
                raise ValueError(f"Duplicate TOS count: {line}")
            if present(count[1]):
                link["tos_metric_count"] = int(count[1])
        elif metric := _METRIC.fullmatch(line):
            if present(metric[2]):
                insert(
                    link.setdefault("tos_metrics", {}), metric[1], int(metric[2]), line
                )
        else:
            raise ValueError(f"Unrecognized link metric: {line}")
    return link_id[2], data[2], link


def _router(entry: dict[str, object], lines: list[str]) -> RouterLsa:
    start = next(
        (i for i, line in enumerate(lines) if _LINK.fullmatch(line)), len(lines)
    )
    entry.update(
        fields(
            lines[:start],
            _FLAGS,
            area_border_router=bool,
            as_border_router=bool,
            link_count=int,
        )
    )
    lsa = cast(RouterLsa, entry)
    if start < len(lines):
        for header, body in blocks(lines[start:], _LINK):
            link_id, data, link = _link(header, body)
            links = lsa.setdefault("links", {}).setdefault(link_id, {})
            insert(links, data, link, body[1])
    return lsa


class ShowIpOspfDatabaseRouterDetailResult(TypedDict):
    """Schema for 'show ip ospf database router detail' output."""

    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_NXOS,
    r"show ip ospf database router detail(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip ospf database router detail [vrf <vrf>]",
)
class ShowIpOspfDatabaseRouterDetailParser(
    BaseParser[
        ShowIpOspfDatabaseRouterDetailResult,
        "ShowIpOspfDatabaseRouterDetailResultWithNulls",
    ]
):
    """Parse 'show ip ospf database router detail' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfDatabaseRouterDetailResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, VrfEntry] = {}
        for header, lines in blocks(lines_of(output), PROCESS):
            router, process, vrf = header.groups()
            processes = vrfs.setdefault(vrf, {"processes": {}})["processes"]
            entry: ProcessEntry = {"router_id": router, "areas": {}}
            insert(processes, process, entry, header[0])
            for area, body in blocks(lines, _AREA):
                insert(
                    entry["areas"], area[1], {"router": lsas(body, _router)}, area[0]
                )
        return {"vrfs": vrfs}
