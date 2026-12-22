"""Detailed OSPF database records."""

import re
from collections.abc import Iterator
from typing import Annotated, NotRequired, Required, TypedDict

from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.schema import AdvertisingRouter, AreaId, SchemaDoc

from ._ospf import fields, insert, logical_lines, sections, tables
from ._ospf_opaque import TLV_HEADER, TeLink, TlvTable, te_links, tlvs

Tos = Annotated[str, SchemaDoc("Type of service number.")]
LinkId = Annotated[
    str,
    SchemaDoc("Neighbor's router ID, designated router's address or subnet number."),
]
LinkData = Annotated[
    str, SchemaDoc("Interface address or network mask from the Link Data field.")
]
TeLinkId = Annotated[str, SchemaDoc("Traffic engineering link ID.")]
InterfaceAddress = Annotated[str, SchemaDoc("Local interface IP address.")]
LinkStateId = Annotated[str, SchemaDoc("Link state ID from the Link State ID field.")]
LsaType = Annotated[
    str, SchemaDoc("LSA type from the area heading, such as `Summary Net`.")
]
VrfKey = Annotated[str, SchemaDoc("VRF name or `default` when no VRF name is shown.")]
ProcessId = Annotated[str, SchemaDoc("OSPF process name or number.")]


class RouterLink(TypedDict, total=False):
    """Link keyed by link ID and link data."""

    tos_count: int
    connection: Required[str]
    metrics: dict[Tos, int]


_ROUTERLINK = {
    "Number of TOS metrics:": r"(?P<tos_count>\d+)",
}


class Lsa(TypedDict, total=False):
    """Detailed link state advertisement."""

    age: int
    options: str
    ls_type: str
    link_state_id: str
    id_description: str
    advertising_router: str
    sequence_number: str
    checksum: str
    length: int
    exception_flag: str
    link_count: int
    network_mask: str
    metric_type: int
    metric_description: str
    tos: int
    metric: int
    forward_address: str
    tag: int
    opaque_type: int
    opaque_id: int
    mpls_te_router_id: str
    routing_bit: bool
    as_boundary_router: bool
    area_border_router: bool
    attached_routers: list[str]
    links: dict[LinkId, dict[LinkData, RouterLink]]
    te_links: dict[TeLinkId, dict[InterfaceAddress, TeLink]]
    tlvs: TlvTable


_LSA = {
    "LS age:": r"(?P<age>\d+)",
    "Options:": r"\((?P<options>.+)\)",
    "LS Type:": r"(?P<ls_type>.+)",
    "Link State ID:": (
        rf"(?P<link_state_id>{IPV4_ADDRESS})(?: \((?P<id_description>.+)\))?"
    ),
    "Advertising Router:": rf"(?P<advertising_router>{IPV4_ADDRESS})",
    "LS Seq Number:": r"(?P<sequence_number>[\da-fA-F]+)",
    "Checksum:": r"(?P<checksum>\S+)",
    "Length:": r"(?P<length>\d+)",
    "Exception Flag:": r"(?P<exception_flag>.+)",
    "Number of Links": r": (?P<link_count>\d+)",
    "Network Mask:": r"(?P<network_mask>\S+)",
    "Metric Type:": r"(?P<metric_type>\d+)(?: \((?P<metric_description>.+)\))?",
    "TOS:": r"(?P<tos>\d+)(?:\s+Metric: (?P<metric>\d+))?",
    "Metric:": r"(?P<metric>\d+)",
    "Forward Address:": rf"(?P<forward_address>{IPV4_ADDRESS})",
    "External Route Tag:": r"(?P<tag>\d+)",
    "Opaque Type:": r"(?P<opaque_type>\d+)",
    "Opaque ID:": r"(?P<opaque_id>\d+)",
    "MPLS TE router ID ": rf": (?P<mpls_te_router_id>{IPV4_ADDRESS})",
}


Table = dict[LinkStateId, dict[AdvertisingRouter, Lsa]]


class Database(TypedDict):
    """Area and process-wide tables by link state ID and advertiser."""

    router_id: str
    areas: NotRequired[dict[AreaId, dict[LsaType, Table]]]
    external: NotRequired[Table]


class Databases(TypedDict):
    """Databases by VRF and process."""

    vrfs: dict[VrfKey, dict[ProcessId, Database]]


def _router_links(lines: list[str]) -> dict[str, dict[str, RouterLink]]:
    links: dict[str, dict[str, RouterLink]] = {}
    for header, body in sections(
        lines, "Link connected to:", r"Link connected to: (.+)"
    ):
        link = fields(RouterLink, body, _ROUTERLINK)
        link["connection"] = header[1]
        identity: dict[str, str] = {}
        for line in body:
            if line.startswith("(Link "):
                if not (
                    row := re.fullmatch(
                        rf"\(Link (ID|Data)\) [^:]+: ({IPV4_ADDRESS})", line
                    )
                ):
                    raise ValueError(f"Malformed link: {line}")
                insert(identity, row[1], row[2])
            elif line.startswith("TOS "):
                if not (metric := re.fullmatch(r"TOS (\d+) Metrics: (\d+)", line)):
                    raise ValueError(f"Invalid TOS metric: {line}")
                insert(link.setdefault("metrics", {}), metric[1], int(metric[2]))
        if len(identity) != 2:
            raise ValueError("Incomplete router link")
        insert(links.setdefault(identity["ID"], {}), identity["Data"], link)
    return links


_ROUTING = "Routing Bit Set on this LSA"


def _records(lines: list[str]) -> Iterator[list[str]]:
    # Routing bit and exception flags precede the age of the next LSA.
    current: list[str] = []
    started = False
    for line in lines:
        if line == _ROUTING or line.startswith(("Exception Flag:", "LS age:")):
            if started:
                yield current
                current = []
                started = False
        if line.startswith(
            ("LS age:", "Options:", "LS Type:", "Link State ID:", "Advertising Router:")
        ):
            started = True
        current.append(line)
    if (
        started
        or _ROUTING in current
        or any(line.startswith("Exception Flag:") for line in current)
    ):
        yield current


def _add(table: Table, lines: list[str]) -> None:
    boundary = next(
        (i for i, line in enumerate(lines) if re.match(TLV_HEADER, line)), len(lines)
    )
    lines, attributes = lines[:boundary], lines[boundary:]
    entry = fields(
        Lsa, lines, _LSA, identities=("Link State ID:", "Advertising Router:")
    )
    if "link_state_id" not in entry or "advertising_router" not in entry:
        raise ValueError("Missing LSA identity")
    if _ROUTING in lines:
        entry["routing_bit"] = True
    if "AS Boundary Router" in lines:
        entry["as_boundary_router"] = True
    if "Area Border Router" in lines:
        entry["area_border_router"] = True
    _attached(entry, lines)
    _links(entry, lines)
    if parsed := tlvs(attributes):
        entry["tlvs"] = parsed
    if len(entry) == 2:
        raise ValueError("Empty LSA")
    insert(
        table.setdefault(entry.pop("link_state_id"), {}),
        entry.pop("advertising_router"),
        entry,
    )


def parse_database(output: str) -> Databases:
    """Parse per-area or external LSAs."""
    result = Databases(vrfs={})
    lines = logical_lines(output)
    for header, body in sections(
        lines,
        "OSPF Router with ID",
        rf"OSPF Router with ID \(({IPV4_ADDRESS})\) \(Process ID"
        r" ([^,\s)]+)(?:, VRF ([^)]+))?\)",
    ):
        db = Database(router_id=header[1])
        insert(result["vrfs"].setdefault(header[3] or "default", {}), header[2], db)
        for kind, area, rows in tables(body):
            if kind == "Type-5 AS External":
                table = db.setdefault("external", {})
            elif kind in {"Router", "Net", "Summary Net", "Type-10 Opaque Link Area"}:
                if not area:
                    raise ValueError(f"Missing area for {kind}")
                types = db.setdefault("areas", {}).setdefault(area, {})
                table = types.setdefault(kind, {})
            else:
                continue
            for record in _records(rows):
                _add(table, record)
    if not result["vrfs"]:
        raise ValueError("No OSPF database")
    return result


def _attached(entry: Lsa, lines: list[str]) -> None:
    for line in lines:
        if line.startswith("Attached Router:"):
            address = line.partition(":")[2].strip()
            if not IPV4_ADDRESS_RE.fullmatch(address):
                raise ValueError(f"Invalid attached router: {line}")
            entry.setdefault("attached_routers", []).append(address)


def _links(entry: Lsa, lines: list[str]) -> None:
    links = _router_links(lines)
    te = te_links(lines)
    if links:
        entry["links"] = links
    if te:
        entry["te_links"] = te
