"""Parser for 'show ip ospf database' command on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AdvertisingRouter, AreaId, LinkStateId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf_database import (
        ShowIpOspfDatabaseResultWithNulls,
    )


# --- LSA type name mapping from section headers ---
_LSA_TYPE_MAP: dict[str, str] = {
    "Router Link States": "router",
    "Network Link States": "network",
    "Summary Network Link States": "summary",
    "Summary ASBR Link States": "asbr_summary",
    "Summary ASB Link States": "asbr_summary",
    "Opaque Area Link States": "opaque_area",
    "Opaque Link States": "opaque_link",
}


class LsaEntry(TypedDict):
    """Schema for a single LSA entry."""

    age: int
    seq: str
    checksum: str
    link_count: NotRequired[int]
    tag: NotRequired[int]


_LsaTable = dict[LinkStateId, dict[AdvertisingRouter, LsaEntry]]


class AreaEntry(TypedDict, total=False):
    """Schema for LSA entries within an area, keyed by LSA type."""

    router: _LsaTable
    network: _LsaTable
    summary: _LsaTable
    asbr_summary: _LsaTable
    opaque_area: _LsaTable
    opaque_link: _LsaTable


class ShowIpOspfDatabaseResult(TypedDict):
    """Schema for 'show ip ospf database' parsed output."""

    router_id: str
    process_id: str
    vrf: NotRequired[str]
    areas: NotRequired[dict[AreaId, AreaEntry]]
    external: NotRequired[_LsaTable]


_HEADER_RE = re.compile(
    r"^\s*OSPF Router with ID \((\S+)\)\s+\(Process ID (\S+)(?: VRF (\S+))?\)\s*$"
)

# --- Section header: LSA type (Area X) or Type-5 AS External ---
_AREA_SECTION_RE = re.compile(r"(.+? Link States)\s+\(Area (\S+)\)")
_EXTERNAL_SECTION = "Type-5 AS External Link States"

_LSA_RE = re.compile(
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+(\d+)\s+"
    r"(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)(?:\s+(\S+))?"
)


def _normalize_area(area: str) -> str:
    """Normalize area to dotted notation. '0' -> '0.0.0.0', '1' -> '0.0.0.1'."""
    if "." in area:
        return area
    num = int(area)
    return f"{(num >> 24) & 0xFF}.{(num >> 16) & 0xFF}.{(num >> 8) & 0xFF}.{num & 0xFF}"


def _parse_lsa_line(line: str, is_external: bool) -> tuple[str, str, LsaEntry] | None:
    """Parse a single LSA entry line.

    Returns (link_id, adv_router, entry) or None if the line doesn't match.
    """
    match = _LSA_RE.fullmatch(line)
    if not match:
        if re.match(
            rf"(?:{IPV4_ADDRESS}\s+{IPV4_ADDRESS}\b|\S+\s+\S+\s+\S+\s+0x\w+\s+0x\w+)",
            line,
        ):
            raise ValueError(f"Unreadable OSPF LSA row: {line}")
        return None

    entry: LsaEntry = {"age": int(match[3]), "seq": match[4], "checksum": match[5]}
    if match[6] and not placeholder(match[6]):
        if not match[6].isdecimal():
            raise ValueError(f"Unreadable OSPF LSA row: {line}")
        if is_external:
            entry["tag"] = int(match[6])
        else:
            entry["link_count"] = int(match[6])
    return match[1], match[2], entry


def _parse_header(output: str) -> ShowIpOspfDatabaseResult:
    """Extract router ID, process ID, and optional VRF from the output header."""
    header = None
    for line in output.splitlines():
        if match := _HEADER_RE.match(line):
            if header and match.groups() != header.groups():
                raise ValueError(f"Conflicting OSPF database header: {line}")
            header = match
    if not header:
        msg = "Could not parse OSPF database header (router ID and process ID)"
        raise ValueError(msg)
    result = ShowIpOspfDatabaseResult(router_id=header[1], process_id=header[2])
    if header[3]:
        result["vrf"] = header[3]
    return result


def _parse_database(output: str) -> tuple[dict[str, AreaEntry], _LsaTable | None]:
    """Keep the link ID and advertising router scoped to their LSA table."""
    areas: dict[str, AreaEntry] = {}
    external: _LsaTable | None = None
    table: _LsaTable | None = None

    for raw in output.splitlines():
        line = raw.strip()
        if section := _AREA_SECTION_RE.fullmatch(line):
            lsa_type = _LSA_TYPE_MAP.get(section[1])
            if lsa_type is None:
                table = None
                continue
            area = areas.setdefault(_normalize_area(section[2]), {})
            table = cast(dict[str, _LsaTable], area).setdefault(lsa_type, {})
        elif line == _EXTERNAL_SECTION:
            if external is None:
                external = {}
            table = external
        elif table is not None and (parsed := _parse_lsa_line(line, table is external)):
            link_id, adv_router, entry = parsed
            insert(table.setdefault(link_id, {}), adv_router, entry, line)

    return areas, external


@register(OS.CISCO_NXOS, "show ip ospf database asbr-summary")
@register(OS.CISCO_NXOS, "show ip ospf database external")
@register(OS.CISCO_NXOS, "show ip ospf database")
class ShowIpOspfDatabaseParser(
    BaseParser[ShowIpOspfDatabaseResult, "ShowIpOspfDatabaseResultWithNulls"]
):
    """Parser for 'show ip ospf database' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.OSPF,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfDatabaseResult:
        """Parse 'show ip ospf database' output."""
        result = _parse_header(output)
        areas, external = _parse_database(output)

        if areas:
            result["areas"] = areas

        if external is not None:
            result["external"] = external

        return result
