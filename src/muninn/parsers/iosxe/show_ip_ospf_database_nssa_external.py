"""Parser for 'show ip ospf database nssa-external' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import NUMBER, check_key, processes, reported, sections
from muninn.registry import register
from muninn.schema import (
    AdvertisingRouter,
    AreaId,
    LinkStateId,
    OspfProcessId,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_database_nssa_external import (
        ShowIpOspfDatabaseNssaExternalResultWithNulls,
    )


class NssaExternalLsaEntry(TypedDict):
    """Schema for a single NSSA external (Type-7) LSA entry."""

    ls_age: int
    options: str
    ls_type: str
    link_state_id: str
    advertising_router: str
    ls_seq_number: str
    checksum: str
    length: int
    network_mask: str
    mtid: NotRequired[int]
    link_state_id_description: NotRequired[str]
    metric_type_description: NotRequired[str]
    metric_type: NotRequired[int]
    tos: NotRequired[int]
    metric: NotRequired[int]
    forward_address: NotRequired[str]
    external_route_tag: NotRequired[int]


class AreaEntry(TypedDict):
    """NSSA external LSAs within a single OSPF area."""

    lsas: dict[LinkStateId, dict[AdvertisingRouter, NssaExternalLsaEntry]]


class ProcessEntry(TypedDict):
    """A single OSPF process with its NSSA external LSAs."""

    router_id: str
    areas: NotRequired[dict[AreaId, AreaEntry]]


class ShowIpOspfDatabaseNssaExternalResult(TypedDict):
    """Schema for 'show ip ospf database nssa-external' parsed output."""

    processes: dict[OspfProcessId, ProcessEntry]


# --- Header patterns ---
_AREA_RE = re.compile(
    r"^\s*(?:Displaying\s+)?Type-7 AS External Link States"
    r"\s*\(Area (\S+)\)\s*$"
)

# --- LSA field patterns ---
_LS_AGE_RE = re.compile(r"^\s*LS age:\s*(\d+)\s*$")
_OPTIONS_RE = re.compile(r"^\s*Options:\s*\((.+?)\)\s*$")
_LS_TYPE_RE = re.compile(r"^\s*LS Type:\s*(.+?)\s*$")
_LINK_STATE_ID_RE = re.compile(r"^\s*Link State ID:\s*(\S+)\s*(?:\((.+?)\s*\))?\s*$")
_ADV_ROUTER_RE = re.compile(r"^\s*Advertising Router:\s*(\S+)\s*$")
_LS_SEQ_RE = re.compile(r"^\s*LS Seq Number:\s*(\S+)\s*$")
_CHECKSUM_RE = re.compile(r"^\s*Checksum:\s*(\S+)\s*$")
_LENGTH_RE = re.compile(r"^\s*Length:\s*(\d+)\s*$")
_NETWORK_MASK_RE = re.compile(r"^\s*Network Mask:\s*(/\d+|\S+)\s*$")
_METRIC_TYPE_RE = re.compile(rf"^\s*Metric Type:\s*({NUMBER})\s*(?:\((.+?)\s*\))?\s*$")
_TOS_RE = re.compile(r"^\s*TOS:\s*(\d+)\s*$")
_METRIC_RE = re.compile(rf"^\s*Metric:\s*({NUMBER})\s*$")
_FORWARD_ADDR_RE = re.compile(r"^\s*Forward Address:\s*(\S+)\s*$")
_EXT_ROUTE_TAG_RE = re.compile(rf"^\s*External Route Tag:\s*({NUMBER})\s*$")


# Table-driven field matchers: (pattern, field_name, converter)
_STR_FIELDS: tuple[tuple[re.Pattern[str], str], ...] = (
    (_OPTIONS_RE, "options"),
    (_LS_TYPE_RE, "ls_type"),
    (_LINK_STATE_ID_RE, "link_state_id"),
    (_ADV_ROUTER_RE, "advertising_router"),
    (_LS_SEQ_RE, "ls_seq_number"),
    (_CHECKSUM_RE, "checksum"),
    (_NETWORK_MASK_RE, "network_mask"),
)

_INT_FIELDS: tuple[tuple[re.Pattern[str], str], ...] = (
    (_LS_AGE_RE, "ls_age"),
    (_LENGTH_RE, "length"),
    (_METRIC_TYPE_RE, "metric_type"),
    (re.compile(rf"MTID:\s*({NUMBER})"), "mtid"),
    (_TOS_RE, "tos"),
    (_METRIC_RE, "metric"),
    (_EXT_ROUTE_TAG_RE, "external_route_tag"),
)


def _parse_lsa_block(lines: list[str]) -> NssaExternalLsaEntry:
    """Parse a single NSSA external LSA without dropping unknown fields."""
    entry: dict[str, object] = {}
    seen: set[str] = set()
    for line in lines:
        for pattern, field in (
            *_STR_FIELDS,
            *_INT_FIELDS,
            (_FORWARD_ADDR_RE, "forward_address"),
        ):
            if match := pattern.fullmatch(line):
                if field in seen:
                    raise ValueError(f"Duplicate NSSA field: {line}")
                seen.add(field)
                value = match[1]
                if match.lastindex == 2 and reported(match[2]):
                    entry[f"{field}_description"] = match[2]
                if not reported(value) or (
                    field == "forward_address" and value == "0.0.0.0"  # nosec B104
                ):
                    break
                entry[field] = int(value) if (pattern, field) in _INT_FIELDS else value
                break
        else:
            raise ValueError(f"Invalid NSSA external LSA field: {line}")
    missing = NssaExternalLsaEntry.__required_keys__.difference(entry)
    if missing:
        raise ValueError(
            f"Incomplete NSSA external LSA at {lines[0]}: missing {sorted(missing)}"
        )
    return cast(NssaExternalLsaEntry, entry)


def _parse_areas(lines: list[str]) -> dict[str, AreaEntry]:
    areas: dict[str, AreaEntry] = {}
    # The routing bit line precedes an LSA and is not part of the one above it.
    lines = [line for line in lines if not line.startswith("Routing Bit Set on this")]
    for header, rows in sections(lines, _AREA_RE):
        check_key(areas, header[1], header[0])
        area: AreaEntry = {"lsas": {}}
        for age, fields in sections(rows, _LS_AGE_RE):
            lsa = _parse_lsa_block([age[0], *fields])
            routers = area["lsas"].setdefault(lsa["link_state_id"], {})
            check_key(
                routers,
                lsa["advertising_router"],
                f"Advertising Router: {lsa['advertising_router']}",
            )
            routers[lsa["advertising_router"]] = lsa
        areas[header[1]] = area
    return areas


@register(OS.CISCO_IOSXE, "show ip ospf database nssa")
@register(OS.CISCO_IOSXE, "show ip ospf database nssa-external")
class ShowIpOspfDatabaseNssaExternalParser(
    BaseParser[
        "ShowIpOspfDatabaseNssaExternalResult",
        "ShowIpOspfDatabaseNssaExternalResultWithNulls",
    ],
):
    """Parser for 'show ip ospf database nssa-external' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfDatabaseNssaExternalResult:
        """Parse 'show ip ospf database nssa-external' output."""
        result: ShowIpOspfDatabaseNssaExternalResult = {"processes": {}}
        for pid, router, lines in processes(output):
            entry: ProcessEntry = {"router_id": router}
            if lines:
                entry["areas"] = _parse_areas(lines)
            result["processes"][pid] = entry
        return result
