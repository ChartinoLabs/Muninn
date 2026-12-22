"""Parse IOS-XR `show msdp context`."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._multicast import blocks, interface, labels

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_msdp_context import ResultWithNulls


class CacheCount(TypedDict):
    """Current and peak cache occupancy."""

    current: int
    high_water_mark: int


class Context(TypedDict, total=False):
    """MSDP settings and counters."""

    vrf_id: str
    table_id: str
    active_tables: int
    total_tables: int
    ttl: int
    maximum_sas: int
    keepalive_period: int
    peer_timeout_period: int
    originator_address: str
    originator_interface: str
    default_peer_address: str
    sa_holdtime: int
    allow_encaps_count: int
    context_maximum_sas: int
    cache_groups: CacheCount
    cache_sources: CacheCount
    cache_rps: CacheCount
    cache_external_sas: CacheCount
    mrib_updates: int
    mrib_unchanged: int
    mrib_wildcard_routes: int
    mrib_source_routes: int
    drops_invalid_group: int
    drops_invalid_group_length: int
    drops_invalid_source: int
    drops_auto_rp_address: int


class Result(TypedDict):
    """Contexts by VRF."""

    vrfs: dict[VrfName, Context]


def _count(value: str) -> CacheCount:
    current, peak = value.split("/")
    return {"current": int(current), "high_water_mark": int(peak)}


def _cache(entry: Context, fields: dict[str, str]) -> None:
    if "Groups" in fields:
        entry["cache_groups"] = _count(fields["Groups"])
    if "Sources" in fields:
        entry["cache_sources"] = _count(fields["Sources"])
    if "RPs" in fields:
        entry["cache_rps"] = _count(fields["RPs"])
    if "External SAs" in fields:
        entry["cache_external_sas"] = _count(fields["External SAs"])


def _configuration(entry: Context, fields: dict[str, str]) -> None:
    if "Originator Address" in fields:
        entry["originator_address"] = fields["Originator Address"]
    if "Originator Interface Name" in fields:
        entry["originator_interface"] = interface(fields["Originator Interface Name"])
    if "Default Peer Address" in fields:
        entry["default_peer_address"] = fields["Default Peer Address"]
    if "SA Holdtime" in fields:
        entry["sa_holdtime"] = int(fields["SA Holdtime"])
    if "Allow Encaps Count" in fields:
        entry["allow_encaps_count"] = int(fields["Allow Encaps Count"])
    if "Context Maximum SAs" in fields:
        entry["context_maximum_sas"] = int(fields["Context Maximum SAs"])


def _mrib(entry: Context, fields: dict[str, str]) -> None:
    if "Total updates" in fields:
        entry["mrib_updates"] = int(fields["Total updates"])
    if "With no changes" in fields:
        entry["mrib_unchanged"] = int(fields["With no changes"])
    if "(*,G) routes" in fields:
        entry["mrib_wildcard_routes"] = int(fields["(*,G) routes"])
    if "(S,G) routes" in fields:
        entry["mrib_source_routes"] = int(fields["(S,G) routes"])
    if "Invalid group" in fields:
        entry["drops_invalid_group"] = int(fields["Invalid group"])
    if "Invalid group length" in fields:
        entry["drops_invalid_group_length"] = int(fields["Invalid group length"])
    if "Invalid source" in fields:
        entry["drops_invalid_source"] = int(fields["Invalid source"])
    if "Auto-RP Address" in fields:
        entry["drops_auto_rp_address"] = int(fields["Auto-RP Address"])


def _context(fields: dict[str, str]) -> Context:
    entry: Context = {}
    if "VRF ID" in fields:
        entry["vrf_id"] = fields["VRF ID"]
    if "Table ID" in fields:
        entry["table_id"] = fields["Table ID"]
    if "Table Count (Active/Total)" in fields:
        active, total = fields["Table Count (Active/Total)"].split("/")
        entry["active_tables"], entry["total_tables"] = int(active), int(total)
    if "TTL" in fields:
        entry["ttl"] = int(fields["TTL"])
    if "Maximum SAs" in fields:
        entry["maximum_sas"] = int(fields["Maximum SAs"])
    if "Keepalive Period" in fields:
        entry["keepalive_period"] = int(fields["Keepalive Period"])
    if "Peer Timeout Period" in fields:
        entry["peer_timeout_period"] = int(fields["Peer Timeout Period"])
    _configuration(entry, fields)
    _cache(entry, fields)
    _mrib(entry, fields)
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show msdp(?: vrf (?P<vrf_name>\S+))? context",
    doc_template="show msdp [vrf <vrf-name>] context",
)
class ShowMsdpContextParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show msdp context."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract msdp context data."""
        vrfs: dict[str, Context] = {}
        for header, lines in blocks(
            output, r"MSDP context information for (.+)", "MSDP context information"
        ):
            entry = _context(labels(lines))
            if not entry or header[1] in vrfs:
                raise ValueError("Empty or duplicate context")
            vrfs[header[1]] = entry
        return {"vrfs": vrfs}
