"""Parse IOS-XE LISP map cache output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, VlanId, VrfName
from muninn.tags import ParserTag

from ._fields import add
from ._lisp_tables import (
    PRIORITY_WEIGHT,
    Eid,
    InstanceId,
    Locator,
    RouterId,
    locator_rows,
    reports,
)
from ._security import IP_ADDRESS, NUMBER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_map_cache import ShowLispMapCacheResultWithNulls


class CacheLocator(TypedDict):
    """Locator status and encapsulation."""

    uptime: NotRequired[str]
    state: NotRequired[str]
    priority: NotRequired[int]
    weight: NotRequired[int]
    encap_iid: NotRequired[str]


class Mapping(TypedDict):
    """A positive or negative mapping cache entry."""

    uptime: NotRequired[str]
    expires: NotRequired[str]
    via: NotRequired[str]
    state: NotRequired[str]
    negative_cache_action: NotRequired[str]
    sgt: NotRequired[int]
    software_only: NotRequired[bool]
    locators: NotRequired[dict[Locator, CacheLocator]]


class Cache(TypedDict):
    """EID table IID, reported count, and cached mappings."""

    iid: str
    entries: NotRequired[int]
    mappings: dict[Eid, Mapping]


class Tables(TypedDict):
    """Cache scoped to an EID table when one is reported."""

    vrfs: NotRequired[dict[VrfName, Cache]]
    vlans: NotRequired[dict[VlanId, Cache]]
    cache: NotRequired[Cache]
    eid_table_enabled: NotRequired[bool]


class Instance(TypedDict):
    """An instance banner can appear on its own."""

    address_families: NotRequired[dict[AddressFamily, Tables]]


class ShowLispMapCacheResult(TypedDict):
    """Mapping caches by router and instance."""

    routers: dict[RouterId, dict[InstanceId, Instance]]


def _locators(lines: Lines, header: str) -> dict[str, CacheLocator]:
    locators: dict[str, CacheLocator] = {}
    pattern = rf"({IP_ADDRESS})\s+(\S+)\s+(\S+)\s+{PRIORITY_WEIGHT}"
    encap = header.endswith("Encap-IID")
    if encap:
        pattern += r"(?:\s+(\S+))?"
    for row in locator_rows(lines, header, pattern):
        item: CacheLocator = {}
        if has_value(row[2]):
            item["uptime"] = row[2]
        if has_value(row[3]):
            item["state"] = row[3]
        if row[4]:
            item["priority"] = int(row[4])
        if row[5]:
            item["weight"] = int(row[5])
        if encap and has_value(row[6]):
            item["encap_iid"] = row[6]
        add(locators, row[1], item, row[0])
    return locators


def _mappings(lines: Lines) -> dict[str, Mapping]:
    mappings: dict[str, Mapping] = {}
    while lines.rows:
        row = lines.expect(
            r"(\S+), uptime: (\S+), expires: (\S+), via ([^,]+)(?:, (.+))?"
        )
        entry: Mapping = {}
        if has_value(row[2]):
            entry["uptime"] = row[2]
        if has_value(row[3]):
            entry["expires"] = row[3]
        if has_value(row[4]):
            entry["via"] = row[4]
        if has_value(row[5]):
            entry["state"] = row[5]
        if action := lines.value(r"Negative cache entry, action: (.+)"):
            entry["negative_cache_action"] = action
        _details(lines, entry)
        add(mappings, row[1], entry, row[0])
    return mappings


def _details(lines: Lines, entry: Mapping) -> None:
    if tag := lines.take(rf"SGT: {NUMBER}(, software only)?"):
        if tag[1]:
            entry["sgt"] = int(tag[1])
        if tag[2]:
            entry["software_only"] = True
    if header := lines.take(r"Locator\s+Uptime\s+State\s+Pri/Wgt(\s+Encap-IID)?"):
        entry["locators"] = _locators(lines, header[0])


def _table(
    lines: Lines, router: str, banner: str | None, instances: dict[str, Instance]
) -> None:
    if banner and not lines.rows:
        add(instances, banner, {}, f"instance-id {banner}")
        return
    if banner and (disabled := lines.take(r"% EID table not enabled for (\S+)\.")):
        add(
            instances,
            banner,
            {"address_families": {disabled[1]: {"eid_table_enabled": False}}},
            disabled[0],
        )
        return
    row = lines.expect(
        rf"LISP (\S+) Mapping Cache for (?:LISP {router} )?"
        rf"EID-table (?:vrf (\S+)|Vlan (\d+)|N/A) \(IID (\d+)\), {NUMBER} entries"
    )
    cache: Cache = {"iid": row[4], "mappings": _mappings(lines)}
    if row[5]:
        cache["entries"] = int(row[5])
    families = instances.setdefault(banner or row[4], {}).setdefault(
        "address_families", {}
    )
    tables = families.setdefault(row[1], {})
    if row[2]:
        add(tables.setdefault("vrfs", {}), row[2], cache, row[0])
    elif row[3]:
        add(tables.setdefault("vlans", {}), row[3], cache, row[0])
    elif "cache" in tables:
        raise ValueError(f"Duplicate cache: {row[0]}")
    else:
        tables["cache"] = cache


@register(
    OS.CISCO_IOSXE,
    r"show lisp all instance-id (?P<instance_id>\d+|\*) "
    r"(?P<service>[^\s|]+) map-cache",
    doc_template="show lisp all instance-id <instance-id> <service> map-cache",
)
class ShowLispMapCacheParser(
    BaseParser[ShowLispMapCacheResult, "ShowLispMapCacheResultWithNulls"]
):
    """Parse LISP map cache reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispMapCacheResult:
        """Read the reported LISP map cache."""
        result: ShowLispMapCacheResult = {"routers": {}}
        for router, banner, lines in reports(output):
            _table(lines, router, banner, result["routers"].setdefault(router, {}))
        return result
