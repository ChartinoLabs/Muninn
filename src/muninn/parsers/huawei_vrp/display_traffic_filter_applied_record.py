"""Parse Huawei VRP 'display traffic-filter applied-record' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.huawei_vrp._vrp_fields import (
    blocks,
    insert,
    lines,
    port_name,
    totals,
)
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_traffic_filter_applied_record import (
        DisplayTrafficFilterAppliedRecordResultWithNulls,
    )


Direction = Annotated[str, SchemaDoc("Traffic filter direction.")]
Profile = Annotated[str, SchemaDoc("Traffic profile name.")]


class Filters(TypedDict, total=False):
    """Named and numbered ACLs applied in one direction."""

    acl_names: list[str]
    acl_numbers: list[str]


class Records(TypedDict, total=False):
    """Keep unqualified filters separate from explicit address families."""

    filters: Filters
    address_families: dict[AddressFamily, Filters]


class DisplayTrafficFilterAppliedRecordResult(TypedDict):
    """Applied records by interface or traffic profile and direction."""

    interfaces: dict[InterfaceName, dict[Direction, Records]]
    interface_total: NotRequired[int]
    traffic_profiles: NotRequired[dict[Profile, dict[Direction, Records]]]
    traffic_profile_total: NotRequired[int]


_RECORD = re.compile(r"(\S+)\s+(\S+)\s+(?:(\S+)\s+)?acl\s+(?:name\s+(\S+)|(\d+))", re.I)


def _table(rows: list[str], *, ports: bool) -> dict[str, dict[str, Records]]:
    entries: dict[str, dict[str, Records]] = {}
    for row in rows:
        match = _RECORD.fullmatch(row)
        if not match:
            raise ValueError(f"Invalid applied record: {row}")
        name, direction, family, acl_name, number = match.groups()
        if ports:
            name = port_name(name, row)
        records = entries.setdefault(name, {}).setdefault(direction, {})
        if populated(family):
            filters = records.setdefault("address_families", {}).setdefault(family, {})
        else:
            filters = records.setdefault("filters", {})
        if acl_name:
            values = filters.setdefault("acl_names", [])
        else:
            values = filters.setdefault("acl_numbers", [])
        identifier = acl_name or number
        if identifier in values or not populated(identifier):
            raise ValueError(f"Invalid or duplicate applied record: {row}")
        values.append(identifier)
    return entries


@register(OS.HUAWEI_VRP, "display traffic-filter applied-record")
class DisplayTrafficFilterAppliedRecordParser(
    BaseParser[
        DisplayTrafficFilterAppliedRecordResult,
        "DisplayTrafficFilterAppliedRecordResultWithNulls",
    ]
):
    """Parse 'display traffic-filter applied-record'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayTrafficFilterAppliedRecordResult:
        """Parse the output of 'display traffic-filter applied-record'."""
        header = re.compile(r"(Interface|Traffic profile)\s+Direction\s+AppliedRecord")
        result: dict[str, object] = {}
        data = unwrap_names(lines(output, aligned=True))
        for match, rows in blocks([row.strip() for row in data], header):
            if not rows:
                raise ValueError(f"Missing applied records: {match[0]}")
            key = match[1].lower().replace(" ", "_")
            summary = totals(rows.pop(), ("Total",))
            insert(result, key + "s", _table(rows, ports=key == "interface"), match[0])
            if "total" in summary:
                result[key + "_total"] = summary["total"]
        if "interfaces" not in result:
            raise ValueError("Missing interface records")
        return cast(DisplayTrafficFilterAppliedRecordResult, result)
