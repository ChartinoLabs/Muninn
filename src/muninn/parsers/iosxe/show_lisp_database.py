"""Parse IOS-XE LISP database output."""

import re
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
    MapServer,
    RouterId,
    lisp_lines,
    locator_rows,
)
from ._security import IP_ADDRESS, NUMBER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_database import ShowLispDatabaseResultWithNulls


class DatabaseLocator(TypedDict):
    """Configured or missing locator and any affinity IDs."""

    priority: NotRequired[int]
    weight: NotRequired[int]
    source: NotRequired[str]
    state: NotRequired[str]
    missing_in_configuration: NotRequired[bool]
    affinity_ids: NotRequired[list[int]]


class Server(TypedDict):
    """Map-server registration status."""

    uptime: NotRequired[str]
    ack: NotRequired[str]
    domain_id: NotRequired[str]


class Mapping(TypedDict):
    """Database mapping attributes, locators, and map servers."""

    dynamic_eid: NotRequired[str]
    flags: NotRequired[list[str]]
    inherited_from_default: NotRequired[bool]
    locator_set: NotRequired[str]
    no_route_to_eid_prefix: NotRequired[bool]
    uptime: NotRequired[str]
    last_change: NotRequired[str]
    domain_id: NotRequired[str]
    metric: NotRequired[int]
    multihoming_site_id: NotRequired[str]
    service_insertion: NotRequired[str]
    service_insertion_id: NotRequired[int]
    sgt: NotRequired[int]
    publish_mode: NotRequired[str]
    publish_instance_id: NotRequired[str]
    locators: NotRequired[dict[Locator, DatabaseLocator]]
    map_servers: NotRequired[dict[MapServer, Server]]


class Database(TypedDict):
    """Database statistics and local EID mappings."""

    eid_table: NotRequired[str]
    lsbs: NotRequired[str]
    entries_total: NotRequired[int]
    no_route: NotRequired[int]
    inactive: NotRequired[int]
    do_not_register: NotRequired[int]
    warnings: NotRequired[list[str]]
    mappings: dict[Eid, Mapping]


class Tables(TypedDict):
    """Mapping databases by EID table."""

    vrfs: NotRequired[dict[VrfName, Database]]
    vlans: NotRequired[dict[VlanId, Database]]
    database: NotRequired[Database]


class ShowLispDatabaseResult(TypedDict):
    """ETR databases with or without router IDs."""

    routers: NotRequired[dict[RouterId, dict[InstanceId, dict[AddressFamily, Tables]]]]
    instances: NotRequired[dict[InstanceId, dict[AddressFamily, Tables]]]


_HEADER = (
    r"LISP ETR (\S+) Mapping Database for (?:LISP (\d+) )?"
    r"EID-table (vrf \S+|Vlan \d+|default|N/A) \(IID (\d+)\), LSBs: (\S+)"
)
_MAPPING = (
    r"([^,\s]+), (?:dynamic-eid (\S+), )?((?:[^,]+, )*?)"
    r"(inherited from default )?locator-set ([^,\s]+)"
    r"((?:, [^,*]+)*?)( \*\*\* NO ROUTE TO EID PREFIX \*\*\*)?"
)


def _locators(lines: Lines, header: str) -> dict[str, DatabaseLocator]:
    locators: dict[str, DatabaseLocator] = {}
    for row in locator_rows(
        lines,
        header,
        rf"({IP_ADDRESS})\s+(?:(\*\*\* missing in configuration \*\*\*)"
        rf"|{PRIORITY_WEIGHT}\s+(\S+)(?:\s+(.+))?)",
    ):
        entry: DatabaseLocator = {}
        if row[2]:
            entry["missing_in_configuration"] = True
        if row[3]:
            entry["priority"] = int(row[3])
        if row[4]:
            entry["weight"] = int(row[4])
        if has_value(row[5]):
            entry["source"] = row[5]
        if has_value(row[6]):
            entry["state"] = row[6]
        if affinity := lines.value(r"Affinity-id:\s+(.+)"):
            if not re.fullmatch(r"\d+(?:\s*,\s*\d+)*", affinity):
                raise ValueError(f"Invalid Affinity-id: {affinity}")
            entry["affinity_ids"] = [int(value) for value in affinity.split(",")]
        add(locators, row[1], entry, row[0])
    return locators


def _servers(lines: Lines, header: str) -> dict[str, Server]:
    entries: dict[str, Server] = {}
    for row in locator_rows(
        lines, header, rf"({IP_ADDRESS})\s+(\S+)\s+(\S+)(?:\s+(\S+))?"
    ):
        item: Server = {}
        if has_value(row[2]):
            item["uptime"] = row[2]
        if has_value(row[3]):
            item["ack"] = row[3]
        if has_value(row[4]):
            item["domain_id"] = row[4]
        add(entries, row[1], item, row[0])
    return entries


def _attributes(lines: Lines, entry: Mapping) -> None:
    if (domain := lines.value(r"Domain-ID: (.+)")) and domain != "unset":
        entry["domain_id"] = domain
    if (metric := lines.number(r"Metric: (.+)")) is not None:
        entry["metric"] = metric
    if site := lines.value(r"Multihoming Site ID: (\S+)"):
        entry["multihoming_site_id"] = site
    _insertion(lines, entry)


def _insertion(lines: Lines, entry: Mapping) -> None:
    if service := lines.take(rf"Service-Insertion: (\S+)(?: \({NUMBER}\))?"):
        if has_value(service[1]):
            entry["service_insertion"] = service[1]
        if service[2]:
            entry["service_insertion_id"] = int(service[2])
    if (sgt := lines.number(r"SGT: (.+)")) is not None:
        entry["sgt"] = sgt
    if mode := lines.take(r"Publish-mode: (\S+)(?: instance-id (\d+))?"):
        if has_value(mode[1]):
            entry["publish_mode"] = mode[1]
        if mode[2]:
            entry["publish_instance_id"] = mode[2]


def _mapping(lines: Lines, row: re.Match[str]) -> Mapping:
    entry: Mapping = {}
    if has_value(row[5]):
        entry["locator_set"] = row[5]
    if times := lines.take(r"Uptime: (\S+), Last-change: (\S+)"):
        if has_value(times[1]):
            entry["uptime"] = times[1]
        if has_value(times[2]):
            entry["last_change"] = times[2]
    if has_value(row[2]):
        entry["dynamic_eid"] = row[2]
    if row[3] or row[6]:
        entry["flags"] = (
            (row[3] + row[6].removeprefix(", ")).removesuffix(", ").split(", ")
        )
    if row[4]:
        entry["inherited_from_default"] = True
    if row[7]:
        entry["no_route_to_eid_prefix"] = True
    _attributes(lines, entry)
    _tables(lines, entry)
    return entry


def _tables(lines: Lines, entry: Mapping) -> None:
    if header := lines.take(r"Locator\s+Pri/Wgt\s+Source\s+State"):
        entry["locators"] = _locators(lines, header[0])
    if header := lines.take(r"Map-serv(?:er)?\s+Uptime\s+ACK\s+Domain-ID"):
        entry["map_servers"] = _servers(lines, header[0])


def _database(lines: Lines, header: re.Match[str], tables: Tables) -> None:
    counts = lines.expect(
        rf"Entries total {NUMBER}, no-route {NUMBER}, inactive {NUMBER}, "
        rf"do-not-register {NUMBER}"
    )
    db: Database = {"mappings": {}}
    if has_value(header[5]):
        db["lsbs"] = header[5]
    if counts[1]:
        db["entries_total"] = int(counts[1])
    if counts[2]:
        db["no_route"] = int(counts[2])
    if counts[3]:
        db["inactive"] = int(counts[3])
    if counts[4]:
        db["do_not_register"] = int(counts[4])
    while warning := lines.take(r"\*\*\*\s+(.+?)\s+\*\*\*"):
        db.setdefault("warnings", []).append(warning[1])
    while row := lines.take(_MAPPING):
        add(db["mappings"], row[1], _mapping(lines, row), row[0])
    _store(tables, header, db)


def _store(tables: Tables, header: re.Match[str], db: Database) -> None:
    table = header[3]
    if table.startswith("vrf "):
        add(tables.setdefault("vrfs", {}), table[4:], db, header[0])
    elif table.startswith("Vlan "):
        add(tables.setdefault("vlans", {}), table[5:], db, header[0])
    elif "database" in tables:
        raise ValueError(f"Duplicate database: {header[0]}")
    else:
        if has_value(table):
            db["eid_table"] = table
        tables["database"] = db


def _header(lines: Lines) -> tuple[str | None, re.Match[str]]:
    banner = None
    if lines.take("=+"):
        banner = lines.expect(r"Output for router lisp (\d+) instance-id (\d+)")
        lines.expect("=+")
    header = lines.expect(_HEADER)
    if banner:
        if banner[2] != header[4] or (header[2] and header[2] != banner[1]):
            raise ValueError(f"Inconsistent LISP table: {header[0]}")
        return banner[1], header
    return header[2], header


@register(
    OS.CISCO_IOSXE,
    r"show lisp instance-id (?P<instance_id>\d+|\*) "
    r"(?P<service>[^\s|]+) database",
    doc_template="show lisp instance-id <instance-id> <service> database",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+) instance-id (?P<instance_id>\d+|\*) "
    r"(?P<service>[^\s|]+) database",
    doc_template="show lisp <lisp-id> instance-id <instance-id> <service> database",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp locator-table (?P<locator_table>[^\s|]+) instance-id "
    r"(?P<instance_id>\d+|\*) (?P<service>[^\s|]+) database",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    r"<service> database",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vrf (?P<vrf>[^\s|]+) (?P<service>[^\s|]+) "
    r"database",
    doc_template="show lisp eid-table vrf <vrf> <service> database",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table (?P<eid_table>vlan \d+|[^\s|]+) "
    r"(?P<service>[^\s|]+) database",
    doc_template="show lisp eid-table <eid-table> <service> database",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp instance-id (?P<instance_id>\d+|\*) "
    r"(?P<service>[^\s|]+) database (?P<prefix>[^\s|]+)",
    doc_template="show lisp instance-id <instance-id> <service> database <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+) instance-id (?P<instance_id>\d+|\*) "
    r"(?P<service>[^\s|]+) database (?P<prefix>[^\s|]+)",
    doc_template="show lisp <lisp-id> instance-id <instance-id> <service> database "
    r"<prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp locator-table (?P<rloc_vrf>[^\s|]+) instance-id "
    r"(?P<instance_id>\d+|\*) (?P<service>[^\s|]+) database (?P<prefix>[^\s|]+)",
    doc_template="show lisp locator-table <rloc-vrf> instance-id <instance-id> "
    r"<service> database <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table (?P<eid_vrf>[^\s|]+) (?P<service>[^\s|]+) "
    r"database (?P<prefix>[^\s|]+)",
    doc_template="show lisp eid-table <eid-vrf> <service> database <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vrf (?P<eid_vrf>[^\s|]+) (?P<service>[^\s|]+) "
    r"database (?P<prefix>[^\s|]+)",
    doc_template="show lisp eid-table vrf <eid-vrf> <service> database <prefix>",
)
class ShowLispDatabaseParser(
    BaseParser[ShowLispDatabaseResult, "ShowLispDatabaseResultWithNulls"]
):
    """Parse LISP database reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispDatabaseResult:
        """Read the reported LISP database."""
        lines = lisp_lines(output)
        result: ShowLispDatabaseResult = {}
        while lines.rows:
            router, row = _header(lines)
            if router:
                instances = result.setdefault("routers", {}).setdefault(router, {})
            else:
                instances = result.setdefault("instances", {})
            families = instances.setdefault(row[4], {})
            _database(lines, row, families.setdefault(row[1], {}))
        return result
