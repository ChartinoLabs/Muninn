"""Parse IOS-XE show lisp multihoming site-id database output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fields import number_fields
from ._lisp_multihoming import Peer, address, peers
from ._lisp_reports import NAME, present
from ._lisp_tables import (
    Eid as EidPrefix,
    InstanceId,
    Locator,
    RouterId,
    SiteId,
    table_rows,
)
from ._security import NUMBER as COUNT

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_multihoming_site_id_database import (
        ShowLispMultihomingSiteIdDatabaseResultWithNulls,
    )


class MapServer(TypedDict, total=False):
    """Map-server acknowledgement and domain."""

    uptime: str
    ack: str
    domain_id: int


class Mapping(TypedDict):
    """Database mapping and locator discovery settings."""

    locator_set: NotRequired[str]
    auto_discover_rlocs: NotRequired[bool]
    uptime: NotRequired[str]
    last_change: NotRequired[str]
    domain_id: NotRequired[str]
    service_insertion: NotRequired[str]
    locators: NotRequired[dict[Locator, Peer]]
    map_servers: NotRequired[dict[Locator, MapServer]]


class Site(TypedDict, total=False):
    """Site-wide and per-instance EID mappings."""

    prefixes: dict[EidPrefix, Mapping]
    instances: dict[InstanceId, dict[EidPrefix, Mapping]]


class Database(TypedDict):
    """L2 multihoming mappings and optional database totals."""

    lsbs: NotRequired[str]
    entries_total: NotRequired[int]
    no_route: NotRequired[int]
    inactive: NotRequired[int]
    do_not_register: NotRequired[int]
    sites: dict[SiteId, Site]


class ShowLispMultihomingSiteIdDatabaseResult(TypedDict, total=False):
    """Database mappings by multihoming site ID."""

    routers: dict[RouterId, dict[InstanceId, Database]]
    sites: dict[SiteId, Site]


def _servers(lines: Lines, header: str) -> dict[str, MapServer]:
    servers: dict[str, MapServer] = {}
    pattern = rf"({IP_ADDRESS})\s+({CELL})\s+({CELL})\s+({NUMBER})"
    for row in table_rows(lines, header, pattern):
        server = MapServer()
        if present(row[2]):
            server["uptime"] = row[2]
        if present(row[3]):
            server["ack"] = row[3]
        if row[4].isdecimal():
            server["domain_id"] = int(row[4])
        add(servers, address(row[1], row[0]), server, row[0])
    if not servers:
        raise ValueError(f"Missing map-server row: {lines.next_line}")
    return servers


def _times(lines: Lines, mapping: Mapping) -> None:
    if times := lines.take(r"Uptime:\s+(.+), Last-change:\s+(.+)"):
        if present(times[1]):
            mapping["uptime"] = times[1]
        if present(times[2]):
            mapping["last_change"] = times[2]


def _mapping(lines: Lines, sites: dict[str, Site]) -> None:
    header = lines.expect(rf"(\S+), locator-set ({CELL})(, auto-discover-rlocs)?")
    mapping = Mapping()
    if header[3]:
        mapping["auto_discover_rlocs"] = True
    if present(header[2]):
        mapping["locator_set"] = header[2]
    _times(lines, mapping)
    if domain := lines.value(r"Domain-ID:\s+(.+)"):
        mapping["domain_id"] = domain
    site = sites.setdefault(lines.expect(r"L2 Multihoming Site ID:\s+(\d+)")[1], Site())
    if iid := lines.take(r"Instance-ID:\s+(\d+)"):
        prefixes = site.setdefault("instances", {}).setdefault(iid[1], {})
    else:
        prefixes = site.setdefault("prefixes", {})
    if service := lines.value(r"Service-Insertion:\s+(.+)"):
        mapping["service_insertion"] = service
    if lines.next_line.startswith("Locator "):
        mapping["locators"] = peers(lines)
    if servers := lines.take(r"Map-server\s+Uptime\s+ACK\s+Domain-ID"):
        mapping["map_servers"] = _servers(lines, servers[0])
    add(prefixes, header[1], mapping, header[0])


@register(OS.CISCO_IOSXE, "show lisp multihoming site-id * database")
@register(
    OS.CISCO_IOSXE,
    r"show lisp multihoming site-id (?P<site_id>\d+)"
    r" instance-id (?P<instance_id>\d+|\*) database",
    doc_template="show lisp multihoming site-id <site-id> "
    "instance-id <instance-id> database",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp multihoming site-id (?P<site_id>\d+) database (?P<prefix>{NAME})",
    doc_template="show lisp multihoming site-id <site-id> database <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp multihoming site-id (?P<site_id>\d+) database",
    doc_template="show lisp multihoming site-id <site-id> database",
)
class ShowLispMultihomingSiteIdDatabaseParser(
    BaseParser[
        ShowLispMultihomingSiteIdDatabaseResult,
        "ShowLispMultihomingSiteIdDatabaseResultWithNulls",
    ]
):
    """Parse show lisp multihoming site-id database."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispMultihomingSiteIdDatabaseResult:
        """Use only the site and instance IDs printed in each mapping."""
        lines = Lines(
            output,
            r"\$?show lisp multihoming site-id (?:\d+|\*) (?:instance-id (?:\d+|\*) "
            r")?database(?: \S+)?",
        )
        result = ShowLispMultihomingSiteIdDatabaseResult()
        while lines.rows:
            if header := lines.take(
                r"LISP ETR DN Mapping Database for LISP (\d+) EID-table N/A \(IID "
                r"(\d+)\), LSBs: (.+)"
            ):
                totals = lines.expect(
                    rf"Entries total {COUNT}, no-route {COUNT}, inactive {COUNT}, "
                    rf"do-not-register {COUNT}"
                )
                db = Database(
                    sites={},
                    **number_fields(
                        totals,
                        "entries_total",
                        "no_route",
                        "inactive",
                        "do_not_register",
                    ),
                )
                if present(header[3]):
                    db["lsbs"] = header[3]
                add(
                    result.setdefault("routers", {}).setdefault(header[1], {}),
                    header[2],
                    db,
                    header[0],
                )
                while lines.rows and not lines.next_line.startswith("LISP ETR "):
                    _mapping(lines, db["sites"])
                if not db["sites"] and db.get("entries_total") != 0:
                    raise ValueError(f"Missing multihoming mappings: {header[0]}")
            else:
                _mapping(lines, result.setdefault("sites", {}))
        return result
