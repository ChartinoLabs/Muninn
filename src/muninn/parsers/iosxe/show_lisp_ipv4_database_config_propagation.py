"""Parse IOS-XE LISP IPv4 configuration propagation mappings."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, blocks
from muninn.parsers.iosxe._lisp_instance import (
    INSTANCE,
    IP,
    PAIR,
    ROUTER,
    InstanceId,
    Locator,
    MapServer,
    RouterId,
    counts,
    heading,
    instances,
    table_rows,
    values,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import AddressFamily, Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_database_config_propagation import (
        LispIpv4DatabaseConfigPropagationResultWithNulls,
    )


class DatabaseLocator(TypedDict):
    """Source, reachability, and preference for a locator."""

    priority: NotRequired[int]
    weight: NotRequired[int]
    source: NotRequired[str]
    state: NotRequired[str]


class ServerAck(TypedDict):
    """Map-server acknowledgement for a prefix."""

    uptime: NotRequired[str]
    ack: NotRequired[str]
    domain_id: NotRequired[str]


class Mapping(TypedDict):
    """Publication, timers, and locator and map-server tables for a prefix."""

    import_from: NotRequired[str]
    default_locator_set: NotRequired[str]
    flags: NotRequired[list[str]]
    uptime: NotRequired[str]
    last_change: NotRequired[str]
    service_insertion: NotRequired[str]
    extranet_iid: NotRequired[str]
    sourced_by: NotRequired[str]
    locators: NotRequired[dict[Locator, DatabaseLocator]]
    map_servers: NotRequired[dict[MapServer, ServerAck]]


class MappingDatabase(TypedDict):
    """Mapping database totals and locator status bits."""

    lsbs: NotRequired[str]
    entries_total: NotRequired[int]
    no_route: NotRequired[int]
    inactive: NotRequired[int]
    do_not_register: NotRequired[int]
    prefixes: dict[Prefix, Mapping]


class LispIpv4DatabaseConfigPropagationResult(TypedDict):
    """Mapping databases by router, instance, address family, and EID-table VRF."""

    routers: dict[
        RouterId, dict[InstanceId, dict[AddressFamily, dict[VrfName, MappingDatabase]]]
    ]


_HEADER = (
    r"LISP ETR (?P<af>IPv4) Mapping Database for LISP (?P<router>\d+) "
    rf"EID-table vrf (?P<vrf>\S+) \(IID (?P<iid>\d+)\), LSBs: (?P<lsbs>{CELL})"
)
_TOTAL = re.compile(
    rf"Entries total ({CELL}), no-route ({CELL}),"
    rf" inactive ({CELL}), do-not-register ({CELL})"
)
_PREFIX = (
    rf"({IPV4_PREFIX}), import from ([^,]+),"
    r" inherited from default locator-set ([^,\s]+)(?:, (.+))?"
)
_TIMES = re.compile(rf"Uptime: ({CELL}), Last-change: ({CELL})")
_EXTRANET = re.compile(rf"Extranet-IID:\s+({CELL})\s+\(Sourced by (.+)\)")
_LOCATOR = re.compile(rf"({IP})\s+{PAIR}\s+({CELL})\s+(.+)")
_SERVER = re.compile(rf"({IP})\s+({CELL})\s+({CELL})\s+({CELL})")


def _attributes(row: str) -> dict[str, str]:
    if m := _TIMES.fullmatch(row):
        return values(uptime=m[1], last_change=m[2])
    if m := _EXTRANET.fullmatch(row):
        return values(extranet_iid=m[1], sourced_by=m[2])
    if row.startswith("Service-Insertion:"):
        return values(service_insertion=row.partition(":")[2].strip())
    raise ValueError(f"Invalid mapping attribute: {row}")


def _locators(rows: list[str]) -> dict[str, DatabaseLocator]:
    locators: dict[str, DatabaseLocator] = {}
    for row in table_rows(rows, _LOCATOR):
        if not (loc := _LOCATOR.fullmatch(row)):
            raise ValueError(f"Invalid mapping locator: {row}")
        source, state = loc[4], loc[5]
        # A multiword state can match both fields when the source column is blank.
        if (
            loc.start(4) >= rows[0].index("State") - 1
            and not row[rows[0].index("Source") : loc.start(4)].strip()
        ):
            source, state = None, row[loc.start(4) :]
        fields = values(source=source, state=state) | counts(
            row, priority=loc[2], weight=loc[3]
        )
        add(locators, loc[1], cast(DatabaseLocator, fields), row)
    return locators


def _servers(rows: list[str]) -> dict[str, ServerAck]:
    servers: dict[str, ServerAck] = {}
    for row in table_rows(rows, _SERVER):
        if not (m := _SERVER.fullmatch(row)):
            raise ValueError(f"Invalid map-server row: {row}")
        ack = values(uptime=m[2], ack=m[3], domain_id=m[4])
        add(servers, m[1], cast(ServerAck, ack), row)
    return servers


def _mapping(m: re.Match[str], rows: list[str]) -> Mapping:
    fields: dict[str, object] = dict(values(import_from=m[2], default_locator_set=m[3]))
    if m[4]:
        fields["flags"] = [flag.strip() for flag in m[4].split(",")]
    entry = cast(Mapping, fields)
    start = next(
        (
            i
            for i, row in enumerate(rows)
            if row.startswith(("Locator ", "Map-server "))
        ),
        len(rows),
    )
    for row in rows[:start]:
        for key, value in _attributes(row).items():
            add(fields, key, value, row)
    columns = (
        r"Locator\s+Pri/Wgt\s+Source\s+State|Map-server\s+Uptime\s+ACK\s+Domain-ID"
    )
    for header, body in blocks(rows[start:], columns):
        if header[0].startswith("Locator"):
            add(fields, "locators", _locators([header[0], *body]), header[0])
        else:
            add(fields, "map_servers", _servers([header[0], *body]), header[0])
    return entry


def _database(lsbs: str, rows: list[str]) -> MappingDatabase:
    if not rows or not (m := _TOTAL.fullmatch(rows[0])):
        raise ValueError(f"Expected mapping counts: {rows[:1]}")
    totals = counts(
        rows[0], entries_total=m[1], no_route=m[2], inactive=m[3], do_not_register=m[4]
    )
    database = cast(MappingDatabase, values(lsbs=lsbs) | totals)
    database["prefixes"] = {}
    for match, body in blocks(rows[1:], _PREFIX):
        add(database["prefixes"], match[1], _mapping(match, body), match[0])
    if not database["prefixes"] and totals.get("entries_total"):
        raise ValueError(f"Missing mappings: {rows[0]}")
    return database


@register(
    OS.CISCO_IOSXE,
    rf"show lisp {INSTANCE} ipv4 database config-propagation"
    rf" (?P<eid_prefix>{IPV4_PREFIX})",
    doc_template=(
        "show lisp instance-id <instance-id>"
        " ipv4 database config-propagation <eid-prefix>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{ROUTER} ipv4 database config-propagation",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ipv4 database config-propagation"
    ),
)
class ShowLispIpv4DatabaseConfigPropagationParser(
    BaseParser[
        LispIpv4DatabaseConfigPropagationResult,
        "LispIpv4DatabaseConfigPropagationResultWithNulls",
    ]
):
    """Parse LISP IPv4 configuration propagation mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispIpv4DatabaseConfigPropagationResult:
        """Read IPv4 configuration propagation mappings."""
        result = LispIpv4DatabaseConfigPropagationResult(routers={})
        for router, iid, rows in instances(output, _HEADER):
            m = heading(_HEADER, rows[0], router, iid)
            tables = (
                result["routers"].setdefault(m["router"], {}).setdefault(m["iid"], {})
            )
            add(
                tables.setdefault(m["af"], {}),
                m["vrf"],
                _database(m["lsbs"], rows[1:]),
                rows[0],
            )
        return result
