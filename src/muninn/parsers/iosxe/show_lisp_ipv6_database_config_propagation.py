"""Parse IOS-XE LISP IPv6 database config-propagation output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._lisp_eid import (
    ADDRESS,
    PREFERENCE,
    PREFIX,
    PREFIX_ARGUMENT,
    SCOPE,
    InstanceId,
    LocatorAddress,
    RouterId,
    fields,
    match_row,
    scoped,
    values,
)
from muninn.parsers.iosxe._routing import blocks
from muninn.registry import register
from muninn.schema import AddressFamily, Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_database_config_propagation import (
        ShowLispIpv6DatabaseConfigPropagationResultWithNulls,
    )


MapServer = Annotated[str, SchemaDoc("Map server address.")]


class DatabaseLocator(TypedDict):
    """Locator source, preference, and reachability states."""

    priority: NotRequired[int]
    weight: NotRequired[int]
    source: NotRequired[str]
    state: NotRequired[list[str]]


class Server(TypedDict):
    """Map server registration information."""

    uptime: NotRequired[str]
    ack: NotRequired[str]
    domain_id: NotRequired[str]


class Mapping(TypedDict):
    """Imported EID and its inherited locator set."""

    import_from: NotRequired[str]
    inherited_from: NotRequired[str]
    flags: NotRequired[list[str]]
    uptime: NotRequired[str]
    last_change: NotRequired[str]
    service_insertion: NotRequired[str]
    extranet_iid: NotRequired[str]
    sourced_by: NotRequired[str]
    locators: NotRequired[dict[LocatorAddress, DatabaseLocator]]
    map_servers: NotRequired[dict[MapServer, Server]]


class Database(TypedDict):
    """Mapping database status and entries."""

    lsbs: NotRequired[str]
    entries_total: NotRequired[int]
    no_route: NotRequired[int]
    inactive: NotRequired[int]
    do_not_register: NotRequired[int]
    prefixes: dict[Prefix, Mapping]


class ShowLispIpv6DatabaseConfigPropagationResult(TypedDict):
    """ETR databases by LISP router, instance, VRF, and address family."""

    routers: dict[
        RouterId, dict[InstanceId, dict[VrfName, dict[AddressFamily, Database]]]
    ]


_HEADER = rf"LISP ETR (?P<family>\S+) Mapping Database for {SCOPE}, LSBs: (?P<lsbs>\S+)"
_TOTALS = (
    r"Entries total (?P<entries_total>[^,]+), no-route (?P<no_route>[^,]+), "
    r"inactive (?P<inactive>[^,]+), do-not-register (?P<do_not_register>.+)"
)
_ENTRY = re.compile(
    rf"({PREFIX}), import from (?P<import_from>[^,]+), "
    r"inherited from (?P<inherited_from>[^,]+)(?:, (?P<flags>.+))?"
)
_FIELDS = (
    r"Uptime: (?P<uptime>\S+), Last-change: (?P<last_change>\S+)",
    r"Service-Insertion: (?P<service_insertion>.+)",
    r"Extranet-IID: (?P<extranet_iid>\S+) \(Sourced by (?P<sourced_by>.+)\)",
)
_LOCATOR = "Locator Pri/Wgt Source State"
_SERVER = "Map-server Uptime ACK Domain-ID"
_TABLES = re.compile(rf"{_LOCATOR}|{_SERVER}")


def _mapping(header: re.Match[str], body: list[str]) -> Mapping:
    data = values(header, lists=("flags",))
    start = next((i for i, row in enumerate(body) if _TABLES.fullmatch(row)), len(body))
    data.update(fields(body[:start], _FIELDS))
    entry = cast(Mapping, data)
    if start < len(body):
        for heading, rows in blocks(body[start:], _TABLES):
            if not rows:
                raise ValueError(f"Missing rows under {heading[0]}")
            if heading[0] == _LOCATOR and "locators" not in entry:
                entry["locators"] = _locators(rows)
            elif heading[0] == _SERVER and "map_servers" not in entry:
                entry["map_servers"] = _servers(rows)
            else:
                raise ValueError(f"Duplicate heading: {heading[0]}")
    return entry


def _locators(rows: list[str]) -> dict[str, DatabaseLocator]:
    locators: dict[str, DatabaseLocator] = {}
    pattern = rf"({ADDRESS}) {PREFERENCE} (?P<source>\S+) (?P<state>.+)"
    for row in rows:
        match = match_row(pattern, row)
        data = values(match, numbers=("priority", "weight"), lists=("state",))
        add(locators, match[1], cast(DatabaseLocator, data), row)
    return locators


def _servers(rows: list[str]) -> dict[str, Server]:
    servers: dict[str, Server] = {}
    pattern = rf"({ADDRESS}) (?P<uptime>\S+) (?P<ack>\S+) (?P<domain_id>\S+)"
    for row in rows:
        match = match_row(pattern, row)
        add(servers, match[1], cast(Server, values(match)), row)
    return servers


def _database(lsbs: str, rows: list[str]) -> Database:
    if not rows:
        raise ValueError("Missing database totals")
    totals = match_row(_TOTALS, rows[0])
    db = cast(
        Database,
        values(
            totals, numbers=("entries_total", "no_route", "inactive", "do_not_register")
        ),
    )
    if not is_placeholder(lsbs):
        db["lsbs"] = lsbs
    db["prefixes"] = {}
    if len(rows) == 1 and db.get("entries_total") == 0:
        return db
    for header, body in blocks(rows[1:], _ENTRY):
        add(db["prefixes"], header[1], _mapping(header, body), header[0])
    return db


@register(
    OS.CISCO_IOSXE,
    r"show lisp(?: (?P<lisp_id>\d+))? instance-id (?P<instance_id>\d+) "
    r"ipv6 database config-propagation",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> "
    "ipv6 database config-propagation",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp instance-id (?P<instance_id>\d+) "
    r"ipv6 database config-propagation " + PREFIX_ARGUMENT,
    doc_template="show lisp instance-id <instance-id> "
    "ipv6 database config-propagation <prefix>",
)
class ShowLispIpv6DatabaseConfigPropagationParser(
    BaseParser[
        ShowLispIpv6DatabaseConfigPropagationResult,
        "ShowLispIpv6DatabaseConfigPropagationResultWithNulls",
    ]
):
    """Read LISP IPv6 database config-propagation reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6DatabaseConfigPropagationResult:
        """Group the reported prefixes by LISP router, instance ID, and VRF."""
        result = ShowLispIpv6DatabaseConfigPropagationResult(routers={})
        for header, rows in scoped(output, _HEADER):
            instances = result["routers"].setdefault(header["router"], {})
            vrfs = instances.setdefault(header["iid"], {})
            families = vrfs.setdefault(header["vrf"], {})
            add(families, header["family"], _database(header["lsbs"], rows), header[0])
        return result
