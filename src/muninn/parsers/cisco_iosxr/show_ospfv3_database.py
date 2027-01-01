"""IOS-XR OSPFv3 database tables."""

import re
from ipaddress import IPv4Address, IPv6Network
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import AdvertisingRouter, AreaId, OspfProcessId, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._ospf import insert, logical_lines, sections, tables

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospfv3_database import DatabasesWithNulls

LsaId = Annotated[
    str, SchemaDoc("Fragment ID, link ID, or prefix from the column after Seq#.")
]
LsaType = Annotated[str, SchemaDoc("LSA type from the area heading, such as `Router`.")]


class Lsa(TypedDict):
    """One advertisement for a fragment, link, or prefix."""

    age: int
    sequence_number: str
    link_count: NotRequired[int]
    router_count: NotRequired[int]
    destination_router_id: NotRequired[str]
    bits: NotRequired[str]
    interface: NotRequired[str]
    reference_ls_type: NotRequired[str]
    reference_ls_id: NotRequired[int]


Table = dict[AdvertisingRouter, dict[LsaId, Lsa]]


class Database(TypedDict):
    """Area tables by LSA type and process-wide Type-5 external LSAs."""

    router_id: str
    areas: NotRequired[dict[AreaId, dict[LsaType, Table]]]
    external: NotRequired[Table]


class Databases(TypedDict):
    """OSPFv3 databases by process."""

    processes: dict[OspfProcessId, Database]


_EXTERNAL = "Type-5 AS External"
_PREFIX_TABLES = {"Inter Area Prefix", "Type-7 AS External", _EXTERNAL}
_COLUMN_COUNTS = {
    "Router": 6,
    "Net": 5,
    "Inter Area Router": 5,
    "Link (Type-8)": 5,
    "Intra Area Prefix": 6,
    **dict.fromkeys(_PREFIX_TABLES, 4),
}
_SUMMARY_TABLES = _PREFIX_TABLES | {"Net", "Inter Area Router"}
# Keep the original row boundaries for Router, Link and Intra Area Prefix.
_ROW = re.compile(rf"{IPV4_ADDRESS}(?:\s|$)|\S+\s+\d+\s+0x[\da-fA-F]+\s+\d+(?:\s|$)")
# An address and a number alone can also introduce a status message.
# A missing advertiser still leaves the age, sequence and ID columns.
_ID = r"(?:\d+(?:\s|$)|\S*:\S*/\d+)"
_SUMMARY_ROW = re.compile(
    rf"{IPV4_ADDRESS}(?:$|\s{{2,}}\S+\s{{2,}}|\s+(?:\S+\s+)?0x"
    rf"|\s+\d+(?:$|\s+\S+\s+{_ID}))"
    rf"|(?:\S+\s+)?\d+\s+0x[\da-fA-F]+\s+{_ID}"
)


def _is_comment(line: str) -> bool:
    """Keep prose after 'Link States' from starting a table mid-section."""
    kind, _, tail = line.partition(" Link States ")
    return kind in _SUMMARY_TABLES and bool(tail) and not tail.startswith("(")


def _columns(kind: str, line: str) -> list[str]:
    # Bits and the "not set" placeholder can span multiple words.
    splits = {"Router": 5, "Net": 4, "Inter Area Router": 4}
    columns = line.split(maxsplit=splits.get(kind, -1))
    if len(columns) != _COLUMN_COUNTS[kind]:
        raise ValueError(f"Invalid LSA: {line}")
    if kind == "Router" and not re.fullmatch(
        r"[^,\s]+(?:,\s*[^,\s]+)*|[A-Za-z](?:\s+[A-Za-z])+", columns[5]
    ):
        raise ValueError(f"Invalid router bits: {line}")
    return columns


def _link_details(entry: Lsa, kind: str, value: str) -> None:
    """Read the single column following Link ID in five-column tables."""
    if kind == "Link (Type-8)":
        entry["interface"] = canonical_interface_name(value, os=OS.CISCO_IOSXR)
    elif value.lower() in {"--", "unknown", "not set"}:
        return
    elif kind == "Net":
        if not value.isdecimal():
            raise ValueError("Invalid router count")
        entry["router_count"] = int(value)
    elif kind == "Inter Area Router":
        IPv4Address(value)
        entry["destination_router_id"] = value


def _details(entry: Lsa, kind: str, extra: list[str]) -> None:
    missing = {"-", "none", "n/a"}
    if kind == "Router":
        if extra[0].lower() not in missing:
            entry["link_count"] = int(extra[0])
        if extra[1].lower() not in missing:
            entry["bits"] = extra[1]
    elif kind == "Intra Area Prefix":
        if extra[0].lower() not in missing:
            entry["reference_ls_type"] = extra[0]
        if extra[1].lower() not in missing:
            entry["reference_ls_id"] = int(extra[1])
    elif extra[0].lower() not in missing:
        _link_details(entry, kind, extra[0])


def _row(table: Table, kind: str, line: str) -> None:
    router, age, sequence, key, *extra = _columns(kind, line)
    if not IPV4_ADDRESS_RE.fullmatch(router) or not re.fullmatch(
        r"0x[\da-fA-F]+", sequence
    ):
        raise ValueError(f"Invalid LSA: {line}")
    try:
        if kind in _SUMMARY_TABLES:
            IPv4Address(router)
            if not age.isdecimal():
                raise ValueError("Invalid LSA age")
        entry = Lsa(age=int(age), sequence_number=sequence)
        if kind in _PREFIX_TABLES:
            if "/" not in key:
                raise ValueError("Missing prefix length")
            IPv6Network(key, strict=False)
        elif key.isdecimal():
            _details(entry, kind, extra)
        else:
            raise ValueError("Invalid fragment or link ID")
        insert(table.setdefault(router, {}), key, entry)
    except ValueError as exc:
        raise ValueError(f"{exc}: {line}") from exc


def _table(db: Database, kind: str, area: str | None) -> Table:
    if kind == _EXTERNAL:
        if area:
            raise ValueError(f"Unexpected area {area} for {kind}")
        return db.setdefault("external", {})
    if not area:
        raise ValueError(f"Missing area for {kind}")
    return db.setdefault("areas", {}).setdefault(area, {}).setdefault(kind, {})


def parse_database(output: str) -> Databases:
    """Read area and process-wide link-state tables."""
    result = Databases(processes={})
    lines = logical_lines(output)
    for header, body in sections(
        lines,
        "OSPFv3 Router with ID",
        rf"OSPFv3 Router with ID \(({IPV4_ADDRESS})\) \(Process ID (\S+)\)",
    ):
        db = Database(router_id=header[1])
        insert(result["processes"], header[2], db)
        table_lines = [line for line in body if not _is_comment(line)]
        for kind, area, rows in tables(table_lines):
            if kind not in _COLUMN_COUNTS:
                continue
            pattern = _SUMMARY_ROW if kind in _SUMMARY_TABLES else _ROW
            table = _table(db, kind, area)
            for line in rows:
                if pattern.match(line):
                    _row(table, kind, line)
    if not result["processes"]:
        raise ValueError("No OSPFv3 databases")
    return result


@register(
    OS.CISCO_IOSXR,
    r"show ospfv3(?: (?P<process_id>\S+))? database",
    doc_template="show ospfv3 [<process-id>] database",
)
class ShowOspfv3DatabaseParser(BaseParser[Databases, "DatabasesWithNulls"]):
    """Parse show ospfv3 database output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Databases:
        """Return records grouped by routing instance."""
        return parse_database(output)
