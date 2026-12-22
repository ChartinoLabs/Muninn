"""IOS-XR OSPFv3 database tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import AdvertisingRouter, AreaId, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._ospf import insert, logical_lines, sections, tables

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospfv3_database import DatabasesWithNulls

LsaId = Annotated[str, SchemaDoc("Fragment ID or link ID from the column after Seq#.")]
LsaType = Annotated[str, SchemaDoc("LSA type from the area heading, such as `Router`.")]
ProcessId = Annotated[str, SchemaDoc("OSPF process name or number.")]


class Lsa(TypedDict):
    """One fragment or link."""

    age: int
    sequence_number: str
    link_count: NotRequired[int]
    bits: NotRequired[str]
    interface: NotRequired[str]
    reference_ls_type: NotRequired[str]
    reference_ls_id: NotRequired[int]


Table = dict[AdvertisingRouter, dict[LsaId, Lsa]]


class Database(TypedDict):
    """Area tables by type, advertising router and fragment or link ID."""

    router_id: str
    areas: NotRequired[dict[AreaId, dict[LsaType, Table]]]


class Databases(TypedDict):
    """OSPFv3 databases by process."""

    processes: dict[ProcessId, Database]


def _columns(kind: str, line: str) -> list[str]:
    columns = line.split(maxsplit=5)
    if (
        kind == "Router"
        and len(columns) == 6
        and not re.fullmatch(
            r"[^,\s]+(?:,\s*[^,\s]+)*|[A-Za-z](?:\s+[A-Za-z])+", columns[5]
        )
    ):
        raise ValueError(f"Invalid router bits: {line}")
    if kind != "Router" and len(columns) == 6 and len(columns[5].split()) != 1:
        raise ValueError(f"Invalid LSA: {line}")
    if len(columns) != (5 if kind == "Link (Type-8)" else 6):
        raise ValueError(f"Invalid LSA: {line}")
    return columns


def _row(table: Table, kind: str, line: str) -> None:
    router, age, sequence, key, *extra = _columns(kind, line)
    if (
        not IPV4_ADDRESS_RE.fullmatch(router)
        or not key.isdecimal()
        or not re.fullmatch(r"0x[\da-fA-F]+", sequence)
    ):
        raise ValueError(f"Invalid LSA: {line}")
    entry = Lsa(age=int(age), sequence_number=sequence)
    missing = {"-", "none", "n/a"}
    if kind == "Router":
        if extra[0].lower() not in missing:
            entry["link_count"] = int(extra[0])
        if extra[1].lower() not in missing:
            entry["bits"] = extra[1]
    elif kind == "Link (Type-8)":
        if extra[0].lower() not in missing:
            entry["interface"] = canonical_interface_name(extra[0], os=OS.CISCO_IOSXR)
    else:
        if extra[0].lower() not in missing:
            entry["reference_ls_type"] = extra[0]
        if extra[1].lower() not in missing:
            entry["reference_ls_id"] = int(extra[1])
    insert(table.setdefault(router, {}), key, entry)


def parse_database(output: str) -> Databases:
    """Read link-state tables within each area."""
    result = Databases(processes={})
    lines = logical_lines(output)
    for header, body in sections(
        lines,
        "OSPFv3 Router with ID",
        rf"OSPFv3 Router with ID \(({IPV4_ADDRESS})\) \(Process ID (\S+)\)",
    ):
        db = Database(router_id=header[1])
        insert(result["processes"], header[2], db)
        for kind, area, rows in tables(body):
            if kind not in {"Router", "Link (Type-8)", "Intra Area Prefix"}:
                continue
            if not area:
                raise ValueError(f"Missing area for {kind}")
            table = db.setdefault("areas", {}).setdefault(area, {}).setdefault(kind, {})
            for line in rows:
                if re.match(
                    rf"{IPV4_ADDRESS}(?:\s|$)|\S+\s+\d+\s+0x[\da-fA-F]+\s+\d+(?:\s|$)",
                    line,
                ):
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
