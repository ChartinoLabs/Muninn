"""Parser for 'show ipv6 ospf database' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AdvertisingRouter, AreaId, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_ospf_database import (
        ShowIpv6OspfDatabaseResultWithNulls,
    )


LsaId = Annotated[
    str, SchemaDoc("Fragment ID, link ID or prefix from the column after Seq#.")
]
LsaType = Annotated[
    str, SchemaDoc("LSA type in lowercase with underscores in place of spaces.")
]
ProcessId = Annotated[str, SchemaDoc("OSPF process name or number.")]


class Ospfv3LsaEntry(TypedDict):
    """Schema for a single LSA."""

    age: int
    do_not_age: NotRequired[bool]
    seq: str
    link_count: NotRequired[int]
    bits: NotRequired[str]
    router_count: NotRequired[int]
    destination_router_id: NotRequired[str]
    interface: NotRequired[str]
    referenced_lsa_type: NotRequired[str]
    referenced_lsa_id: NotRequired[int]


# Advertising router -> link-state ID (prefix, link ID or fragment ID) -> LSA
LsaTable = dict[AdvertisingRouter, dict[LsaId, Ospfv3LsaEntry]]


class Ospfv3ProcessEntry(TypedDict):
    """Schema for an OSPFv3 process."""

    router_id: str
    areas: NotRequired[dict[AreaId, dict[LsaType, LsaTable]]]
    as_external: NotRequired[LsaTable]


class ShowIpv6OspfDatabaseResult(TypedDict):
    """Schema for 'show ipv6 ospf database' parsed output."""

    processes: dict[ProcessId, Ospfv3ProcessEntry]


_PROCESS_RE = re.compile(
    r"^\s*OSPFv3 Router with ID \((\S+)\) \(Process ID (\d+)\)\s*$"
)
_SECTION_RE = re.compile(
    r"^\s+(?:Type-\d+ )?(.+?)(?: \(Type-\d+\))? Link States"
    r"(?: \(Area (\S+)\))?\s*$"
)
_HEADER_RE = re.compile(r"^ADV Router\s+Age\s+Seq#\s+(.+?)\s*$")
_ROW_RE = re.compile(
    r"^\s*(?P<adv_router>\d\S+)\s+(?P<age>\d+)\s*(?P<dna>\(DNA\))?\s+"
    r"(?P<seq>0x[0-9A-Fa-f]+)\s+(?P<rest>.+?)\s*$"
)

# Column heading -> (field, value type). The first column is the LSA's key.
_COLUMNS: dict[str, tuple[str, type[int] | type[str]]] = {
    "Link count": ("link_count", int),
    "Bits": ("bits", str),
    "Rtr count": ("router_count", int),
    "Dest RtrID": ("destination_router_id", str),
    "Interface": ("interface", str),
    "Ref-lstype": ("referenced_lsa_type", str),
    "Ref-LSID": ("referenced_lsa_id", int),
}


def _parse_row(m: re.Match[str], columns: list[str]) -> tuple[str, Ospfv3LsaEntry]:
    """Return the LSA's link-state ID and entry."""
    # The last column (Bits) can hold several words.
    lsa_id, *values = m.group("rest").split(None, len(columns) - 1)
    entry: dict[str, object] = {"age": int(m.group("age")), "seq": m.group("seq")}
    if m.group("dna"):
        entry["do_not_age"] = True
    for column, value in zip(columns[1:], values, strict=False):
        if column in _COLUMNS and value != "None":
            field, convert = _COLUMNS[column]
            entry[field] = convert(value)
    if "interface" in entry:
        entry["interface"] = canonical_interface_name(
            str(entry["interface"]), os=OS.CISCO_IOSXE
        )
    return lsa_id, cast(Ospfv3LsaEntry, entry)


def _open_section(process: Ospfv3ProcessEntry, m: re.Match[str]) -> LsaTable:
    """Return the table that the section's rows belong in."""
    area = m.group(2)
    if area is None:
        return process.setdefault("as_external", {})
    lsa_type = m.group(1).lower().replace(" ", "_")
    return process.setdefault("areas", {}).setdefault(area, {}).setdefault(lsa_type, {})


@register(OS.CISCO_IOSXE, "show ipv6 ospf database")
class ShowIpv6OspfDatabaseParser(
    BaseParser[ShowIpv6OspfDatabaseResult, "ShowIpv6OspfDatabaseResultWithNulls"]
):
    """Parser for 'show ipv6 ospf database' command on IOS-XE.

    Example output:
                    OSPFv3 Router with ID (192.0.2.1) (Process ID 1)

                        Router Link States (Area 0)

        ADV Router       Age         Seq#        Fragment ID  Link count  Bits
         192.0.2.1       21          0x80000007  0            1           B E
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6OspfDatabaseResult:
        """Parse 'show ipv6 ospf database' output.

        Args:
            output: Raw CLI output from 'show ipv6 ospf database' command.

        Returns:
            LSAs keyed by process, area, LSA type, advertising router and
            link-state ID. AS-external LSAs have no area.

        Raises:
            ValueError: If no OSPFv3 process is found in the output.
        """
        processes: dict[str, Ospfv3ProcessEntry] = {}
        process: Ospfv3ProcessEntry | None = None
        table: LsaTable = {}
        columns: list[str] = []

        for line in output.splitlines():
            if m := _PROCESS_RE.match(line):
                process = {"router_id": m.group(1)}
                processes[m.group(2)] = process
            elif process is None:
                continue
            elif m := _SECTION_RE.match(line):
                table = _open_section(process, m)
            elif m := _HEADER_RE.match(line):
                columns = re.split(r"\s{2,}", m.group(1))
            elif m := _ROW_RE.match(line):
                lsa_id, entry = _parse_row(m, columns)
                table.setdefault(m.group("adv_router"), {})[lsa_id] = entry

        if not processes:
            msg = "No OSPFv3 process found in output"
            raise ValueError(msg)

        return {"processes": processes}
