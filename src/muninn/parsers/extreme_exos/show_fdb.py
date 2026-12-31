"""Parse Extreme EXOS 'show fdb' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import (
    PORT,
    heading,
    insert,
    lines,
    port,
    unframed,
)
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_fdb import ShowFdbResultWithNulls

MacAddress = Annotated[str, SchemaDoc("Forwarding database MAC address.")]


class FdbEntry(TypedDict):
    """Forwarding entry including the port or virtual port list."""

    vlan_name: str
    age: NotRequired[int | str]
    flags: NotRequired[str]
    ports: NotRequired[list[str]]


class ShowFdbResult(TypedDict):
    """Forwarding entries by printed VLAN tag and MAC, and reported counts."""

    vlans: dict[VlanId, dict[MacAddress, FdbEntry]]
    total: int
    static: int
    permanent: int
    dynamic: int
    dropped: int
    locked: int
    locked_with_timeout: int
    fdb_aging_time: int


_ROW = re.compile(rf"({MAC_ADDRESS_COLON})\s+(\S+)\(\s*(\d+)\)(?:\s+(\S+))?")
_TOTAL = re.compile(
    r"Total: (\d+)\s+Static: (\d+)\s+Perm: (\d+)\s+Dyn: (\d+)\s+"
    r"Dropped: (\d+)\s+Locked: (\d+)\s+Locked with Timeout: (\d+)"
)


def _entry(row: str, header: str) -> tuple[str, str, FdbEntry]:
    flags_start = header.index("Flags")
    start = header.index("Port")
    match = _ROW.match(row)
    if match and match.start(4) >= flags_start:
        # With no age, the first token after the VLAN belongs to Flags.
        match = _ROW.fullmatch(row[:flags_start].rstrip())
    if not match:
        raise ValueError(f"Invalid FDB row: {row}")
    mac, name, tag, age = match.groups()
    if age:
        # Keep the flags and port list aligned when the age expands or shrinks.
        gap = len(row[match.end() :]) - len(row[match.end() :].lstrip())
        if gap == 2:
            offset = match.end() + gap - flags_start
            flags_start += offset
            start += offset
    entry = FdbEntry(vlan_name=name)
    if populated(age):
        entry["age"] = int(age) if age.isdecimal() else age
    if populated(flags := row[flags_start:start].strip()):
        entry["flags"] = flags
    if populated(names := row[start:].strip()):
        ports = re.split(r",\s*", names)
        if not all(re.fullmatch(PORT, item) for item in ports):
            raise ValueError(f"Invalid port list: {row}")
        entry["ports"] = [port(item) for item in ports]
    return tag, mac, entry


@register(OS.EXTREME_EXOS, "show fdb")
class ShowFdbParser(BaseParser[ShowFdbResult, "ShowFdbResultWithNulls"]):
    """Parse 'show fdb'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFdbResult:
        """Parse the output of 'show fdb'."""
        rows = lines(output)
        header = "MAC VLAN Name( Tag) Age Flags Port / Virtual Port List"
        data = unframed(heading(rows, header), "-+")
        total = _TOTAL.fullmatch(data[-2]) if len(data) >= 2 else None
        aging = re.fullmatch(r"FDB Aging time:\s+(\d+)", data[-1])
        if not total or not aging:
            raise ValueError(f"Invalid FDB totals: {data[-2:]}")
        vlans: dict[str, dict[str, FdbEntry]] = {}
        legend = False
        for row in data[:-2]:
            legend = legend or row.startswith("Flags :")
            if legend and re.match(r"(?:Flags :|\s+)\s*\w\s*- ", row):
                continue
            tag, mac, entry = _entry(row, rows[0])
            insert(vlans.setdefault(tag, {}), mac, entry, row)
        if not vlans:
            raise ValueError("Missing FDB rows")
        return ShowFdbResult(
            vlans=vlans,
            total=int(total[1]),
            static=int(total[2]),
            permanent=int(total[3]),
            dynamic=int(total[4]),
            dropped=int(total[5]),
            locked=int(total[6]),
            locked_with_timeout=int(total[7]),
            fdb_aging_time=int(aging[1]),
        )
