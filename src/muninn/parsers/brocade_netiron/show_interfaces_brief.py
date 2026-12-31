"""Parse Brocade NetIron 'show interfaces brief' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    blocks,
    cells,
    flag,
    insert,
    lines,
    port,
)
from muninn.patterns import MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_interfaces_brief import (
        ShowInterfacesBriefResultWithNulls,
    )


class InterfaceBrief(TypedDict):
    """Link status and the populated columns of one port."""

    link: NotRequired[str]
    port_state: NotRequired[str]
    duplex: NotRequired[str]
    speed: NotRequired[str]
    trunk: NotRequired[int]
    tag: NotRequired[bool]
    priority: NotRequired[str]
    mac_address: NotRequired[str]
    name: NotRequired[str]
    type: NotRequired[str]


class ShowInterfacesBriefResult(TypedDict):
    """Physical and logical ports by interface name."""

    interfaces: dict[InterfaceName, InterfaceBrief]


_WIDE = "Port Link Port-State Dupl Speed Trunk Tag Priori MAC Name Type"
_SHORT = "Port Link Port-State Speed Tag MAC Name"


def _columns(row: str, starts: list[int], wide: bool) -> list[str]:
    # Use the printed offsets for empty cells. If a long state shifts the
    # following columns, anchor the full-width Name and Type cells to MAC.
    end = starts[-2] if wide else starts[-1]
    offsets = starts[:-2] if wide else starts[:-1]
    words = list(re.finditer(r"\S+", row))
    if all(m.start() in offsets for m in words if m.start() < end):
        values = [
            row[pos:stop].strip()
            for pos, stop in zip(offsets, [*offsets[1:], end], strict=True)
        ]
        if len(row) < offsets[-1] or not any(values[1:]):
            raise ValueError(f"Incomplete port row: {row}")
    else:
        parts = words[: len(offsets)]
        if len(parts) < len(offsets):
            raise ValueError(f"Invalid port: {row}")
        values = [part[0] for part in parts]
        end += parts[-1].start() - offsets[-1]
        if len(words) > len(parts):
            end = min(end, words[len(parts)].start())
    if not wide:
        return [*values, row[end:].strip()]
    boundary = end + starts[-1] - starts[-2]
    if len(row[boundary:].split()) > 1:
        # An overflowing name ends at the separator before the type.
        return [*values, *row[end:].rsplit(maxsplit=1)]
    return [*values, row[end:boundary].strip(), row[boundary:].strip()]


def _entry(row: str, starts: list[int], wide: bool) -> tuple[str, InterfaceBrief]:
    names = ("port_state", "speed", "tag", "mac_address", "name")
    if wide:
        names = (
            "port_state",
            "duplex",
            "speed",
            "trunk",
            "tag",
            "priority",
            "mac_address",
            "name",
            "type",
        )
    name, link, *values = _columns(row, starts, wide)
    if not re.fullmatch(r"(?:\d+/|[a-zA-Z]+)\d+", name):
        raise ValueError(f"Invalid port: {row}")
    fields = dict(zip(names, values, strict=True))
    tag = fields.pop("tag")
    mac = fields["mac_address"]
    if populated(mac) and not MAC_ADDRESS_RE.fullmatch(mac):
        raise ValueError(f"Invalid MAC: {row}")
    entry = InterfaceBrief()
    if populated(link):
        entry["link"] = link
    if populated(tag):
        entry["tag"] = flag(tag, row, "yes", "no")
    cast(dict, entry).update(
        cells(row, tuple(fields), fields.values(), numbers=("trunk",))
    )
    return port(name), entry


@register(OS.BROCADE_NETIRON, "show interfaces brief")
class ShowInterfacesBriefParser(
    BaseParser[ShowInterfacesBriefResult, "ShowInterfacesBriefResultWithNulls"]
):
    """Parse 'show interfaces brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesBriefResult:
        """Parse the output of 'show interfaces brief'."""
        interfaces: dict[str, InterfaceBrief] = {}
        rows = lines(output, cls.command)
        for header, data in blocks(rows, r"Port\s+Link\s+Port-State\s+.+"):
            label = " ".join(header[0].split())
            if label not in (_SHORT, _WIDE) or not data:
                raise ValueError(f"Invalid port table: {header[0]}")
            starts = [m.start() for m in re.finditer(r"\S+", header[0])]
            for row in data:
                name, entry = _entry(row, starts, label == _WIDE)
                insert(interfaces, name, entry, row)
        return {"interfaces": interfaces}
