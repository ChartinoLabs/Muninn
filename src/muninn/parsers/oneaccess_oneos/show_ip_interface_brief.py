"""Parse OneAccess OneOS 'show ip interface brief' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    boolean,
    cells,
    insert,
    lines,
    port,
    require,
    table,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_ip_interface_brief import (
        ShowIpInterfaceBriefResultWithNulls,
    )


class Interface(TypedDict):
    """Brief interface state."""

    ip_address: NotRequired[str]
    ok: NotRequired[bool]
    status: NotRequired[str]
    protocol: NotRequired[str]
    description: NotRequired[str]


class ShowIpInterfaceBriefResult(TypedDict):
    """IP address and status by interface."""

    interfaces: dict[InterfaceName, Interface]


_NAME = r"\S+ \d[\d/.]*"
_ROW = (
    rf"({_NAME})\s+(\S+)\s+(\S+)\s+"
    r"(\S+(?: \S+)*)\s+(\S+)(?:\s{2,}(.+))?"
)


def _rows(rows: list[str]) -> list[str]:
    data = iter(table(rows, "Interface IP-Address OK? Status Protocol Description"))
    result = []
    for row in data:
        if re.fullmatch(_NAME, row):
            row += " " + next(data, "")
        result.append(row)
    return result


def _columns(row: str, heading: str) -> tuple[str, ...]:
    # OneOS 5 pads Interface three spaces more and Protocol one less
    # than the heading. Keep empty columns in place in aligned rows.
    if heading.index("IP-Address") == 23:
        offsets = (26, 42, 46, 68, 76)
    else:
        offsets = tuple(
            heading.index(label)
            for label in ("IP-Address", "OK?", "Status", "Protocol", "Description")
        )
    match = re.fullmatch(_ROW, row)
    if (
        match
        and match[6]
        and match.start(3) < offsets[2]
        and match.start(5) >= offsets[3]
    ):
        return match.groups()
    name = row[: offsets[0]].rstrip()
    fields = tuple(
        row[a:b].rstrip()
        for a, b in zip(offsets, (*offsets[1:], len(row)), strict=True)
    )
    if (
        re.fullmatch(_NAME, name)
        and any(fields)
        and all(not field.startswith(" ") for field in fields)
        and all(row[i - 1 : i] in ("", " ") for i in offsets[1:])
    ):
        return (name, *fields)
    # Long values can push the following columns to the right.
    return require(_ROW, row).groups()


@register(OS.ONEACCESS_ONEOS, "show ip interface brief")
class ShowIpInterfaceBriefParser(
    BaseParser[ShowIpInterfaceBriefResult, "ShowIpInterfaceBriefResultWithNulls"]
):
    """Parse 'show ip interface brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowIpInterfaceBriefResult:
        """Read IP address and status by interface."""
        interfaces: dict[str, Interface] = {}
        rows = lines(output, cls.command)
        for row in _rows(rows):
            name, *values = _columns(row, rows[0])
            entry = cells(
                row,
                ("ip_address", "ok", "status", "protocol", "description"),
                values,
                {"ok": boolean},
            )
            insert(interfaces, port(name), cast(Interface, entry), row)
        return {"interfaces": interfaces}
