"""Parse IOS-XE show ipv6 static recursive output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import IPV6
from muninn.parsers.iosxe._fhs import NUMBER, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_static_recursive import (
        ShowIpv6StaticRecursiveResultWithNulls,
    )

NextHop = Annotated[str, SchemaDoc("Recursive next-hop address.")]
Code = Annotated[str, SchemaDoc("Static route code.")]


class Path(TypedDict):
    """Distance and optional installation marker for a path."""

    distance: NotRequired[int]
    installed_in_rib: NotRequired[bool]


class Table(TypedDict):
    """Static routes with all printed code definitions."""

    codes: dict[Code, str]
    bracket_codes: dict[Code, list[str]]
    routes: dict[Prefix, dict[NextHop, Path]]


class ShowIpv6StaticRecursiveResult(TypedDict):
    """Recursive static routes per routing table."""

    vrfs: dict[VrfName, Table]


def _legend(lines: Lines) -> Table:
    table = Table(codes={}, bracket_codes={}, routes={})
    for item in lines.expect(r"Codes: (.+)")[1].split(", "):
        code, sep, value = item.partition(" - ")
        if not sep or not value:
            raise ValueError(f"Malformed code: {item}")
        add(table["codes"], code, value, item)
    lines.rows.appendleft(lines.expect(r"Codes for \[\]: (.+)")[1])
    while row := lines.take(r"(\S+ - .+)"):
        for item in re.split(r" (?=\S+ - )", row[1]):
            code, value = item.split(" - ", 1)
            values = table["bracket_codes"].setdefault(code, [])
            if value in values:
                raise ValueError(f"Duplicate code: {row[0]}")
            values.append(value)
    return table


@register(OS.CISCO_IOSXE, "show ipv6 static recursive")
class ShowIpv6StaticRecursiveParser(
    BaseParser[ShowIpv6StaticRecursiveResult, "ShowIpv6StaticRecursiveResultWithNulls"]
):
    """Parse show ipv6 static recursive."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6StaticRecursiveResult:
        """Read the CLI output."""
        lines = report_lines(output, cls.command)
        result = ShowIpv6StaticRecursiveResult(vrfs={})
        while lines.next_line:
            header = lines.expect(r"IPv6 Static routes Table - (\S+)")
            table = _legend(lines)
            add(result["vrfs"], header[1], table, header[0])
            while row := lines.take(
                rf"(\*)?\s*({IPV6}/\d+) via ({IPV6}), distance ({NUMBER})"
            ):
                path = Path()
                if row[4].isdecimal():
                    path["distance"] = int(row[4])
                if row[1]:
                    path["installed_in_rib"] = True
                add(table["routes"].setdefault(row[2], {}), row[3], path, row[0])
            if not table["routes"]:
                raise ValueError(
                    f"Missing recursive routes: {lines.next_line or header[0]}"
                )
        return result
