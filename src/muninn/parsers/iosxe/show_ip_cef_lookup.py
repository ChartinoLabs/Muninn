"""Parse IOS-XE forwarding paths for a single IPv4 CEF lookup."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._cef import REPAIR, RepairPath, interface, repair
from ._cli import TimedHeader, timed_header
from ._command_output import command_body
from ._fields import add
from ._security import Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_cef_lookup import ShowIpCefLookupResultWithNulls

NextHop = Annotated[str, SchemaDoc("Forwarding next-hop IPv4 address.")]


class Path(TypedDict, total=False):
    """Label stack as printed, including local labels, and optional repair."""

    label: str
    repair_path: RepairPath


class Lookup(TypedDict):
    """Direct attachment or forwarding paths by neighbor and egress."""

    attached_to: NotRequired[str]
    next_hops: NotRequired[dict[NextHop, dict[InterfaceName, Path]]]


class ShowIpCefLookupResult(TimedHeader):
    """Matched forwarding prefix and optional load and time header."""

    prefixes: dict[Prefix, Lookup]


_HOP = rf"nexthop ({IPV4_ADDRESS}) ({INTERFACE_NAME})"
_BEFORE_INTERFACE = re.compile(rf"attached to|(?:nexthop|repair: \S+) {IPV4_ADDRESS}")


def _path_lines(lines: Lines) -> Lines:
    """Rejoin a wrapped egress or label stack without swallowing unrelated rows."""
    rows: list[str] = []
    for line in lines.rows:
        if rows and (
            _BEFORE_INTERFACE.fullmatch(rows[-1])
            or (line.startswith("label ") and re.fullmatch(_HOP, rows[-1]))
            or (" label " in rows[-1] and re.fullmatch(r"\d+(?:-\(local:\d+\))?", line))
        ):
            rows[-1] += " " + line
        else:
            rows.append(line)
    return Lines.from_rows(rows)


def _lookup(lines: Lines) -> Lookup:
    if attached := lines.take(rf"attached to ({INTERFACE_NAME})"):
        return Lookup(attached_to=interface(attached[1]))

    hops: dict[str, dict[str, Path]] = {}
    while lines.rows:
        row = lines.expect(_HOP + r"(?: label (.+))?")
        path = Path()
        if row[3] and has_value(row[3]):
            path["label"] = row[3]
        if alternate := lines.take(REPAIR):
            path["repair_path"] = repair(alternate)
        add(hops.setdefault(row[1], {}), interface(row[2]), path, row[0])
    if not hops:
        raise ValueError("Missing CEF forwarding path")
    return Lookup(next_hops=hops)


@register(
    OS.CISCO_IOSXE,
    rf"show ip cef (?P<address>{IPV4_ADDRESS})",
    doc_template="show ip cef <address>",
)
class ShowIpCefLookupParser(
    BaseParser[ShowIpCefLookupResult, "ShowIpCefLookupResultWithNulls"]
):
    """Read a standalone prefix followed by its CEF forwarding paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpCefLookupResult:
        """Keep repairs under their preceding primary path."""
        lines = Lines(command_body(output, rf"sh(?:ow)? ip cef {IPV4_ADDRESS}"))
        header = timed_header(lines)
        prefix = lines.expect(IPV4_PREFIX)[0]
        lines = _path_lines(lines)
        lookup = _lookup(lines)
        lines.finish()
        return ShowIpCefLookupResult(prefixes={prefix: lookup}, **header)
