"""Parse IOS-XR show rib ipv6 iid all."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import Lines
from ._mpls import IPV6_ADDRESS
from ._system_tables import columns

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rib_ipv6_iid_all import ResultWithNulls


Iid = Annotated[str, SchemaDoc("Hexadecimal RIB IID.")]


class Entry(TypedDict):
    """One IPv6 IID and its bracketed context."""

    prefix: str
    context: str
    owner: NotRequired[str]
    state: NotRequired[str]
    rw: NotRequired[str]


class Result(TypedDict):
    """IPv6 RIB entries by IID."""

    iids: dict[Iid, Entry]


def _entry(row: re.Match[str], header: str) -> Entry:
    entry = Entry(prefix=row[2], context=row[3])
    cells = row[4].split()
    if len(cells) != 3:
        # The columns after a wide bracketed context move together.
        start = header.index("Owner")
        offset = max(0, row.end(3) + 1 - start)
        _, *cells = columns(
            row[0], *(header.index(k) + offset for k in ("Owner", "State", "RW"))
        )
        if [cell for cell in cells if cell] != row[4].split():
            raise ValueError(row[0])
    owner, state, rw = cells
    if populated(owner):
        entry["owner"] = owner
    if populated(state):
        entry["state"] = state
    if populated(rw):
        entry["rw"] = rw
    return entry


@register(OS.CISCO_IOSXR, "show rib ipv6 iid all")
class ShowRibIpv6IidAllParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rib ipv6 iid all output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        # A terminal can wrap the long EVPN context inside its brackets.
        output = re.sub(r"(\[[^\]\r\n]+)\r?\n[ \t]*(?=[^\[\r\n]*\])", r"\1", output)
        lines = Lines(output)
        header = lines.require(r"IID\s+Prefix\s+Context\s+Owner\s+State\s+RW")
        lines.require(r"-+(?:\s+-+){5}")
        result = Result(iids={})
        while lines.line:
            row = lines.require(
                rf"(0x[\da-fA-F]+)\s+({IPV6_ADDRESS})\s+(\[[^]]+\])"
                r"((?:\s+.*)?)"
            )
            check_new(result["iids"], row[1], row[0])
            result["iids"][row[1]] = _entry(row, header[0])
        if not result["iids"]:
            raise ValueError("Missing IPv6 IIDs")
        return result
