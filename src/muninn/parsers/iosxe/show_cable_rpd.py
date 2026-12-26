"""Parse IOS-XE 'show cable rpd' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._columns import is_unset
from ._fields import CELL, add, sparse_row
from ._security import IP_ADDRESS, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cable_rpd import CableRpdResultWithNulls

RpdMac = Annotated[str, SchemaDoc("Remote PHY device MAC address.")]


class Rpd(TypedDict, total=False):
    """Address, connection, and redundancy information for one RPD."""

    ip_address: str
    interface: str
    state: str
    role: str
    ha: str
    auth: str
    name: str


class CableRpdResult(TypedDict):
    """Remote PHY devices by MAC address."""

    rpds: dict[RpdMac, Rpd]


_COLUMNS = ("ip_address", "interface", "state", "role", "ha", "auth", "name")
_LEGEND = "! = PTP clock out of phaselock occurred, ^ = Default password in use"


@register(
    OS.CISCO_IOSXE,
    rf"show cable rpd (?P<address>{IP_ADDRESS}|{MAC_ADDRESS})",
    doc_template="show cable rpd <address>",
)
@register(OS.CISCO_IOSXE, "show cable rpd")
class ShowCableRpdParser(BaseParser[CableRpdResult, "CableRpdResultWithNulls"]):
    """Parse remote PHY status and role information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> CableRpdResult:
        """Read the RPD table up to its marker legend."""
        lines = Lines(output, r"show cable rpd(?: \S+)?")
        header = lines.expect(
            r"MAC Address\s+IP Address\s+I/F\s+State\s+Role\s+HA\s+Auth\s+Name"
        )
        labels = header[0].replace(" Address", "_Address")
        gaps = tuple(m.start() - 1 for m in re.finditer(r"(?<=\s)\S+", labels))
        rpds: dict[str, Rpd] = {}
        while lines.rows and lines.next_line != _LEGEND:
            lines.rows[0] = sparse_row(lines.next_line, gaps)
            row = lines.expect(rf"({MAC_ADDRESS})" + rf"\s+({CELL})" * len(_COLUMNS))
            fields = {
                key: value
                for key, value in zip(_COLUMNS, row.groups()[1:], strict=True)
                if not is_unset(value)
            }
            if "interface" in fields:
                fields["interface"] = canonical_interface_name(
                    fields["interface"], os=OS.CISCO_IOSXE
                )
            add(rpds, row[1], cast(Rpd, fields), row[0])
        if lines.rows:
            lines.rows.popleft()
        lines.finish()
        if not rpds:
            raise ValueError("No cable RPD rows")
        return {"rpds": rpds}
