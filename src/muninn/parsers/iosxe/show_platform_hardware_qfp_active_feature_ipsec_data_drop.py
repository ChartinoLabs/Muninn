"""Parse IOS-XE QFP ipsec data drop output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, sparse_row
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_ipsec_data_drop import (  # noqa: E501
        QfpIpsecDropResultWithNulls,
    )

DropType = Annotated[str, SchemaDoc("IPsec drop type number.")]


class IpsecDrop(TypedDict):
    """IPsec drop name and packet count."""

    name: NotRequired[str]
    packets: NotRequired[int]


class QfpIpsecDropResult(TypedDict):
    """IPsec drops by type."""

    drops: dict[DropType, IpsecDrop]


@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature ipsec datapath drops all"
)
@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature ipsec data drop")
class ShowQfpIpsecDropParser(
    BaseParser[QfpIpsecDropResult, "QfpIpsecDropResultWithNulls"]
):
    """Parse QFP ipsec data drop output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> QfpIpsecDropResult:
        """Read the CLI output."""
        output = re.sub(
            rf"(?m)^([ \t]*\d+[ \t]+\S+)[ \t]*\r?\n[ \t]*({NUMBER})[ \t]*\r?$",
            r"\1 \2",
            output,
        )
        # Keep the padding of the right-aligned type until blank cells are marked.
        body = "\n".join(
            sparse_row(row, (9, 51)) if row.lstrip()[:1].isdigit() else row
            for row in output.splitlines()
        )
        lines = Lines(
            body,
            "show platform hardware qfp active feature "
            r"ipsec (?:data drop|datapath drops all)",
        )
        lines.expect(SEPARATOR_DASH)
        lines.expect(r"Drop Type\s+Name\s+Packets")
        lines.expect(SEPARATOR_DASH)
        drops: dict[str, IpsecDrop] = {}
        while lines.rows:
            row = lines.expect(rf"(\d+)\s+({CELL})\s+({NUMBER})")
            drop = IpsecDrop(**counters(packets=row[3]))
            if has_value(row[2]):
                drop["name"] = row[2]
            add(drops, row[1], drop, row[0])
        if not drops:
            raise ValueError("Missing IPsec drop rows")
        return {"drops": drops}
