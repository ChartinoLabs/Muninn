"""Parse IOS-XE QFP firewall drop output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import NUMBER
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_firewall_drop import (  # noqa: E501
        QfpFirewallDropResultWithNulls,
    )

DropReason = Annotated[str, SchemaDoc("Firewall drop reason without the verbose code.")]


class FirewallDrop(TypedDict, total=False):
    """Packet count and optional verbose code for a reason."""

    packets: Annotated[
        list[int], SchemaDoc("Packet counts in CLI order for this reason.")
    ]
    code: str


class QfpFirewallDropResult(TypedDict):
    """Drop counters by reason and explicit clearing status."""

    drops: dict[DropReason, FirewallDrop]
    counts_cleared: NotRequired[bool]


def _add_drop(drops: dict[str, FirewallDrop], row: re.Match[str]) -> None:
    reason, code, count = row.groups()
    # Unassigned event slots repeat without a code or another identifier.
    if reason == "Invalid drop event" and not code:
        entry = drops.setdefault(reason, FirewallDrop())
    else:
        entry = FirewallDrop()
        add(drops, reason, entry, row[0])
    if count.isdecimal():
        entry.setdefault("packets", []).append(int(count))
    if code and has_value(code):
        entry["code"] = code


@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature firewall drop clear"
)
@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature firewall drop "
    r"(?P<action>all|verbose)",
    doc_template="show platform hardware qfp active feature firewall drop <action>",
)
@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature firewall drop")
class ShowQfpFirewallDropParser(
    BaseParser[QfpFirewallDropResult, "QfpFirewallDropResultWithNulls"]
):
    """Parse QFP firewall drop output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> QfpFirewallDropResult:
        """Read the CLI output."""
        # Verbose codes can wrap after a long reason.
        output = re.sub(r"(?<=\S)[ \t]*\r?\n[ \t]*(?=\[)", " ", output)
        lines = Lines(
            output,
            "show platform hardware qfp active feature "
            r"firewall drop(?: (?:all|verbose|clear))?",
        )
        lines.expect(SEPARATOR_DASH)
        lines.expect(r"Drop Reason\s+Packets")
        lines.expect(SEPARATOR_DASH)
        drops: dict[str, FirewallDrop] = {}
        while row := lines.take(rf"([^\[\]]+?)(?:\s+\[([^\s\[\]]+)\])?\s+({NUMBER})"):
            _add_drop(drops, row)
        result = QfpFirewallDropResult(drops=drops)
        if lines.take(r"All drop counts cleared\."):
            result["counts_cleared"] = True
        lines.finish()
        if not drops:
            raise ValueError("Missing firewall drop rows")
        return result
