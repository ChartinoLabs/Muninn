"""Parser for 'show cisp summary' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cisp_summary import ShowCispSummaryResultWithNulls


class CispStatus(TypedDict):
    """Schema for CISP status."""

    enabled: bool
    running: NotRequired[bool]
    interfaces: NotRequired[dict[InterfaceName, str]]


class ShowCispSummaryResult(TypedDict):
    """Schema for 'show cisp summary' parsed output."""

    cisp: CispStatus


@register(OS.CISCO_IOSXE, "show cisp summary")
class ShowCispSummaryParser(
    BaseParser[ShowCispSummaryResult, "ShowCispSummaryResultWithNulls"]
):
    """Parser for 'show cisp summary' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    _NOT_ENABLED_PATTERN = re.compile(r"^CISP\s+not\s+enabled$", re.I)

    @classmethod
    def parse(cls, output: str) -> ShowCispSummaryResult:
        """Parse 'show cisp summary' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed CISP summary.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        lines = Lines(output, "show cisp summary")
        if any(cls._NOT_ENABLED_PATTERN.fullmatch(line) for line in lines.rows):
            return ShowCispSummaryResult(cisp={"enabled": False})
        if list(lines.rows) == ["CISP is not running on any interface"]:
            return ShowCispSummaryResult(cisp={"enabled": True, "running": False})

        lines.expect(r"CISP is running on the following interface\(s\):")
        lines.expect("-+")
        interfaces: dict[str, str] = {}
        while lines.rows:
            row = lines.expect(rf"({INTERFACE_NAME})\s+\(([^()]+)\)")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            add(interfaces, name, row[2], row[0])
        if not interfaces:
            raise ValueError("Missing running CISP interfaces")
        return {"cisp": {"enabled": True, "running": True, "interfaces": interfaces}}
