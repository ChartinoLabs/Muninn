"""Parse IOS-XE FED ACL binding summaries."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fed_acl import Direction, Feature, Protocol
from ._fields import add, cli_lines, is_placeholder
from ._security import PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_bind_summary import (
        ShowFedAclBindSummaryResultWithNulls,
    )


class Binding(TypedDict):
    """Class group and binding state."""

    cg_id: NotRequired[str]
    status: NotRequired[str]


class ShowFedAclBindSummaryResult(TypedDict):
    """Bindings by interface, direction, feature, and protocol."""

    interfaces: dict[
        InterfaceName, dict[Direction, dict[Feature, dict[Protocol, Binding]]]
    ]


def _binding_row(lines: Lines, header: str) -> re.Match[str]:
    row = lines.rows.popleft()
    width = header.index("Feature")
    if INTERFACE_NAME_RE.fullmatch(row) and lines.rows:
        row += " " + lines.rows.popleft()
    elif INTERFACE_NAME_RE.fullmatch(row[:width]) and row[width : width + 1].isalpha():
        row = row[:width] + " " + row[width:]
    pattern = (
        rf"({INTERFACE_NAME})\s+(\S+)\s+(\S+)\s+(\S+)\s+"
        rf"(?:(-?\d+)|{PLACEHOLDER})(?:\s+(.+))?"
    )
    if match := re.fullmatch(pattern, row):
        return match
    status = header.index("Status")
    if (
        len(row) > status
        and len(row[:status].split()) == 4
        and not row[status - 1 : status].strip()
    ):
        if match := re.fullmatch(pattern, row[:status] + " - " + row[status:]):
            return match
    raise ValueError(f"Invalid ACL binding: {row}")


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl bind "
    r"db feature (?P<feature_name>[^\s|]+) summary",
    doc_template="show platform software fed <mode> acl bind db feature "
    "<feature-name> summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"bind db feature (?P<feature_name>[^\s|]+) summary",
    doc_template="show platform software fed switch <switch> acl bind db "
    "feature <feature-name> summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl bind db summary",
    doc_template="show platform software fed <mode> acl bind db summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl bind db summary",
    doc_template="show platform software fed switch <switch> acl bind db summary",
)
class ShowFedAclBindSummaryParser(
    BaseParser[ShowFedAclBindSummaryResult, "ShowFedAclBindSummaryResultWithNulls"]
):
    """Parse FED ACL binding summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclBindSummaryResult:
        """Read FED ACL binding summaries."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("-+")
        header = lines.expect(
            r"If-Name\s+Feature\s+Protocol\s+Direction\s+CG-ID\s+Status"
        )
        lines.expect("-+")
        result = ShowFedAclBindSummaryResult(interfaces={})
        while lines.rows:
            row = _binding_row(lines, header[0])
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            features = result["interfaces"].setdefault(name, {}).setdefault(row[4], {})
            entry = Binding()
            if row[5]:
                entry["cg_id"] = row[5]
            if row[6] and not is_placeholder(row[6]):
                entry["status"] = row[6]
            add(features.setdefault(row[2], {}), row[3], entry, row[0])
        if not result["interfaces"]:
            raise ValueError("Missing ACL bindings")
        return result
