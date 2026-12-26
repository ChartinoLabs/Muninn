"""Parse IOS-XE forwarding manager interface IDs."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, cli_lines, counter_value, is_placeholder
from ._security import CELL, Lines, table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_interface_switch_f0_brief import (
        ShowPlatformSoftwareInterfaceSwitchF0BriefResultWithNulls,
    )


class InterfaceIds(TypedDict, total=False):
    """Interface identifiers reported by the forwarding manager."""

    id: int
    qfp_id: int


class ShowPlatformSoftwareInterfaceSwitchF0BriefResult(TypedDict):
    """Forwarding manager IDs by interface."""

    interfaces: dict[InterfaceName, InterfaceIds]


def _interface_row(lines: Lines, header: str) -> tuple[str, str, str, str]:
    line = lines.rows.popleft()
    width = header.index("ID")
    if INTERFACE_NAME_RE.fullmatch(line) and lines.rows:
        continuation = lines.rows.popleft()
        values = CELL.findall(continuation)
        if len(values) == 2:
            return line, values[0], values[1], line + " " + continuation
        # Keep the indentation of a lone QFP ID on the next line.
        first, identifier, qfp = table_fields(continuation, header)
        if first:
            raise ValueError(f"Invalid continuation after {line}: {continuation}")
        return line, identifier, qfp, line + " " + continuation
    interface, identifier, qfp = table_fields(line, header)
    if not identifier and qfp and len(interface) > width:
        # Both IDs are centered. A full-width name can touch the first ID.
        start = min(width, 2 * (width + 1) - len(interface))
        if start > 0 and INTERFACE_NAME_RE.fullmatch(interface[:start]):
            interface, identifier = interface[:start], interface[start:]
    return interface, identifier, qfp, line


@register(
    OS.CISCO_IOSXE,
    r"show platform software interface switch (?P<mode>\S+) F0 brief",
    doc_template="show platform software interface switch <mode> F0 brief",
)
class ShowPlatformSoftwareInterfaceSwitchF0BriefParser(
    BaseParser[
        ShowPlatformSoftwareInterfaceSwitchF0BriefResult,
        "ShowPlatformSoftwareInterfaceSwitchF0BriefResultWithNulls",
    ]
):
    """Parse forwarding manager interface IDs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareInterfaceSwitchF0BriefResult:
        """Read both ID columns independently."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        lines.expect("Forwarding Manager Interfaces Information")
        header = lines.expect(r"Name\s+ID\s+QFP ID")[0].replace("QFP ID", "QFP_ID")
        lines.expect("-+")
        interfaces: dict[str, InterfaceIds] = {}
        while lines.rows:
            interface, identifier, qfp, line = _interface_row(lines, header)
            if is_placeholder(interface) or not (identifier or qfp):
                raise ValueError(f"Invalid interface row: {line}")
            name = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
            entry = InterfaceIds()
            if (value := counter_value(identifier, line)) is not None:
                entry["id"] = value
            if (value := counter_value(qfp, line)) is not None:
                entry["qfp_id"] = value
            add(interfaces, name, entry, line)
        if not interfaces:
            raise ValueError("Missing forwarding manager interfaces")
        return {"interfaces": interfaces}
