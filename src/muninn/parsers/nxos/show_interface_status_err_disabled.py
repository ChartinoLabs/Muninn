"""Parse NX-OS 'show interface status err-disabled' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_interface_status_err_disabled import (
        ShowInterfaceStatusErrDisabledResultWithNulls,
    )


class InterfaceStatusEntry(TypedDict):
    """Status and reason for an err-disabled port."""

    name: NotRequired[str]
    status: NotRequired[str]
    reason: NotRequired[str]


class ShowInterfaceStatusErrDisabledResult(TypedDict):
    """Err-disabled ports by interface name."""

    interfaces: dict[InterfaceName, InterfaceStatusEntry]


def _port(
    line: str, name: int, status: int, reason: int
) -> tuple[str, InterfaceStatusEntry]:
    # A full-width name can include spaces and touch the status.
    port = line[:name].strip()
    if not INTERFACE_NAME_RE.fullmatch(port) or not line[status:].strip():
        raise ValueError(f"Invalid err-disabled port: {line}")
    entry: InterfaceStatusEntry = {}
    description = line[name:status].strip()
    if not placeholder(description):
        entry["name"] = description
    if line[status:reason].strip():
        state, *rest = line[status:].split(maxsplit=1)
        if not placeholder(state):
            entry["status"] = state
        explanation = rest[0] if rest else ""
    else:
        explanation = line[reason:].strip()
    if not placeholder(explanation):
        entry["reason"] = explanation
    return canonical_interface_name(port, os=OS.CISCO_NXOS), entry


@register(OS.CISCO_NXOS, "show interface status err-disabled")
class ShowInterfaceStatusErrDisabledParser(
    BaseParser[
        ShowInterfaceStatusErrDisabledResult,
        "ShowInterfaceStatusErrDisabledResultWithNulls",
    ]
):
    """Parse 'show interface status err-disabled'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceStatusErrDisabledResult:
        """Read the CLI output."""
        interfaces: dict[str, InterfaceStatusEntry] = {}
        columns = None
        for line in lines(output, r"show interface status err-disabled"):
            if " ".join(line.split()) == "Port Name Status Reason":
                columns = line.index("Name"), line.index("Status"), line.index("Reason")
                continue
            if columns is None:
                raise ValueError(f"Expected interface status header: {line}")
            name, entry = _port(line, *columns)
            insert(interfaces, name, entry, line)
        if not interfaces:
            raise ValueError("No err-disabled interfaces")
        return {"interfaces": interfaces}
