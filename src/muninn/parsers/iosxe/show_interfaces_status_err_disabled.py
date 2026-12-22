"""Parse IOS-XE 'show interfaces status err-disabled' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_status_err_disabled import (
        ShowInterfacesStatusErrDisabledResultWithNulls,
    )


class DisabledPort(TypedDict):
    """Error-disabled port and cause."""

    name: NotRequired[str]
    status: NotRequired[str]
    reason: NotRequired[str]
    err_disabled_vlans: NotRequired[str]


def _port(line: str, status_start: int, vlan_start: int) -> DisabledPort:
    label = line[:status_start].split(maxsplit=1)
    status, reason = line[status_start:vlan_start].split()
    vlans = line[vlan_start:].strip()
    if (
        vlans
        and not all(c.isdecimal() or c in ",- " for c in vlans)
        and not is_placeholder(vlans)
    ):
        msg = f"Invalid err-disabled VLANs: {line}"
        raise ValueError(msg)
    entry = DisabledPort()
    if not is_placeholder(status):
        entry["status"] = status
    if not is_placeholder(reason):
        entry["reason"] = reason
    if not is_placeholder(vlans):
        entry["err_disabled_vlans"] = vlans
    if len(label) == 2 and not is_placeholder(label[1].strip()):
        entry["name"] = label[1].strip()
    return entry


class ShowInterfacesStatusErrDisabledResult(TypedDict):
    """Parsed interfaces status err-disabled data."""

    interfaces: dict[InterfaceName, DisabledPort]


@register(OS.CISCO_IOSXE, "show interfaces status err-disabled")
class ShowInterfacesStatusErrDisabledParser(
    BaseParser[
        ShowInterfacesStatusErrDisabledResult,
        "ShowInterfacesStatusErrDisabledResultWithNulls",
    ]
):
    """Parse 'show interfaces status err-disabled'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesStatusErrDisabledResult:
        """Extract interfaces status err-disabled data."""
        interfaces: dict[str, DisabledPort] = {}
        status_start = vlan_start = 0
        for line in output.splitlines():
            line = line.strip()
            if line.split()[:5] == ["Port", "Name", "Status", "Reason", "Err-disabled"]:
                status_start = line.index("Status")
                vlan_start = line.index("Err-disabled")
                continue
            parts = line.split()
            if not parts or not INTERFACE_NAME_RE.fullmatch(parts[0]):
                continue
            name = canonical_interface_name(parts[0], os=OS.CISCO_IOSXE)
            if not status_start or name in interfaces:
                msg = f"Invalid err-disabled port row: {line}"
                raise ValueError(msg)
            interfaces[name] = _port(line, status_start, vlan_start)
        if not interfaces:
            msg = "No interface rows found"
            raise ValueError(msg)
        return {"interfaces": interfaces}
