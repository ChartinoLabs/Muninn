"""Parse IOS-XE FED uRPF interface settings."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fed_access import fed_lines, yes_no
from ._fields import CELL, add
from ._security import Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ip_urpf import (
        ShowFedIpUrpfResultWithNulls,
    )


class Interface(TypedDict):
    """uRPF mode or configuration attachment for an interface."""

    interface_id: NotRequired[str]
    urpf_mode: NotRequired[str]
    allow_default: NotRequired[bool | int]
    allow_self_ping: NotRequired[bool]
    flags: NotRequired[str]
    address_family: NotRequired[str]
    acl_name: NotRequired[str]


class ShowFedIpUrpfResult(TypedDict):
    """uRPF data by interface name."""

    interfaces: dict[InterfaceName, Interface]


def _attachment(lines: Lines) -> tuple[str, Interface]:
    name = lines.expect(r"Associated intfc name (\S+)")[1]
    data = Interface()
    if identifier := lines.value(rf"Associated intfc id ({CELL})"):
        data["interface_id"] = identifier
    if flags := lines.value(r"Flags:: (.+)"):
        data["flags"] = flags
    if (allow := lines.number(r"Allow-Default:: (.+)")) is not None:
        data["allow_default"] = allow
    if family := lines.value(r"AF:: (.+)"):
        data["address_family"] = family
    if acl := lines.value(r"ACL name:\s*(.*)"):
        data["acl_name"] = acl
    return name, data


def _interface(lines: Lines) -> tuple[str, Interface]:
    row = lines.expect(r"(\S+): \[(\S+)\]")
    data = Interface()
    if has_value(row[2]):
        data["interface_id"] = row[2]
    if mode := lines.value(r"uRPF Mode: (.+)"):
        data["urpf_mode"] = mode
    for label, key in (
        ("Allow Default", "allow_default"),
        ("Allow Self Ping", "allow_self_ping"),
    ):
        line = lines.next_line
        if flag := lines.value(label + r": (.+)"):
            data[key] = yes_no(flag, line)
    return row[1], data


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip urpf",
    doc_template="show platform software fed switch <switch> ip urpf",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip urpf",
    doc_template="show platform software fed <mode> ip urpf",
)
class ShowFedIpUrpfParser(
    BaseParser[ShowFedIpUrpfResult, "ShowFedIpUrpfResultWithNulls"]
):
    """Parse FED uRPF interface settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedIpUrpfResult:
        """Read uRPF interface settings."""
        lines = fed_lines(output)
        lines.expect(r"(?i)IP uRPF Data")
        result = ShowFedIpUrpfResult(interfaces={})
        while lines.rows:
            line = lines.next_line
            if lines.take("uRPF Intfc / CFG Attach Information-+"):
                name, data = _attachment(lines)
            else:
                name, data = _interface(lines)
            add(
                result["interfaces"],
                canonical_interface_name(name, os=OS.CISCO_IOSXE),
                data,
                line,
            )
        if not result["interfaces"]:
            raise ValueError("Missing uRPF interface data")
        return result
