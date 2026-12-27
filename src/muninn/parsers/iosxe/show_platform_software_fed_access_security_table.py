"""Parse IOS-XE FED access-security client tables."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_access import (
    AsicId,
    column_rows,
    fed_lines,
    heading,
    values,
)
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import ClientMac, Lines
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_access_security_table import (
        ShowPlatformSoftwareFedAccessSecurityTableResultWithNulls,
    )


class Client(TypedDict):
    """Client classification and policy counters on one ASIC."""

    index: int
    logical_id: NotRequired[str]
    position: NotRequired[int]
    auth_act: NotRequired[str]
    restore_auth_act: NotRequired[str]
    flag: NotRequired[str]
    drop: NotRequired[bool]
    ovrd_vlan: NotRequired[int]
    policy: NotRequired[str]
    policy_oid: NotRequired[str]
    packets: NotRequired[int]


Clients = dict[AsicId, Client]
MacClients = dict[ClientMac, Clients]


class ShowPlatformSoftwareFedAccessSecurityTableResult(TypedDict, total=False):
    """MAC, secure MAC and default clients by port."""

    mac_clients: dict[InterfaceName, MacClients]
    secure_mac_clients: dict[InterfaceName, dict[VlanId, MacClients]]
    default_clients: dict[InterfaceName, Clients]


_COMMON = "Logical-ID Position Asic# Auth-Act Restore-Auth-Act Flag"
_END = "Policy-OID Packets"
_MAC = f"Interface MAC {_COMMON} Drop Ovrd-VLAN Policy {_END}"
_SECURE = f"Interface VLAN MAC {_COMMON} Drop Policy {_END}"
_DEFAULT = f"Interface {_COMMON} {_END}"
_FIELDS = (
    rf"(?P<logical_id>{NUMBER})\s+(?P<position>{NUMBER})\s+(?P<_asic>\d+)\s+"
    rf"(?P<auth_act>{CELL})\s+(?P<restore_auth_act>{CELL})\s+(?P<flag>{CELL})\s+"
)
_POLICY = rf"(?P<policy_oid>{NUMBER})\s+(?P<packets>{NUMBER})"
_ROWS = {
    _MAC: (
        rf"({MAC_ADDRESS})\s+{_FIELDS}(?P<drop>{CELL})\s+"
        rf"(?P<ovrd_vlan>{NUMBER})\s+(?P<policy>{CELL})\s+{_POLICY}"
    ),
    _SECURE: (
        rf"(\d+)\s+({MAC_ADDRESS})\s+{_FIELDS}(?P<drop>{CELL})\s+"
        rf"(?P<policy>{CELL})\s+{_POLICY}"
    ),
    _DEFAULT: _FIELDS + _POLICY,
}


def _clients(
    lines: Lines, result: ShowPlatformSoftwareFedAccessSecurityTableResult, title: str
) -> None:
    starts = heading(lines, title)
    pattern = rf"(?P<index>\d+)\s+({INTERFACE_NAME})\s+{_ROWS[title]}"
    for row in column_rows(lines, pattern, starts, indexed=True):
        interface = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
        if title == _MAC:
            macs = result.setdefault("mac_clients", {}).setdefault(interface, {})
            clients = macs.setdefault(row[3], {})
        elif title == _SECURE:
            vlans = result.setdefault("secure_mac_clients", {}).setdefault(
                interface, {}
            )
            clients = vlans.setdefault(row[3], {}).setdefault(row[4], {})
        else:
            clients = result.setdefault("default_clients", {}).setdefault(interface, {})
        fields = values(
            row, "index", "position", "ovrd_vlan", "packets", yes_no_fields=("drop",)
        )
        add(clients, row["_asic"], cast(Client, fields), row[0])


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security table summary"
    ),
    doc_template=(
        "show platform software fed switch <switch> access-security table summary"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security table interface if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "access-security table interface if-id <if-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security table mac (?P<client_mac>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "access-security table mac <client-mac>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security mac-client-table summary"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "access-security mac-client-table summary"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security mac-client-table interface if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "access-security mac-client-table interface if-id <if-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security mac-client-table mac (?P<client_mac>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "access-security mac-client-table mac <client-mac>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security sec-mac-lrn-table summary"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "access-security sec-mac-lrn-table summary"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security sec-mac-lrn-table interface if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "access-security sec-mac-lrn-table interface if-id <if-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security sec-mac-lrn-table mac (?P<client_mac>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "access-security sec-mac-lrn-table mac <client-mac>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security dc-table summary"
    ),
    doc_template=(
        "show platform software fed switch <switch> access-security dc-table summary"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security dc-table interface if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "access-security dc-table interface if-id <if-id>"
    ),
)
class ShowPlatformSoftwareFedAccessSecurityTableParser(
    BaseParser[
        ShowPlatformSoftwareFedAccessSecurityTableResult,
        "ShowPlatformSoftwareFedAccessSecurityTableResultWithNulls",
    ]
):
    """Parse FED access-security client tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedAccessSecurityTableResult:
        """Read access-security client tables."""
        lines = fed_lines(output)
        result = ShowPlatformSoftwareFedAccessSecurityTableResult()
        if lines.take("Access Security Table Summary"):
            if lines.take("MAC Client Port and MAC entries:"):
                _clients(lines, result, _MAC)
            if lines.take("Secure MAC Client Port Vlan and MAC entries:"):
                _clients(lines, result, _SECURE)
            if lines.take("Default Client Port Only entries:"):
                _clients(lines, result, _DEFAULT)
        elif lines.take("Access Security Secure-Mac Table Summary"):
            lines.expect("Secure MAC Client Port Vlan and MAC entries:")
            _clients(lines, result, _SECURE)
        elif " ".join(lines.next_line.split()) == _DEFAULT:
            _clients(lines, result, _DEFAULT)
        else:
            _clients(lines, result, _MAC)
        lines.finish()
        if not result:
            raise ValueError("Missing access-security tables")
        return result
