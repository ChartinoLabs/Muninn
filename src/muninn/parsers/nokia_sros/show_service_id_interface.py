"""Parser for 'show service id <id> interface' on Nokia SR OS."""

import re
from ipaddress import ip_interface
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._tables import add_entry, counted_rows, reported
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_service_id_interface import (
        ShowServiceIdInterfaceResultWithNulls,
    )


class AddressEntry(TypedDict):
    """Prefix state when the CLI reports one for this address."""

    prefix_state: NotRequired[str]


class InterfaceEntry(TypedDict):
    """Service interface with its IPv4 and IPv6 operational states."""

    admin_state: NotRequired[str]
    oper_state_v4: NotRequired[str]
    oper_state_v6: NotRequired[str]
    type: NotRequired[str]
    port_sap_id: NotRequired[str]
    ip_addresses: NotRequired[dict[Prefix, AddressEntry]]


class ShowServiceIdInterfaceResult(TypedDict):
    """Interfaces and the count printed in the service interface table."""

    interfaces: dict[InterfaceName, InterfaceEntry]
    interface_count: int


_INTERFACE = re.compile(
    r"(\S.*?)\s+((?i:n/a)|[^/\s]+)/((?i:n/a)|[^/\s]+)"
    r"\s+(\S+)(?:\s+(\S+))?"
)
_ADDRESS = re.compile(r"\s+([a-fA-F0-9:.]+/\d+|-)(?:\s+(\S+))?")


def _interface(line: str) -> tuple[str, InterfaceEntry]:
    match = _INTERFACE.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid service interface row: {line}")
    left, v4, v6, service_type, port = match.groups()
    # When Opr is aligned with the heading, a full name can abut Adm
    # and a blank Type can leave Port/SapId as the only trailing value.
    if match.start(2) == 43:
        name, admin = line[:33].rstrip(), line[33:43].strip()
        if not port and match.start(4) == 63:
            service_type, port = "", service_type
    else:
        name, _, admin = left.rpartition(" ")
    if not name or " " in admin:
        raise ValueError(f"Invalid service interface row: {line}")
    entry = InterfaceEntry()
    if reported(admin):
        entry["admin_state"] = admin
    if reported(service_type):
        entry["type"] = service_type
    if reported(v4):
        entry["oper_state_v4"] = v4
    if reported(v6):
        entry["oper_state_v6"] = v6
    if reported(port):
        entry["port_sap_id"] = canonical_interface_name(port, os=OS.NOKIA_SROS)
    name = canonical_interface_name(name.rstrip(), os=OS.NOKIA_SROS)
    return name, entry


def _add_address(entry: InterfaceEntry, line: str) -> None:
    match = _ADDRESS.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid interface address: {line}")
    address, state = match.groups()
    if entry.get("ip_addresses") == {}:
        raise ValueError(f"Unexpected address after empty row: {line}")
    addresses = entry.setdefault("ip_addresses", {})
    if address == "-":
        if state != "-" or addresses:
            raise ValueError(f"Invalid empty address row: {line}")
        return
    try:
        ip_interface(address)
    except ValueError as exc:
        raise ValueError(f"Invalid interface address: {line}") from exc
    prefix = AddressEntry()
    if reported(state):
        prefix["prefix_state"] = state
    add_entry(addresses, address, prefix, line)


@register(
    OS.NOKIA_SROS,
    r"show service id (?P<id>\d+) interface",
    doc_template="show service id <id> interface",
)
class ShowServiceIdInterfaceParser(
    BaseParser[ShowServiceIdInterfaceResult, "ShowServiceIdInterfaceResultWithNulls"]
):
    """Parse service interfaces and their address rows."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowServiceIdInterfaceResult:
        """Parse 'show service id <id> interface' output."""
        rows, count = counted_rows(
            output,
            "Interfaces",
            "Interface Table",
            "Interface-Name Adm Opr(v4/v6) Type Port/SapId",
            "IP-Address PfxState",
        )
        interfaces: dict[str, InterfaceEntry] = {}
        entry = None
        for line in rows:
            if line[0].isspace() and entry is not None:
                _add_address(entry, line)
                continue
            name, entry = _interface(line)
            add_entry(interfaces, name, entry, line)
        return {"interfaces": interfaces, "interface_count": count}
