"""Parse 'ip address print' on MikroTik RouterOS."""

import re
from collections import deque
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import IPV4_ADDRESS_RE, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix
from muninn.tags import ParserTag

from ._print_rows import add, entry, interface_name, lines
from ._print_table import table_header

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ip_address_print import (
        IpAddressPrintResultWithNulls,
    )


class Address(TypedDict):
    """Network, flags, and comment for one address assignment."""

    network: NotRequired[str]
    flags: NotRequired[list[str]]
    comment: NotRequired[str]


class IpAddressPrintResult(TypedDict):
    """IPv4 addresses by prefix and interface."""

    addresses: dict[Prefix, dict[InterfaceName, Address]]


_ADDRESS = re.compile(
    rf"(?P<address>{IPV4_PREFIX})\s+(?P<network>not set|\S+)\s+(?P<interface>.+)"
)
_POSITION = re.compile(r"\s*\d+\s+(?:(?P<flags>[A-Z]+)\s+)?(?P<body>.+)")


def _assignment(rows: deque[str]) -> tuple[str, dict[str, str]]:
    """Comments can precede the position or follow it on the same line."""
    line = rows.popleft()
    fields: dict[str, str] = {}
    if line.lstrip().startswith(";;;"):
        if not rows:
            raise ValueError(f"Missing address after comment: {line}")
        fields["comment"] = line.lstrip()[3:].strip()
        line = rows.popleft()
    match = _POSITION.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid address row: {line}")
    if match["flags"]:
        fields["flags"] = match["flags"]
    body = match["body"]
    if body.startswith(";;;"):
        add(fields, "comment", body[3:].strip(), line)
        body = rows.popleft().strip() if rows else ""
        line += "\n" + body
    data = _ADDRESS.fullmatch(body)
    if not data or (
        populated(data["network"]) and not IPV4_ADDRESS_RE.fullmatch(data["network"])
    ):
        raise ValueError(f"Invalid address row: {line}")
    fields.update(data.groupdict())
    return line, fields


@register(OS.MIKROTIK_ROUTEROS, "ip address print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip address print")
class IpAddressPrintParser(
    BaseParser[IpAddressPrintResult, "IpAddressPrintResultWithNulls"]
):
    """Read IPv4 addresses by prefix and interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> IpAddressPrintResult:
        """Parse 'ip address print' output."""
        rows = deque(lines(output))
        table_header(rows, "# ADDRESS NETWORK INTERFACE")
        addresses: dict[str, dict[str, Address]] = {}
        while rows:
            line, fields = _assignment(rows)
            interfaces = addresses.setdefault(fields.pop("address"), {})
            name = interface_name(fields.pop("interface"))
            add(interfaces, name, entry(Address, fields, line), line)
        if not addresses:
            raise ValueError("No address assignments found")
        return {"addresses": addresses}
