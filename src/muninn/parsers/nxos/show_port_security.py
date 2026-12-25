"""Parse NX-OS 'show port-security' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines, placeholder, port_cells
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_port_security import ShowPortSecurityResultWithNulls


class SecurePort(TypedDict, total=False):
    """Address counts and violation action on a secure port."""

    maximum_mac_addresses: int
    current_addresses: int
    security_violation_count: int
    security_action: str


class ShowPortSecurityResult(TypedDict):
    """System totals exclude one MAC address per port."""

    interfaces: dict[InterfaceName, SecurePort]
    total_addresses_in_system: NotRequired[int]
    max_addresses_limit_in_system: NotRequired[int]


_TOTAL = re.compile(
    r"(Total Secured Mac Addresses|Max Addresses limit) in System "
    r"\(excluding one mac per port\)\s*:\s*(\S+)"
)
_HEADERS = {
    "Secure Port MaxSecureAddr CurrentAddr SecurityViolation Security Action",
    "(Count) (Count) (Count)",
}


def _port(line: str) -> tuple[str, SecurePort]:
    # The last column may contain a multiword action.
    fields = line.split(maxsplit=4)
    if len(fields) == 5 and line.index(fields[3], len(fields[0])) < 62:
        action = fields[4]
        numbers = line[: -len(action)].rstrip()
    else:
        numbers, action = line[:62].rstrip(), line[62:].strip()
    name, cells = port_cells(numbers, (26, 39, 52), right=True)
    entry = cast(
        SecurePort,
        counts(
            ("maximum_mac_addresses", "current_addresses", "security_violation_count"),
            cells,
            line,
        ),
    )
    if not placeholder(action):
        entry["security_action"] = action
    return name, entry


@register(OS.CISCO_NXOS, "show port-security")
class ShowPortSecurityParser(
    BaseParser[ShowPortSecurityResult, "ShowPortSecurityResultWithNulls"]
):
    """Parse 'show port-security'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowPortSecurityResult:
        """Read the CLI output."""
        ports: dict[str, SecurePort] = {}
        totals: dict[str, int] = {}
        for line in lines(output, "show port-security"):
            if " ".join(line.split()) in _HEADERS:
                continue
            if total := _TOTAL.fullmatch(line):
                field = (
                    "total_addresses_in_system"
                    if total[1] == "Total Secured Mac Addresses"
                    else "max_addresses_limit_in_system"
                )
                if not placeholder(total[2]):
                    if not total[2].isdecimal():
                        raise ValueError(f"Invalid address count: {line}")
                    insert(totals, field, int(total[2]), line)
                continue
            name, entry = _port(line)
            insert(ports, name, entry, line)
        if not ports:
            raise ValueError("Incomplete port security table")
        return {"interfaces": ports, **totals}
