"""Parser for 'show ip rip interface' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

from ._rip import RipProcessName, tables
from ._routing import (
    MISSING,
    blocks,
    insert,
    interface_name,
    lines_of,
    present,
    row_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_rip_interface import (
        ShowIpRipInterfaceResultWithNulls,
    )


class RipInterface(TypedDict, total=False):
    """RIP interface state, addressing, and authentication."""

    protocol: str
    link: str
    admin: str
    state: str
    address_mask: str
    metric: int
    split_horizon: bool
    passive: bool
    authentication_mode: str
    keychain: str


class ProcessEntry(TypedDict):
    """Interfaces configured for one RIP process."""

    interfaces: dict[InterfaceName, RipInterface]


class VrfEntry(TypedDict):
    """RIP processes in this VRF."""

    processes: dict[RipProcessName, ProcessEntry]


_HEADER = re.compile(
    r"(\S+), protocol-(?P<protocol>.+?)/link-(?P<link>.+?)/admin-(?P<admin>[^,]+), "
    r"RIP state\s*:\s*(?P<state>.*)"
)
_ADDRESS = re.compile(
    rf"address/mask (?P<address_mask>{IPV4_PREFIX}|{MISSING}), "
    r"metric (?P<metric>[^,]+)"
    r"(?:, (?P<split_horizon>split-horizon))?"
    r"(?:, (?P<passive>passive) \(no outbound updates\))?"
)
_AUTH = re.compile(r"Authentication Mode:\s*(\S+)\s+Keychain:\s*(\S*|(?i:not set))")


def _interface(header: re.Match[str], lines: list[str]) -> RipInterface:
    entry = row_fields(header)
    seen_address = seen_auth = False
    for line in lines:
        if address := _ADDRESS.fullmatch(line):
            if seen_address:
                raise ValueError(f"Duplicate RIP address: {line}")
            seen_address = True
            entry.update(
                row_fields(address, metric=int, split_horizon=bool, passive=bool)
            )
        elif auth := _AUTH.fullmatch(line):
            if seen_auth:
                raise ValueError(f"Duplicate authentication: {line}")
            seen_auth = True
            if auth[1].lower() == "none" or present(auth[1]):
                entry["authentication_mode"] = auth[1]
            if present(auth[2]):
                entry["keychain"] = auth[2]
        else:
            raise ValueError(f"Unrecognized RIP interface row: {line}")
    return cast(RipInterface, entry)


class ShowIpRipInterfaceResult(TypedDict):
    """Schema for 'show ip rip interface' output."""

    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_NXOS,
    r"show ip rip interface(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip rip interface [vrf <vrf>]",
)
class ShowIpRipInterfaceParser(
    BaseParser[ShowIpRipInterfaceResult, "ShowIpRipInterfaceResultWithNulls"]
):
    """Parse 'show ip rip interface' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.RIP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRipInterfaceResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, VrfEntry] = {}
        for header, lines in tables(
            lines_of(output), "RIP-configured interface information"
        ):
            processes = vrfs.setdefault(header[2], {"processes": {}})["processes"]
            interfaces: dict[str, RipInterface] = {}
            insert(processes, header[1], {"interfaces": interfaces}, header[0])
            for row, body in blocks(lines, _HEADER):
                insert(
                    interfaces, interface_name(row[1]), _interface(row, body), row[0]
                )
        return {"vrfs": vrfs}
