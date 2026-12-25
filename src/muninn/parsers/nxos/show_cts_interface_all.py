"""Parse NX-OS 'show cts interface all' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._fields import add_field, field_value, interface_blocks
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_cts_interface_all import (
        ShowCtsInterfaceAllResultWithNulls,
    )


class CtsInterface(TypedDict, total=False):
    """TrustSec status and authentication settings."""

    cts: str
    mode: str
    ifc_state: str
    authentication_status: str
    peer_identity: str
    peer_is: str
    dot1x_role: str
    last_reauthentication: str
    authorization_status: str
    peer_sgt: int
    peer_sgt_assignment: str
    sap_status: str
    configured_pairwise_ciphers: str
    replay_protection: str
    replay_protection_mode: str
    selected_cipher: str
    propagate_sgt: str


class ShowCtsInterfaceAllResult(TypedDict):
    """TrustSec details by interface."""

    interfaces: dict[InterfaceName, CtsInterface]


def _details(block: list[str]) -> CtsInterface:
    fields: dict[str, object] = {}
    for line in block:
        if match := re.fullmatch(r"CTS is (.+), mode:\s*(.+)", line):
            add_field(fields, CtsInterface, "cts", match[1], line)
            add_field(fields, CtsInterface, "mode", match[2], line)
            continue
        label, value = field_value(line)
        key = (
            label.lower().replace("802.1x", "dot1x").replace("-", "").replace(" ", "_")
        )
        add_field(fields, CtsInterface, key, value, line)
    if not fields:
        raise ValueError("Missing CTS details")
    return cast(CtsInterface, fields)


@register(OS.CISCO_NXOS, "show cts interface all")
class ShowCtsInterfaceAllParser(
    BaseParser[ShowCtsInterfaceAllResult, "ShowCtsInterfaceAllResultWithNulls"]
):
    """Parse 'show cts interface all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCtsInterfaceAllResult:
        """Read the CLI output."""
        interfaces: dict[str, CtsInterface] = {}
        for name, block in interface_blocks(
            lines(output, "show cts interface all"),
            r"CTS Information for Interface (\S+):",
        ):
            insert(interfaces, name, _details(block), name)
        return {"interfaces": interfaces}
