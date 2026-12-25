"""Parse IOS-XE show l2vpn atom vc."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._l2vpn import insert, interface, match_columns, table
from ._mpls import NUMBER, PLACEHOLDER, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_atom_vc import ShowL2vpnAtomVcResultWithNulls


class VirtualCircuit(TypedDict):
    """Peer and service on a pseudowire."""

    peer_id: NotRequired[str]
    vc_id: NotRequired[int]
    service_type: NotRequired[str]
    service_name: NotRequired[str]
    status: NotRequired[str]


class ShowL2vpnAtomVcResult(TypedDict):
    """AToM circuits by interface."""

    interfaces: dict[InterfaceName, VirtualCircuit]


_HEADER = r"Interface\s+Peer ID\s+VC ID\s+Type\s+Name\s+Status"
_ROW = re.compile(
    rf"({INTERFACE_NAME})\s+({IPV4_ADDRESS}|{PLACEHOLDER})\s+{NUMBER}\s+"
    r"(\S+)\s+(\S+)\s+(\S+)"
)


@register(OS.CISCO_IOSXE, "show l2vpn atom vc")
class ShowL2vpnAtomVcParser(
    BaseParser[ShowL2vpnAtomVcResult, "ShowL2vpnAtomVcResultWithNulls"]
):
    """Parse show l2vpn atom vc."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnAtomVcResult:
        """Read show l2vpn atom vc output."""
        interfaces: dict[str, VirtualCircuit] = {}
        for line, starts in table(output, _HEADER):
            match = match_columns(_ROW, line, starts)
            name, peer, vc_id, kind, service, status = match.groups()
            entry = VirtualCircuit()
            if has_value(peer):
                entry["peer_id"] = peer
            if vc_id:
                entry["vc_id"] = int(vc_id)
            if has_value(kind):
                entry["service_type"] = kind
            if has_value(service):
                entry["service_name"] = service
            if has_value(status):
                entry["status"] = status
            insert(interfaces, interface(name), entry, line)
        if not interfaces:
            raise ValueError("No AToM circuits")
        return ShowL2vpnAtomVcResult(interfaces=interfaces)
