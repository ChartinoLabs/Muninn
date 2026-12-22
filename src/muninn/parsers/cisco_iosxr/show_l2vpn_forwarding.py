"""IOS-XR forwarding entries indexed by local AC or configured MPLS peer and PW."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_l2vpn_xconnect import STATE_CODES
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_forwarding import (
        ShowL2vpnForwardingResultWithNulls,
    )

WireId = Annotated[str, SchemaDoc("Pseudowire ID.")]


class Circuit(TypedDict):
    """A local AC terminates on a bridge, a peer or another AC."""

    state: str
    destination: str
    neighbor: NotRequired[str]
    interface: NotRequired[str]


class ShowL2vpnForwardingResult(TypedDict):
    """XR omits EVI identities, so retain each anonymous port state in a list."""

    acs: NotRequired[dict[InterfaceName, Circuit]]
    pseudowires: NotRequired[dict[NeighborAddress, dict[WireId, str]]]
    evpn_states: NotRequired[list[str]]
    evpn_ports_up: int


_ROW = re.compile(
    r"(.+?)\s{2,}(Bridge id \d+, SHG id \d+|(?:mpls|ac)\s+\S+|\S+)\s+(\S+)$"
)
_WIRE = re.compile(r"mpls\s+\((\S+),\s*(\d+)\)")
_INTERFACE = re.compile(r"[A-Za-z][\w-]*\d[\w/.:]*")


def _result(
    acs: dict[str, Circuit], wires: dict[str, dict[str, str]], evpn: list[str]
) -> ShowL2vpnForwardingResult:
    """Keep the port count even when the table has no EVPN rows."""
    result: ShowL2vpnForwardingResult = {"evpn_ports_up": evpn.count("up")}
    if acs:
        result["acs"] = acs
    if wires:
        result["pseudowires"] = wires
    if evpn:
        result["evpn_states"] = evpn
    return result


@register(OS.CISCO_IOSXR, r"show l2vpn forwarding location (?P<location>\S+)")
class ShowL2vpnForwardingParser(
    BaseParser[ShowL2vpnForwardingResult, "ShowL2vpnForwardingResultWithNulls"]
):
    """Read segment pairs without persisting allocated bridge or SHG IDs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnForwardingResult:
        """Decode bridge ports and point-to-point connections."""
        acs: dict[str, Circuit] = {}
        wires: dict[str, dict[str, str]] = {}
        evpn: list[str] = []
        for line in output.splitlines():
            row = _ROW.fullmatch(line.strip())
            if not row:
                continue
            source, target, code = row.groups()
            state = STATE_CODES.get(code, code)
            if source == "EVPN port":
                evpn.append(state)
            elif m := _WIRE.fullmatch(source):
                wires.setdefault(m[1], {})[m[2]] = state
            elif _INTERFACE.fullmatch(source):
                ac: Circuit = {"state": state, "destination": "bridge"}
                if target.startswith("mpls "):
                    ac.update(destination="mpls", neighbor=target.split()[-1])
                elif not target.startswith("Bridge id "):
                    ac.update(
                        destination="interface",
                        interface=canonical_interface_name(
                            target.removeprefix("ac "), os=OS.CISCO_IOSXR
                        ),
                    )
                acs[canonical_interface_name(source, os=OS.CISCO_IOSXR)] = ac
        if not (acs or wires or evpn):
            msg = "No forwarding segments found"
            raise ValueError(msg)
        return _result(acs, wires, evpn)
