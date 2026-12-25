"""Parse IOS-XE show l2vpn vfi."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

from ._l2vpn import VcId, insert, interface, interface_row, match_columns
from ._mpls import NUMBER, PLACEHOLDER, MplsLines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_vfi import ShowL2vpnVfiResultWithNulls


VfiName = Annotated[str, SchemaDoc("Virtual forwarding instance name.")]


class Pseudowire(TypedDict):
    """Neighbor reached over a pseudowire."""

    peer_address: NotRequired[str]
    vc_id: NotRequired[int]
    ve_id: NotRequired[int]
    local_label: NotRequired[int]
    remote_label: NotRequired[int]
    split_horizon: NotRequired[bool]


class Vfi(TypedDict):
    """VFI attributes and its interface or peer table."""

    state: NotRequired[str]
    type: NotRequired[str]
    signaling: NotRequired[str]
    vpn_id: NotRequired[int]
    ve_id: NotRequired[int]
    ve_size: NotRequired[int]
    route_distinguisher: NotRequired[str]
    route_targets: NotRequired[list[str]]
    bridge_domain: NotRequired[int]
    pseudo_port_interface: NotRequired[str]
    interfaces: NotRequired[dict[InterfaceName, Pseudowire]]
    neighbors: NotRequired[dict[NeighborAddress, dict[VcId, Pseudowire]]]


class ShowL2vpnVfiResult(TypedDict):
    """VFIs by name."""

    vfis: dict[VfiName, Vfi]


_TITLE = r"VFI name: (.+), state: (.+), type: (.+), signaling: (.+)"
_VPN = rf"VPN ID: {NUMBER}(?:, VE-ID: {NUMBER}, VE-SIZE: {NUMBER})?"
_HEADER = (
    r"(Interface\s+)?Peer Address\s+(VC ID|VE-ID\s+Local Label\s+Remote Label)\s+S"
)


def _attributes(lines: MplsLines, vfi: Vfi) -> None:
    if vpn := lines.accept(_VPN):
        if vpn[1]:
            vfi["vpn_id"] = int(vpn[1])
        if vpn[2]:
            vfi["ve_id"] = int(vpn[2])
        if vpn[3]:
            vfi["ve_size"] = int(vpn[3])
    if routes := lines.accept(r"RD: (.+), RT: (.+)"):
        if has_value(routes[1]):
            vfi["route_distinguisher"] = routes[1]
        targets = [rt for rt in re.split(r",\s*", routes[2]) if has_value(rt)]
        if targets:
            vfi["route_targets"] = targets
    if (bd := lines.accept(rf"Bridge-Domain {NUMBER} attachment circuits:")) and bd[1]:
        vfi["bridge_domain"] = int(bd[1])
    if (port := lines.accept(r"Pseudo-port interface: (.+)")) and has_value(port[1]):
        vfi["pseudo_port_interface"] = interface(port[1])
    lines.accept(r"Neighbors connected via pseudowires:")


def _pseudowire(row: re.Match[str]) -> Pseudowire:
    fields: dict = {}
    if has_value(row["peer"]):
        fields["peer_address"] = row["peer"]
    for name in ("vc_id", "ve_id", "local_label", "remote_label"):
        number = row.groupdict().get(name)
        if number and has_value(number):
            fields[name] = int(number)
    flag = row["split"]
    if has_value(flag):
        if flag not in ("Y", "N"):
            raise ValueError(f"Invalid split horizon: {row[0]}")
        fields["split_horizon"] = flag == "Y"
    return cast(Pseudowire, fields)


def _neighbors(lines: MplsLines, vfi: Vfi, header: re.Match[str]) -> None:
    columns = rf"(?P<interface>{INTERFACE_NAME})\s+" if header[1] else ""
    columns += rf"(?P<peer>{IPV4_ADDRESS}|{PLACEHOLDER})\s+"
    numbers = (
        ("vc_id",) if header[2] == "VC ID" else ("ve_id", "local_label", "remote_label")
    )
    for field in numbers:
        columns += rf"(?P<{field}>\d+|{PLACEHOLDER})\s+"
    starts = [
        m.start()
        for m in re.finditer(
            r"Interface|Peer Address|VC ID|VE-ID|Local Label|Remote Label|S$", header[0]
        )
    ]
    pattern = re.compile(columns + r"(?P<split>\S+)")
    while lines.line and not lines.line.startswith("VFI name:"):
        line = interface_row(lines, starts) if header[1] else lines.take(r".+")[0]
        row = match_columns(pattern, line, starts)
        peer = _pseudowire(row)
        if header[1]:
            insert(
                vfi.setdefault("interfaces", {}),
                interface(row["interface"]),
                peer,
                row[0],
            )
        elif "vc_id" in peer and "peer_address" in peer:
            neighbors = vfi.setdefault("neighbors", {}).setdefault(row["peer"], {})
            del peer["vc_id"]
            insert(neighbors, row["vc_id"], peer, row[0])
        else:
            raise ValueError(f"Missing peer address or VC ID: {row[0]}")
    if "interfaces" not in vfi and "neighbors" not in vfi:
        raise ValueError(f"No VFI peer rows after {header[0]}")


@register(
    OS.CISCO_IOSXE,
    r"show l2vpn vfi name (?P<name>[^|\s]+) detail",
    doc_template="show l2vpn vfi name <name> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show vfi name (?P<name>[^|\s]+)",
    doc_template="show vfi name <name>",
)
@register(OS.CISCO_IOSXE, "show l2vpn vfi")
class ShowL2vpnVfiParser(BaseParser[ShowL2vpnVfiResult, "ShowL2vpnVfiResultWithNulls"]):
    """Parse show l2vpn vfi."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnVfiResult:
        """Read show l2vpn vfi output."""
        lines = MplsLines(output)
        lines.accept(
            r"(?i)(?:\S+[#>]\s*)?sh(?:ow)? "
            r"(?:l2vpn vfi(?: name \S+ detail)?|vfi name \S+)"
        )
        if lines.accept(r"Load for five secs: .+"):
            lines.take(r"Time source is .+")
        lines.accept(r"Legend: RT=Route-target, S=Split-horizon, Y=Yes, N=No")
        vfis: dict[str, Vfi] = {}
        while lines.line:
            title = lines.take(_TITLE)
            vfi = Vfi()
            if has_value(title[3]):
                vfi["type"] = title[3]
            if has_value(title[2]):
                vfi["state"] = title[2]
            if has_value(title[4]):
                vfi["signaling"] = title[4]
            _attributes(lines, vfi)
            if header := lines.accept(_HEADER):
                _neighbors(lines, vfi, header)
            insert(vfis, title[1], vfi, title[0])
        if not vfis:
            raise ValueError("No VFIs")
        return ShowL2vpnVfiResult(vfis=vfis)
