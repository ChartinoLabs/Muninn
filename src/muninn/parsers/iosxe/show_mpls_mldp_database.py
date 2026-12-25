"""Parse IOS-XE show mpls mldp database."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LdpPeerId, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import LDP_ID, NUMBER, PLACEHOLDER, MplsLines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_mldp_database import (
        ShowMplsMldpDatabaseResultWithNulls,
    )


LsmId = Annotated[str, SchemaDoc("LSM identifier in hexadecimal.")]
PathSetId = Annotated[str, SchemaDoc("Upstream path set identifier.")]


class Forwarding(TypedDict):
    """The out label is U for upstream clients and D for replication peers.

    The local label has the opposite direction.
    """

    upstream_label: NotRequired[str]
    downstream_label: NotRequired[str]
    interface: str
    recursive_forwarding: NotRequired[bool]
    next_hop: NotRequired[str]


class UpstreamClient(TypedDict):
    """Upstream path set, including local roots without an upstream peer."""

    path_set_id: str
    peer_id: NotRequired[str]
    state: NotRequired[str]
    expires: NotRequired[str]
    forwarding: NotRequired[Forwarding]


class ReplicationClient(TypedDict):
    """Replication to another mLDP peer."""

    uptime: NotRequired[str]
    path_set_id: NotRequired[str]
    forwarding: NotRequired[Forwarding]


class MdtBranch(TypedDict):
    """Local MDT branch for a VRF."""

    primary: NotRequired[bool]
    uptime: NotRequired[str]
    path_set_id: NotRequired[str]
    interface: str
    rpf_id: NotRequired[str]


class Replication(TypedDict):
    """MDT branches and replication peers."""

    mdt: NotRequired[dict[VrfName, MdtBranch]]
    peers: NotRequired[dict[LdpPeerId, ReplicationClient]]


class Lsm(TypedDict):
    """Label switched multicast entry."""

    type: str
    uptime: NotRequired[str]
    rnr_lsm_id: NotRequired[str]
    fec_root: str
    local_root: NotRequired[bool]
    opaque_decoded: str
    opaque_length_bytes: NotRequired[int]
    opaque_value: str
    rnr_active_lsp: NotRequired[str]
    upstream_clients: NotRequired[dict[PathSetId, UpstreamClient]]
    replication_clients: NotRequired[Replication]


ShowMplsMldpDatabaseResult = dict[LsmId, Lsm]
_HEADER = (
    r"LSM ID\s*:\s*(\S+)(?: \(RNR LSM ID: (\S+)\))?"
    r"\s+Type:\s+(\S+)\s+Uptime\s*:\s*(\S+)"
)
_TIMING = r"\s*:\s*(\S+)\s+Path Set ID\s*:\s*(\S+)"
_BRANCH = r"(>)?\s*MDT\s+\(VRF (\S+)\)"


def _forwarding(lines: MplsLines, out: str, local: str) -> Forwarding:
    outgoing = lines.take(
        rf"Out [Ll]abel \({out}\)\s*:\s*(\S+)\s+Interface\s*:\s*({INTERFACE_NAME})(\*)?"
    )
    incoming = lines.take(
        rf"Local [Ll]abel \({local}\):\s*(\S+)\s+"
        rf"Next Hop\s*:\s*({IPV4_ADDRESS}|{PLACEHOLDER})?"
    )
    entry = Forwarding(
        interface=canonical_interface_name(outgoing[2], os=OS.CISCO_IOSXE),
    )
    if has_value(incoming[2]):
        entry["next_hop"] = incoming[2]
    if outgoing[3]:
        entry["recursive_forwarding"] = True
    up, down = (outgoing[1], incoming[1]) if out == "U" else (incoming[1], outgoing[1])
    if has_value(up):
        entry["upstream_label"] = up
    if has_value(down):
        entry["downstream_label"] = down
    return entry


def _upstream(lines: MplsLines) -> dict[PathSetId, UpstreamClient]:
    clients: dict[PathSetId, UpstreamClient] = {}
    while row := lines.accept(rf"None|({LDP_ID})\s+\[(.+)\]"):
        timing = lines.take("Expires" + _TIMING)
        if not has_value(timing[2]):
            raise ValueError(f"Missing upstream path set: {timing[0]}")
        if timing[2] in clients:
            raise ValueError(f"Duplicate upstream path set: {timing[0]}")
        client = UpstreamClient(path_set_id=timing[2])
        if row[1]:
            client["peer_id"] = row[1]
            client["state"] = row[2]
        if has_value(timing[1]):
            client["expires"] = timing[1]
        if lines.line.startswith("Out "):
            client["forwarding"] = _forwarding(lines, "U", "D")
        clients[timing[2]] = client
    return clients


def _branch(lines: MplsLines) -> MdtBranch:
    timing = lines.take("Uptime" + _TIMING)
    row = lines.take(rf"Interface\s*:\s*({INTERFACE_NAME})\s+RPF-ID\s*:\s*(\S*)")
    mdt = MdtBranch(interface=canonical_interface_name(row[1], os=OS.CISCO_IOSXE))
    if has_value(timing[1]):
        mdt["uptime"] = timing[1]
    if has_value(timing[2]):
        mdt["path_set_id"] = timing[2]
    if has_value(row[2]):
        mdt["rpf_id"] = row[2]
    return mdt


def _replication(lines: MplsLines) -> Replication:
    result = Replication()
    while lines.line and not lines.line.startswith("LSM ID"):
        if branch := lines.accept(_BRANCH):
            vrfs = result.setdefault("mdt", {})
            if branch[2] in vrfs:
                raise ValueError(f"Duplicate MDT branch: {branch[0]}")
            mdt = _branch(lines)
            if branch[1]:
                mdt["primary"] = True
            vrfs[branch[2]] = mdt
        else:
            peer = lines.take(LDP_ID)[0]
            peers = result.setdefault("peers", {})
            if peer in peers:
                raise ValueError(f"Duplicate replication peer: {peer}")
            timing = lines.take("Uptime" + _TIMING)
            client = ReplicationClient()
            if has_value(timing[1]):
                client["uptime"] = timing[1]
            if lines.line.startswith("Out "):
                client["forwarding"] = _forwarding(lines, "D", "U")
            if has_value(timing[2]):
                client["path_set_id"] = timing[2]
            peers[peer] = client
    return result


def _entry(lines: MplsLines, kind: str, uptime: str) -> Lsm:
    root = lines.take(rf"FEC Root\s*:\s*({IPV4_ADDRESS})( \(we are the root\))?")
    decoded = lines.take(r"Opaque decoded\s*:\s*\[(.+)\]")
    length = lines.take(rf"Opaque length\s*:\s*{NUMBER} bytes")
    value = lines.take(r"Opaque value\s*:\s*(.+)")
    entry = Lsm(
        type=kind,
        fec_root=root[1],
        opaque_decoded=decoded[1],
        opaque_value=value[1],
    )
    if has_value(uptime):
        entry["uptime"] = uptime
    if length[1]:
        entry["opaque_length_bytes"] = int(length[1])
    if root[2]:
        entry["local_root"] = True
    if active := lines.accept(r"RNR active LSP\s*:\s*(.+)"):
        entry["rnr_active_lsp"] = active[1]
    if lines.accept(r"Upstream client\(s\)\s*:"):
        entry["upstream_clients"] = _upstream(lines)
    if lines.accept(r"Replication client\(s\):"):
        entry["replication_clients"] = _replication(lines)
    return entry


@register(OS.CISCO_IOSXE, "show mpls mldp database")
class ShowMplsMldpDatabaseParser(
    BaseParser[ShowMplsMldpDatabaseResult, "ShowMplsMldpDatabaseResultWithNulls"]
):
    """Parse mLDP trees, upstream paths, and replication clients."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsMldpDatabaseResult:
        """Read mLDP trees, upstream paths, and replication clients."""
        lines = MplsLines(output)
        lines.take(r"\* For interface indicates MLDP recursive forwarding is enabled")
        lines.take(r"\* For RPF-ID indicates wildcard value")
        lines.take("> Indicates it is a Primary MLDP MDT Branch")
        result: ShowMplsMldpDatabaseResult = {}
        while lines.line:
            header = lines.take(_HEADER)
            if header[1] in result:
                raise ValueError(f"Duplicate LSM ID: {header[0]}")
            entry = _entry(lines, header[3], header[4])
            if header[2]:
                entry["rnr_lsm_id"] = header[2]
            result[header[1]] = entry
        if not result:
            raise ValueError("No mLDP database entries")
        return result
