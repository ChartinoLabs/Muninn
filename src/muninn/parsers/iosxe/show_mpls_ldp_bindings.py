"""Parse IOS-XE show mpls ldp bindings."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import LdpPeerId, Prefix, VrfNameOrDefault
from muninn.tags import ParserTag

from ._mpls import LDP_ID, MplsLines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_ldp_bindings import (
        ShowMplsLdpBindingsResultWithNulls,
    )


class RemoteBinding(TypedDict):
    """Label and optional checkpoint flag from a peer."""

    label: str
    checkpointed: NotRequired[bool]


class Binding(TypedDict):
    """LIB entry for a prefix."""

    revision: int
    no_route: NotRequired[bool]
    local_label: NotRequired[str]
    owner: NotRequired[str]
    advertised_to: NotRequired[list[str]]
    remote_bindings: NotRequired[dict[LdpPeerId, RemoteBinding]]


ShowMplsLdpBindingsResult = dict[VrfNameOrDefault, dict[Prefix, Binding]]
_ENTRY = rf"lib entry: ({IPV4_PREFIX}), rev (\d+)(?:, chkpt: none)?(\(no route\))?"
_LOCAL = r"local binding:\s+label: (\S+)(?: \(owner (\S+)\))?"
_REMOTE = rf"remote binding: lsr: ({LDP_ID}), label: (\S+)( checkpointed)?"


def _binding(lines: MplsLines, revision: int) -> Binding:
    entry = Binding(revision=revision)
    lines.accept("no local binding")
    if local := lines.accept(_LOCAL):
        entry["local_label"] = local[1]
        if local[2]:
            entry["owner"] = local[2]
        if lines.accept("Advertised to:"):
            entry["advertised_to"] = []
            while row := lines.accept(rf"{LDP_ID}(?:\s+{LDP_ID})*"):
                entry["advertised_to"].extend(row[0].split())
    while remote := lines.accept(_REMOTE):
        peers = entry.setdefault("remote_bindings", {})
        if remote[1] in peers:
            raise ValueError(f"Duplicate remote binding: {remote[0]}")
        peer = RemoteBinding(label=remote[2])
        if remote[3]:
            peer["checkpointed"] = True
        peers[remote[1]] = peer
    return entry


@register(OS.CISCO_IOSXE, "show mpls ldp bindings all detail")
@register(OS.CISCO_IOSXE, "show mpls ldp bindings all")
@register(OS.CISCO_IOSXE, "show mpls ldp bindings")
class ShowMplsLdpBindingsParser(
    BaseParser[ShowMplsLdpBindingsResult, "ShowMplsLdpBindingsResultWithNulls"]
):
    """Parse local and remote label bindings by VRF and prefix."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsLdpBindingsResult:
        """Read each LIB entry within its VRF."""
        lines = MplsLines(output)
        result: ShowMplsLdpBindingsResult = {}
        vrf = "default"
        while lines.line:
            if header := lines.accept(r"VRF (\S+):"):
                vrf = header[1]
            row = lines.take(_ENTRY)
            prefixes = result.setdefault(vrf, {})
            if row[1] in prefixes:
                raise ValueError(f"Duplicate binding: {row[0]}")
            entry = _binding(lines, int(row[2]))
            if row[3]:
                entry["no_route"] = True
            prefixes[row[1]] = entry
        if not result:
            raise ValueError("No LDP bindings")
        return result
