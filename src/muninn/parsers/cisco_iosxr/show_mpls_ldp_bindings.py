"""Parse IOS-XR show mpls ldp bindings."""

import re
from ipaddress import ip_interface
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._mpls import IP_ADDRESS, IP_PREFIX

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_ldp_bindings import (
        ShowMplsLdpBindingsResultWithNulls,
    )

PeerId = Annotated[
    str, SchemaDoc("Peer LDP router ID and label space ID separated by a colon.")
]


class Binding(TypedDict):
    """Local and remote labels for one prefix."""

    revision: int
    route_status: NotRequired[str]
    local_label: NotRequired[str]
    local_binding_missing: NotRequired[bool]
    local_reason: NotRequired[str]
    peer_count: NotRequired[int]
    remote_bindings: NotRequired[dict[PeerId, str]]


def _field(entry: Binding, line: str) -> None:
    if "remote_bindings" in entry and line.startswith(
        ("Remote bindings:", "No remote bindings")
    ):
        raise ValueError("Repeated remote bindings")
    if m := re.fullmatch(r"Local binding: label:\s*(\S+)", line):
        entry["local_label"] = m[1]
    elif m := re.fullmatch(r"No local binding(?: \((.+)\))?", line):
        entry["local_binding_missing"] = True
        if m[1]:
            entry["local_reason"] = m[1]
    elif m := re.fullmatch(r"Remote bindings: \((\d+) peers?\)", line):
        entry["peer_count"] = int(m[1])
        entry["remote_bindings"] = {}
    elif line == "No remote bindings":
        entry["remote_bindings"] = {}
    elif re.match(rf"{IP_ADDRESS}(?=[:\s]|$)", line):
        peer, label = line.split()
        peers = entry.setdefault("remote_bindings", {})
        if not re.fullmatch(rf"{IP_ADDRESS}:\d+", peer) or peer in peers:
            raise ValueError("Invalid or duplicate remote binding")
        peers[peer] = label
    elif line.startswith(("Local binding:", "Remote bindings:")):
        raise ValueError("Malformed LDP binding")


@register(OS.CISCO_IOSXR, "show mpls ldp bindings")
class ShowMplsLdpBindingsParser(
    BaseParser[dict[Prefix, Binding], "ShowMplsLdpBindingsResultWithNulls"]
):
    """Parse mpls ldp bindings output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> dict[Prefix, Binding]:
        """Return structured mpls ldp bindings data."""
        result: dict[Prefix, Binding] = {}
        entry = None
        for raw in output.splitlines():
            line = raw.strip()
            if re.match(r"[\da-fA-F:.]+/", line) or re.match(r"\S+, rev\b", line):
                m = re.fullmatch(rf"({IP_PREFIX}), rev (\d+)(?: \((.+)\))?", line)
                if not m or m[1] in result:
                    raise ValueError("Invalid or duplicate binding prefix")
                ip_interface(m[1])
                entry = result[m[1]] = Binding(revision=int(m[2]))
                if m[3]:
                    entry["route_status"] = m[3]
            elif entry is None and re.match(
                rf"{IP_ADDRESS}:|(?:Local|Remote) binding", line
            ):
                raise ValueError("LDP binding without prefix")
            elif entry is not None:
                _field(entry, line)
        if not result:
            raise ValueError("No LDP bindings")
        return result
