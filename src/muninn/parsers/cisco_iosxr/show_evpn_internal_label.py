"""Parse IOS-XR 'show evpn internal-label'."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from .show_evpn_ethernet_segment import ESI_RE

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_internal_label import (
        ShowEvpnInternalLabelResultWithNulls,
    )

NextHop = Annotated[str, SchemaDoc("Next-hop address.")]
PathId = Annotated[str, SchemaDoc("Summary path ID in hexadecimal.")]
Evi = Annotated[str, SchemaDoc("EVPN instance number.")]
SegmentId = Annotated[str, SchemaDoc("Ethernet segment identifier.")]
EthernetTag = Annotated[str, SchemaDoc("Ethernet tag.")]


class Path(TypedDict):
    """A summary path keyed by next hop and path ID."""

    role: str
    label: int


class Label(TypedDict):
    """Internal label for an Ethernet tag."""

    encapsulation: NotRequired[str]
    label: NotRequired[int]
    paths: NotRequired[dict[NextHop, dict[PathId, Path]]]


Labels = dict[Evi, dict[SegmentId, dict[EthernetTag, Label]]]


def _add_label(rows: Labels, line: str, encap: bool) -> Label:
    entry: Label = {}
    if encap:
        vpn, kind, esi, tag, label = line.split()
        if kind.lower() not in {"n/a", "-", "none"}:
            entry["encapsulation"] = kind
    else:
        vpn, esi, tag, label = line.split()
    if not ESI_RE.fullmatch(esi) or not tag.isdigit():
        raise ValueError(line)
    if label.lower() not in {"none", "n/a", "-"}:
        entry["label"] = int(label)
    tags = rows.setdefault(vpn, {}).setdefault(esi, {})
    if tag in tags:
        raise ValueError(f"Repeated internal label: {line}")
    tags[tag] = entry
    return entry


@register(OS.CISCO_IOSXR, "show evpn internal-label")
class ShowEvpnInternalLabelParser(
    BaseParser[Labels, "ShowEvpnInternalLabelResultWithNulls"]
):
    """Parse evpn internal-label output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Labels:
        """Extract evpn internal-label data."""
        rows: Labels = {}
        entry: Label | None = None
        encap = False
        header = False
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith(("EVI ", "VPN-ID ")) and "EtherTag" in line:
                header = True
                encap = "Encap" in line
            elif re.match(r"^\d+\s", line):
                entry = _add_label(rows, line, encap)
            elif line.startswith("0x"):
                path, role, hop, label = line.split()
                if entry is None or not re.fullmatch(r"\(\S+\)", role):
                    raise ValueError(line)
                paths = entry.setdefault("paths", {}).setdefault(hop, {})
                if path in paths:
                    raise ValueError(f"Repeated path: {line}")
                paths[path] = {"role": role[1:-1], "label": int(label)}
        if not rows and not header:
            raise ValueError("Missing internal label table")
        return rows
