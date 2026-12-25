"""NX-OS Ethernet segment identifiers and VNI grouping."""

import re
from typing import Annotated, TypedDict, TypeVar

from muninn.schema import SchemaDoc

from ._fabric import insert, reported

ESI = r"[\da-fA-F]{4}(?:\.[\da-fA-F]{4}){4}"
Esi = Annotated[str, SchemaDoc("Ethernet segment identifier.")]
Vni = Annotated[str, SchemaDoc("VXLAN network identifier.")]


class VniEntry(TypedDict, total=False):
    """Columns common to the summary and detailed VNI views."""

    multicast_group: str
    state: str
    mode: str
    type: str
    bridge_domain: str
    flags: str


_Entry = TypeVar("_Entry", bound=VniEntry)


def add_vni(
    vnis: dict[str, dict[str, _Entry]],
    vrfs: dict[str, dict[str, dict[str, _Entry]]],
    local: str,
    vni: str,
    kind: str,
    entry: _Entry,
    line: str,
) -> None:
    """Place named L3 VNIs under their VRF and retain L2 BD codes such as UC."""
    if not reported(kind):
        insert(vnis.setdefault(local, {}), vni, entry, line)
        return
    match = re.fullmatch(r"(\S+)\s+\[([^\]]+)\]", kind)
    if not match:
        raise ValueError(f"Invalid VNI type in {line}")
    layer, name = match.groups()
    if reported(layer):
        entry["type"] = layer
    if reported(name):
        if layer == "L3":
            vnis = vrfs.setdefault(name, {})
        else:
            entry["bridge_domain"] = name
    insert(vnis.setdefault(local, {}), vni, entry, line)
