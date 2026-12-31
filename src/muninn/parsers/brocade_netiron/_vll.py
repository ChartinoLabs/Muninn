"""Shared NetIron virtual leased line identifiers and attachment circuits."""

from typing import Annotated, NotRequired, TypedDict, cast

from muninn.parsers.brocade_netiron._netiron_fields import cells, match, port
from muninn.schema import SchemaDoc

VllName = Annotated[str, SchemaDoc("Virtual leased line name.")]


class Endpoint(TypedDict):
    """Port and optional outer and inner VLANs at a VLL endpoint."""

    tagging: str
    interface: str
    vlan: NotRequired[int]
    inner_vlan: NotRequired[int]
    cos: NotRequired[int]


def endpoint(text: str) -> Endpoint:
    """Read untagged, single-tagged, and double-tagged attachments."""
    found = match(
        r"(\S+)\s+(?:vlan\s+(\S+)\s+(?:inner-vlan\s+(\S+)\s+)?)?(e\s+\d+/\d+)", text
    )
    result = Endpoint(tagging=found[1], interface=port(found[4]))
    keys = ("vlan", "inner_vlan")
    cast(dict, result).update(cells(text, keys, (found[2], found[3]), numbers=keys))
    return result
