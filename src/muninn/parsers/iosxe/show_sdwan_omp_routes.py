"""Parser for 'show sdwan omp routes' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_omp_routes import (
        ShowSdwanOmpRoutesResultWithNulls,
    )

VpnId = Annotated[str, SchemaDoc("VPN ID.")]
FromPeer = Annotated[
    str, SchemaDoc("Originating peer IP address, or 0.0.0.0 for local routes.")
]
PathId = Annotated[str, SchemaDoc("OMP path ID.")]


class OmpRoutePath(TypedDict):
    """Schema for one OMP path to a prefix."""

    label: int
    status: list[str]
    attribute_type: str
    tloc_ip: str
    color: str
    encapsulation: str
    tenant: NotRequired[int]
    preference: NotRequired[int]
    affinity_group_number: NotRequired[int]
    region_id: NotRequired[str]
    region_path: NotRequired[str]


class ShowSdwanOmpRoutesResult(TypedDict):
    """Schema for 'show sdwan omp routes' parsed output.

    Routes are keyed by VPN, prefix, the peer the path came from (0.0.0.0 for
    a locally originated route) and the path ID.
    """

    vpns: dict[VpnId, dict[Prefix, dict[FromPeer, dict[PathId, OmpRoutePath]]]]


_ROW_RE = re.compile(
    r"^(?:(?P<tenant>\d+)\s+)?(?P<vpn>\d+)\s+(?P<prefix>[\da-fA-F.:]+/\d+)\s+"
    rf"(?P<peer>{IPV4_ADDRESS})\s+(?P<path_id>\d+)\s+(?P<label>\d+)\s+"
    r"(?P<status>\S+)\s+(?P<type>\S+)\s+(?P<tloc>\S+)\s+(?P<color>\S+)\s+"
    r"(?P<encap>\S+)\s+(?P<preference>\S+)"
    r"(?:\s+(?P<affinity>\S+)\s+(?P<region_id>\S+)\s+(?P<region_path>\S+))?\s*$"
)


def _path(match: re.Match[str]) -> OmpRoutePath:
    path = OmpRoutePath(
        label=int(match["label"]),
        status=match["status"].split(","),
        attribute_type=match["type"],
        tloc_ip=match["tloc"],
        color=match["color"],
        encapsulation=match["encap"],
    )
    if match["tenant"] is not None:
        path["tenant"] = int(match["tenant"])
    if match["preference"].isdigit():
        path["preference"] = int(match["preference"])
    if match["affinity"] and match["affinity"].isdigit():
        path["affinity_group_number"] = int(match["affinity"])
    if match["region_id"] and match["region_id"] not in {"None", "-"}:
        path["region_id"] = match["region_id"]
    if match["region_path"] and match["region_path"] not in {"None", "-"}:
        path["region_path"] = match["region_path"]
    return path


@register(OS.CISCO_IOSXE, "show sdwan omp routes")
class ShowSdwanOmpRoutesParser(
    BaseParser[ShowSdwanOmpRoutesResult, "ShowSdwanOmpRoutesResultWithNulls"]
):
    """Parser for 'show sdwan omp routes' command.

    Example output:
        TENANT VPN PREFIX         FROM PEER PATH ID LABEL STATUS ...
        0      1   172.16.2.0/24  1.1.1.2   1       1003  C,I,R  ...
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanOmpRoutesResult:
        """Parse 'show sdwan omp routes' output."""
        vpns: dict[str, dict[str, dict[str, dict[str, OmpRoutePath]]]] = {}
        for line in output.splitlines():
            match = _ROW_RE.match(line.strip())
            if not match:
                continue
            peers = vpns.setdefault(match["vpn"], {}).setdefault(match["prefix"], {})
            peers.setdefault(match["peer"], {})[match["path_id"]] = _path(match)
        if not vpns:
            msg = "No OMP routes parsed"
            raise ValueError(msg)
        return ShowSdwanOmpRoutesResult(vpns=vpns)
