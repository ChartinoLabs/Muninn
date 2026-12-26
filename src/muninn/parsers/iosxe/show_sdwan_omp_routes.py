"""Parser for 'show sdwan omp routes' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._sdwan_tables import cells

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


# A prefix's further paths leave the tenant, VPN and prefix columns blank.
_ROW_RE = re.compile(
    r"^(?:(?:(?P<tenant>\d+)\s+)?(?P<vpn>\d+)\s+(?P<prefix>[\da-fA-F.:]+/\d+)\s+)?"
    rf"(?P<peer>{IPV4_ADDRESS})\s+(?P<path_id>\d+)\s+(?P<label>\d+)\s+"
    r"(?P<status>\S+)\s+(?P<type>\S+)\s+(?P<tloc>\S+)\s+(?P<color>\S+)\s+"
    r"(?P<encap>\S+)\s+(?P<preference>\S+)"
    r"(?:\s+(?P<affinity>\S+)\s+(?P<region_id>\S+)\s+(?P<region_path>\S+))?\s*$"
)


def _route_row(line: str, heading: str) -> re.Match[str] | None:
    match = _ROW_RE.match(line.strip())
    if match or "REGION PATH" not in heading:
        return match
    # A blank optional column must not shift a later region into affinity.
    values = cells(line, heading)
    if len(values) != 15:
        return None
    identifiers = " ".join(values[:11]).strip()
    attributes = " ".join(value or "-" for value in values[11:])
    return _ROW_RE.match(f"{identifiers} {attributes}")


def _path(match: re.Match[str], tenant: str | None) -> OmpRoutePath:
    path = OmpRoutePath(
        label=int(match["label"]),
        status=match["status"].split(","),
        attribute_type=match["type"],
        tloc_ip=match["tloc"],
        color=match["color"],
        encapsulation=match["encap"],
    )
    if tenant is not None:
        path["tenant"] = int(tenant)
    if match["preference"].isdigit():
        path["preference"] = int(match["preference"])
    if match["affinity"] and match["affinity"].isdigit():
        path["affinity_group_number"] = int(match["affinity"])
    if match["region_id"] and match["region_id"] not in {"None", "-"}:
        path["region_id"] = match["region_id"]
    if match["region_path"] and match["region_path"] not in {"None", "-"}:
        path["region_path"] = match["region_path"]
    return path


@register(
    OS.CISCO_IOSXE,
    r"show sdwan tenant (?P<tenant>[^\s|]+) omp routes",
    doc_template="show sdwan tenant <tenant> omp routes",
)
@register(OS.CISCO_IOSXE, r"show sdwan omp routes vpn (?P<vpn>\d+)")
@register(OS.CISCO_IOSXE, r"show sdwan omp routes (?P<prefix>\d[\d./]+)")
@register(OS.CISCO_VIPTELA, "show omp routes")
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
        peers: dict[str, dict[str, OmpRoutePath]] | None = None
        tenant: str | None = None
        before, _, table = output.partition("-----")
        heading = before.rstrip().splitlines()[-1] if before.strip() else ""
        for row in cli_lines("\n".join(table.splitlines()[1:]), aligned=True):
            if row.endswith("#"):
                continue
            match = _route_row(row, heading)
            if match and match["vpn"]:
                tenant = match["tenant"]
                peers = vpns.setdefault(match["vpn"], {}).setdefault(
                    match["prefix"], {}
                )
            if not match or peers is None:
                msg = f"Invalid OMP route row: {row}"
                raise ValueError(msg)
            add(
                peers.setdefault(match["peer"], {}),
                match["path_id"],
                _path(match, tenant),
                row,
            )
        if not vpns:
            msg = "No OMP routes parsed"
            raise ValueError(msg)
        return ShowSdwanOmpRoutesResult(vpns=vpns)
