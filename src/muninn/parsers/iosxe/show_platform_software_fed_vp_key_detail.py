"""Parse IOS-XE FED virtual port details."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_ifm import scalar
from muninn.parsers.iosxe._fields import CELL, cli_lines, labeled_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_vp_key_detail import (
        ShowPlatformSoftwareFedVpKeyDetailResultWithNulls,
    )


class PortInfo(TypedDict, total=False):
    """Spanning tree, port mode, and tagging."""

    stp_state: str
    port_mode: str
    port_tagging: str


class ShowPlatformSoftwareFedVpKeyDetailResult(TypedDict, total=False):
    """Virtual port identifiers and VLAN attributes."""

    iif_id: str
    vlan_id: int
    vp_if_id: str
    l2_srv_port_oid: str
    l2_srv_port_gid: str
    match_vlan: int
    default_vlan: int
    info: PortInfo


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) vp key "
    r"(?P<iif_id>[^\s|]+) (?P<vlan_id>[^\s|]+) detail",
    doc_template=(
        "show platform software fed switch <switch> vp key <iif-id> <vlan-id> detail"
    ),
)
class ShowPlatformSoftwareFedVpKeyDetailParser(
    BaseParser[
        ShowPlatformSoftwareFedVpKeyDetailResult,
        "ShowPlatformSoftwareFedVpKeyDetailResultWithNulls",
    ]
):
    """Read FED virtual port details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedVpKeyDetailResult:
        """Parse virtual port details."""
        rows = cli_lines(output)
        if len(rows) < 2 or rows[0] != "FED PM Virtual Port Data :":
            raise ValueError(f"Missing virtual port data: {rows}")
        boundary = rows.index("Info:") if "Info:" in rows else len(rows)
        fields: dict[str, object] = {}
        seen: set[str] = set()
        for line in rows[1:boundary]:
            for pair in line.rstrip(",").split(","):
                if not (match := re.fullmatch(rf"\s*(\w+)\s*=\s*({CELL})?\s*", pair)):
                    raise ValueError(f"Invalid VP field: {line}")
                key = match[1]
                if key in seen:
                    raise ValueError(f"Duplicate VP field: {line}")
                seen.add(key)
                if (
                    value := scalar(
                        ShowPlatformSoftwareFedVpKeyDetailResult,
                        key,
                        match[2] or "",
                        line,
                    )
                ) is not None:
                    fields[key] = value
        if boundary < len(rows):
            labels = {
                "STP State": "stp_state",
                "port mode": "port_mode",
                "port tagging": "port_tagging",
            }
            fields["info"] = labeled_fields(rows[boundary + 1 :], labels)
        return cast(ShowPlatformSoftwareFedVpKeyDetailResult, fields)
