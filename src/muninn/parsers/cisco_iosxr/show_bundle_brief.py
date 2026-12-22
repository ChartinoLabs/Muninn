"""Parse Cisco IOS-XR `show bundle brief`."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bundle_brief import (
        ShowBundleBriefResultWithNulls,
    )


class BriefBundle(TypedDict):
    """Operational summary for one bundle."""

    iccp_group: NotRequired[int]
    status: str
    lacp: str
    bfd: str
    local_links_active: int
    local_links_standby: int
    local_links_configured: int
    local_bandwidth_kbps: int


class ShowBundleBriefResult(TypedDict):
    """Bundle summaries by canonical interface."""

    bundles: dict[InterfaceName, BriefBundle]


@register(OS.CISCO_IOSXR, "show bundle brief")
class ShowBundleBriefParser(
    BaseParser[ShowBundleBriefResult, "ShowBundleBriefResultWithNulls"]
):
    """Read show bundle brief on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowBundleBriefResult:
        """Extract bundle brief data from the command output."""
        bundles: dict[str, BriefBundle] = {}
        for row in re.finditer(
            r"^\s*(\S+)\s+(-|\d+)\s+(.+?)\s+(\S+)\s+(\S+)\s+(\d+)\s*/\s*(\d+)\s*/\s*(\d+)\s+(\d+)\s*$",
            output,
            re.M,
        ):
            entry: BriefBundle = {
                "status": row[3],
                "lacp": row[4],
                "bfd": row[5],
                "local_links_active": int(row[6]),
                "local_links_standby": int(row[7]),
                "local_links_configured": int(row[8]),
                "local_bandwidth_kbps": int(row[9]),
            }
            if row[2] != "-":
                entry["iccp_group"] = int(row[2])
            bundles[canonical_interface_name(row[1], os=OS.CISCO_IOSXR)] = entry
        if not bundles:
            msg = "No bundles"
            raise ValueError(msg)
        return {"bundles": bundles}
