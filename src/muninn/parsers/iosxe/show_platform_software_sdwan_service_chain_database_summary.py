"""Parse IOS-XE SD-WAN service chain summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._evpn import wrapped_rows
from ._fields import CELL, add, cli_lines
from ._l2vpn import match_columns
from ._sdwan import read_heading
from ._security import NUMBER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_sdwan_service_chain_database_summary import (  # noqa: E501
        ShowPlatformSoftwareSdwanServiceChainDatabaseSummaryResultWithNulls,
    )


VrfId = Annotated[str, SchemaDoc("Service chain VRF ID.")]
ChainName = Annotated[str, SchemaDoc("Service chain name.")]


class ChainSummary(TypedDict, total=False):
    """Number of services, label, and status for one chain."""

    number_of_services: int
    label: int
    status: str


class ShowPlatformSoftwareSdwanServiceChainDatabaseSummaryResult(TypedDict):
    """Service chain summaries by VRF and chain name."""

    vrfs: dict[VrfId, dict[ChainName, ChainSummary]]


@register(OS.CISCO_IOSXE, "show platform software sdwan service-chain database summary")
class ShowPlatformSoftwareSdwanServiceChainDatabaseSummaryParser(
    BaseParser[
        ShowPlatformSoftwareSdwanServiceChainDatabaseSummaryResult,
        "ShowPlatformSoftwareSdwanServiceChainDatabaseSummaryResultWithNulls",
    ]
):
    """Parse SD-WAN service chain summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SDWAN}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareSdwanServiceChainDatabaseSummaryResult:
        """Read SD-WAN service chain summaries."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        lines.expect("-+")
        read_heading(lines.rows, "SC# VRF #Svcs Label Status")
        result = ShowPlatformSoftwareSdwanServiceChainDatabaseSummaryResult(vrfs={})
        # Status values begin two spaces before the centered heading.
        starts = [0, 6, 13, 20, 30]
        pattern = re.compile(rf"(\S+)\s+(\d+)\s+{NUMBER}\s+{NUMBER}\s+({CELL})")
        for line, _ in wrapped_rows(((line, starts) for line in lines.rows), 1):
            row = match_columns(pattern, line, starts)
            entry = ChainSummary()
            if row[3]:
                entry["number_of_services"] = int(row[3])
            if row[4]:
                entry["label"] = int(row[4])
            if has_value(row[5]):
                entry["status"] = row[5]
            add(result["vrfs"].setdefault(row[2], {}), row[1], entry, row[0])
        return result
