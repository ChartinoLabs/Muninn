"""Parse IOS-XE QFP SD-WAN service chain statistics."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._qfp_fields import fields
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_sdwan_datapath_service_chain_stats import (  # noqa: E501
        ShowQfpSdwanServiceChainStatsResultWithNulls,
    )


ChainId = Annotated[str, SchemaDoc("SD-WAN service chain ID.")]
ServiceName = Annotated[str, SchemaDoc("Service name within the chain.")]


class Packets(TypedDict, total=False):
    """Service packet counters."""

    tx_pkt: int
    rx_pkt: int


class Chain(TypedDict, total=False):
    """Global and per-service statistics for one chain."""

    global_stats: int
    services: dict[ServiceName, Packets]


class ShowQfpSdwanServiceChainStatsResult(TypedDict):
    """Statistics by service chain ID."""

    service_chains: dict[ChainId, Chain]


def _chain(rows: list[str]) -> Chain:
    chain = Chain()
    lines = Lines.from_rows(rows)
    if (stats := lines.take(rf"Global stats:\s*{NUMBER}?")) and stats[1]:
        chain["global_stats"] = int(stats[1])
    for header, body in blocks(list(lines.rows), r"Service:\s+(.+)"):
        if not body:
            raise ValueError(f"Missing counters for {header[0]}")
        add(
            chain.setdefault("services", {}),
            header[1],
            fields(body, Packets),
            header[0],
        )
    return chain


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature sdwan datapath service-chain stats",
)
class ShowQfpSdwanServiceChainStatsParser(
    BaseParser[
        ShowQfpSdwanServiceChainStatsResult,
        "ShowQfpSdwanServiceChainStatsResultWithNulls",
    ]
):
    """Parse QFP SD-WAN service chain statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SDWAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpSdwanServiceChainStatsResult:
        """Read each chain and its services."""
        chains: dict[str, Chain] = {}
        for header, body in blocks(cli_lines(output), r"Service-Chain ID:\s+(\S+)"):
            if not body:
                raise ValueError(f"Missing statistics for {header[0]}")
            add(chains, header[1], _chain(body), header[0])
        if not chains:
            raise ValueError("Missing service chains")
        return {"service_chains": chains}
