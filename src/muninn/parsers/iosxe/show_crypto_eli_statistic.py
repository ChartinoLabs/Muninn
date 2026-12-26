"""Parse IOS-XE `show crypto eli statistic` output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._crypto_stats import counters, statistic_lines, statistic_row
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._security import NUMBER
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_eli_statistic import (
        ShowCryptoEliStatisticResultWithNulls,
    )


EngineName = Annotated[str, SchemaDoc("Crypto engine name.")]
OperationName = Annotated[str, SchemaDoc("Operation performed by the crypto engine.")]


class Timing(TypedDict):
    """Operation count and time in milliseconds."""

    count: NotRequired[int]
    time_ms: NotRequired[float]


class FlowIdSpace(TypedDict):
    """Flow ID allocation statistics."""

    total: NotRequired[int]
    free: NotRequired[int]
    allocation_failed: NotRequired[int]


class Engine(TypedDict):
    """One crypto engine and its operations."""

    operations: dict[OperationName, Timing]
    flow_id_space: NotRequired[FlowIdSpace]


class ShowCryptoEliStatisticResult(TypedDict):
    """Statistics keyed by crypto engine name."""

    engines: dict[EngineName, Engine]


def _engine(header: str, rows: list[str]) -> Engine:
    engine = Engine(operations={})
    for line in rows:
        if space := re.fullmatch(
            rf"Total flow Id space:\s*{NUMBER}, free:\s*{NUMBER}"
            rf", allocation failed:\s*{NUMBER}",
            line,
        ):
            if "flow_id_space" in engine:
                raise ValueError(f"Duplicate flow ID statistics: {line}")
            engine["flow_id_space"] = cast(
                FlowIdSpace,
                counters(("total", "free", "allocation_failed"), space.groups()),
            )
        else:
            name, values = statistic_row(line, header, ("count", "time_ms"))
            add(engine["operations"], name, cast(Timing, values), line)
    return engine


@register(OS.CISCO_IOSXE, "show crypto eli statistic")
class ShowCryptoEliStatisticParser(
    BaseParser[ShowCryptoEliStatisticResult, "ShowCryptoEliStatisticResultWithNulls"]
):
    """Read show crypto eli statistic output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoEliStatisticResult:
        """Parse the CLI output."""
        engines: dict[str, Engine] = {}
        for header, rows in blocks(statistic_lines(output), r"(.+?)\s+Count\s+msec"):
            add(engines, header[1], _engine(header[0], rows), header[0])
        if not any(engine["operations"] for engine in engines.values()):
            raise ValueError("Missing crypto engine operations")
        return ShowCryptoEliStatisticResult(engines=engines)
