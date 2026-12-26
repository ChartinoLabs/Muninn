"""Parse IOS-XE show crypto datapath ipv4 snapshot non-zero output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    cli_lines,
    counter_value,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_datapath_ipv4_snapshot_non_zero import (
        ShowCryptoDatapathIpv4SnapshotNonZeroResultWithNulls,
    )


StatisticType = Annotated[
    str, SchemaDoc("Statistics category, such as Success or Punt.")
]
Operation = Annotated[str, SchemaDoc("Crypto datapath operation name.")]
CounterLabel = Annotated[
    str, SchemaDoc("Counter label as printed, including truncated labels.")
]


class Snapshot(TypedDict):
    """Timestamp and counter groups for one statistics category."""

    snapshot_at: str
    operations: NotRequired[dict[Operation, dict[CounterLabel, int]]]


class ShowCryptoDatapathIpv4SnapshotNonZeroResult(TypedDict):
    """IPv4 crypto datapath snapshot by statistics category."""

    statistics: dict[StatisticType, Snapshot]


def _read_counters(line: str, counters: dict[str, int], seen: set[str]) -> None:
    # Long labels fill the column, displacing the colon before the count.
    rest = line.strip()
    while rest:
        row = re.match(rf"([^:\s]+(?: [^:\s]+)*):?\s+({NUMBER})(?:\s{{2,}}|$)", rest)
        if not row or row[1] in seen:
            raise ValueError(f"Invalid or repeated datapath counter: {line}")
        seen.add(row[1])
        if (count := counter_value(row[2], line)) is not None:
            counters[row[1]] = count
        rest = rest[row.end() :]


@register(OS.CISCO_IOSXE, "show crypto datapath ipv4 snapshot non-zero")
class ShowCryptoDatapathIpv4SnapshotNonZeroParser(
    BaseParser[
        ShowCryptoDatapathIpv4SnapshotNonZeroResult,
        "ShowCryptoDatapathIpv4SnapshotNonZeroResultWithNulls",
    ]
):
    """Parse show crypto datapath ipv4 snapshot non-zero."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoDatapathIpv4SnapshotNonZeroResult:
        """Read show crypto datapath ipv4 snapshot non-zero output."""
        statistics: dict[str, Snapshot] = {}
        lines = cli_lines(output, aligned=True)
        for heading, rows in blocks(lines, r"(.+?) Statistics: Snapshot at (.+)"):
            snapshot = Snapshot(snapshot_at=heading[2])
            add(statistics, heading[1], snapshot, heading[0])
            for operation, data in blocks(rows, r"  (\S[^:]*)"):
                if not data:
                    raise ValueError(f"Missing counters after: {operation[0]}")
                counters: dict[str, int] = {}
                seen: set[str] = set()
                add(
                    snapshot.setdefault("operations", {}),
                    operation[1],
                    counters,
                    operation[0],
                )
                for line in data:
                    if not line.startswith("    "):
                        raise ValueError(f"Unexpected datapath row: {line}")
                    _read_counters(line, counters, seen)
        if not statistics:
            raise ValueError("Missing datapath statistics")
        return ShowCryptoDatapathIpv4SnapshotNonZeroResult(statistics=statistics)
