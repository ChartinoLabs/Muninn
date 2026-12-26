"""Parse IOS-XE QFP MSRPC ALG statistics."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import counter_value, is_placeholder
from muninn.parsers.iosxe._qfp_alg import Counter, alg_lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_alg_statistics_msrpc import (  # noqa: E501
        QfpAlgStatisticsMsrpcResultWithNulls,
    )


class QfpAlgStatisticsMsrpcResult(TypedDict):
    """MSRPC counters and optional clearing confirmation."""

    tolerance_switch: NotRequired[str]
    counters: dict[Counter, int]
    counters_cleared: NotRequired[bool]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature "
    r"alg statistics msrpc (?P<clear>clear)",
    doc_template="show platform hardware qfp active feature "
    "alg statistics msrpc <clear>",
)
@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature alg statistics msrpc"
)
class QfpAlgStatisticsMsrpcParser(
    BaseParser[QfpAlgStatisticsMsrpcResult, "QfpAlgStatisticsMsrpcResultWithNulls"]
):
    """Parse MSRPC ALG statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> QfpAlgStatisticsMsrpcResult:
        """Read MSRPC ALG statistics from CLI output."""
        lines = alg_lines(output, "msrpc")
        result = QfpAlgStatisticsMsrpcResult(counters={})
        seen: set[str] = set()
        while row := lines.take(r"MSRPC ([^:]+):\s*(.+)"):
            label, value = row[1], row[2]
            if label in seen:
                raise ValueError(f"Duplicate MSRPC field: {row[0]}")
            seen.add(label)
            if label == "Tolerance Switch":
                if not is_placeholder(value):
                    result["tolerance_switch"] = value
            elif (count := counter_value(value, row[0])) is not None:
                result["counters"][label] = count
        if lines.take(r"MSRPC ALG counters cleared after display\."):
            result["counters_cleared"] = True
        lines.finish()
        if not result["counters"]:
            raise ValueError("Missing MSRPC counters")
        return result
