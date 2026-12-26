"""Parse IOS-XE QFP DNS ALG statistics."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._qfp_alg import Counter, alg_lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_alg_statistics_dns import (  # noqa: E501
        QfpAlgStatisticsDnsResultWithNulls,
    )


class QfpAlgStatisticsDnsResult(TypedDict):
    """DNS counters and optional clearing confirmation."""

    info_pool_used_chunk_entries: NotRequired[int]
    counters: dict[Counter, int]
    counters_cleared: NotRequired[bool]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature "
    r"alg statistics dns (?P<clear>clear)",
    doc_template="show platform hardware qfp active feature alg statistics dns <clear>",
)
@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature alg statistics dns"
)
class QfpAlgStatisticsDnsParser(
    BaseParser[QfpAlgStatisticsDnsResult, "QfpAlgStatisticsDnsResultWithNulls"]
):
    """Parse DNS ALG statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> QfpAlgStatisticsDnsResult:
        """Read DNS ALG statistics from CLI output."""
        lines = alg_lines(output, "dns")
        counts = lines.counts(r"([^:]+):\s*")
        result = QfpAlgStatisticsDnsResult(counters=counts)
        used = counts.pop("DNS info pool used chunk entries number", None)
        if used is not None:
            result["info_pool_used_chunk_entries"] = used
        if lines.take(r"DNS ALG counters cleared after display\."):
            result["counters_cleared"] = True
        lines.finish()
        if used is None and "dns query" not in counts and "dns response" not in counts:
            raise ValueError("Missing DNS counters")
        return result
