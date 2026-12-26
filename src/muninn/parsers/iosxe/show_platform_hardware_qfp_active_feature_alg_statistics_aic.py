"""Parse IOS-XE QFP mail ALG inspection statistics."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._qfp_alg import Counter, Resource, alg_lines, group, memory
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_alg_statistics_aic import (  # noqa: E501
        QfpAlgStatisticsAicResultWithNulls,
    )


class ResetSession(TypedDict):
    """Reset reasons and the dirty-bit checks."""

    counters: dict[Counter, int]
    dirty_bit: NotRequired[dict[Counter, int]]


class QfpAlgStatisticsAicResult(TypedDict):
    """AIC ucode information grouped by the printed headings."""

    protocol: str
    total_packets_parsed: dict[Counter, int]
    total_packets_policy_inspected: NotRequired[dict[Counter, int]]
    memory_management: NotRequired[dict[Resource, dict[Counter, int]]]
    reset_session: NotRequired[ResetSession]
    drop_packets_info: NotRequired[dict[Counter, int]]
    abort_inspection_info: NotRequired[dict[Counter, int]]
    counters_cleared: NotRequired[bool]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature "
    r"alg statistics smtp (?P<clear>clear)",
    doc_template="show platform hardware qfp active feature "
    "alg statistics smtp <clear>",
)
@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature alg statistics smtp"
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature "
    r"alg statistics pop3 (?P<clear>clear)",
    doc_template="show platform hardware qfp active feature "
    "alg statistics pop3 <clear>",
)
@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature alg statistics pop3"
)
@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature alg statistics imap"
)
class QfpAlgStatisticsAicParser(
    BaseParser[QfpAlgStatisticsAicResult, "QfpAlgStatisticsAicResultWithNulls"]
):
    """Parse mail ALG inspection statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> QfpAlgStatisticsAicResult:
        """Read mail ALG inspection statistics from CLI output."""
        lines = alg_lines(output, r"\S+")
        protocol = lines.expect(r"=== (\S+) AIC ucode info ===")[1]
        # The SMTP heading spells packets as "packts".
        lines.expect(r"Total packe?ts parsed:")
        parsed = lines.counts(r"([^:]+):\s*")
        if not parsed:
            raise ValueError(f"Missing parsed packet counts: {lines.next_line}")
        result = QfpAlgStatisticsAicResult(
            protocol=protocol, total_packets_parsed=parsed
        )
        if lines.take("Total packets policy-inspected:"):
            result["total_packets_policy_inspected"] = lines.counts(r"([^:]+):\s*")
        if lines.take("Memory management:"):
            result["memory_management"] = memory(lines)
        if lines.take("Reset session:"):
            reset = ResetSession(counters=lines.counts(r"((?!dirty-bit\s+-)[^:]+):\s*"))
            if row := lines.take(r"dirty-bit\s+-\s+(.+)"):
                reset["dirty_bit"] = group(row[0], row[1])
            result["reset_session"] = reset
        if lines.take("Drop packets info:"):
            result["drop_packets_info"] = lines.counts(r"([^:]+):\s*")
        if lines.take("Abort inspection info:"):
            result["abort_inspection_info"] = lines.counts(r"([^:]+):\s*")
        if lines.take(rf"{re.escape(protocol)} counters cleared"):
            result["counters_cleared"] = True
        lines.finish()
        return result
