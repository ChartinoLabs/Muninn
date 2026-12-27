"""Parse IOS-XE FED learning statistics."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import counters
from ._fed_l2 import MODE, MODE_DOC, SWITCH, SWITCH_DOC
from ._fed_punt import report

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_learning_stats import (
        ShowPlatformSoftwareFedLearningStatsResultWithNulls,
    )


class AccumulatedCounts(TypedDict, total=False):
    """Layer 2 and Layer 3 counts."""

    l2_validation_error: int
    l2_matm_add_error: int
    l2_learning_cache: int
    l3_validation_error: int
    l3_process_error: int
    l3_learning_cache: int


class ShowPlatformSoftwareFedLearningStatsResult(TypedDict, total=False):
    """Learning cache and IOSd notification statistics."""

    learning_cache_parameter_error: int
    iosd_notification_message_count: int
    iosd_notification_cache_count: int
    accumulated_counts: AccumulatedCounts


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"learning stats",
    doc_template=SWITCH_DOC + "learning stats",
)
@register(
    OS.CISCO_IOSXE, MODE + r"learning stats", doc_template=MODE_DOC + "learning stats"
)
class ShowPlatformSoftwareFedLearningStatsParser(
    BaseParser[
        ShowPlatformSoftwareFedLearningStatsResult,
        "ShowPlatformSoftwareFedLearningStatsResultWithNulls",
    ]
):
    """Parse FED learning statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedLearningStatsResult:
        """Read learning statistics."""
        lines = report(output)
        lines.expect("Learning Statistics")
        body = []
        while lines.rows and lines.next_line != "Accumulated counts:":
            body.append(lines.rows.popleft())
        result = cast(
            ShowPlatformSoftwareFedLearningStatsResult,
            counters(body, ShowPlatformSoftwareFedLearningStatsResult),
        )
        if lines.take("Accumulated counts:"):
            result["accumulated_counts"] = cast(
                AccumulatedCounts, counters(lines.rows, AccumulatedCounts)
            )
        return result
