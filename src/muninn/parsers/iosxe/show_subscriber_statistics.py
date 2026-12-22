"""Parser for 'show subscriber statistics' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_subscriber_statistics import (
        ShowSubscriberStatisticsResultWithNulls,
    )

MetricLabel = Annotated[str, SchemaDoc("Subscriber statistic label.")]
SectionHeading = Annotated[str, SchemaDoc("Section heading for the mean call rate.")]


class ShowSubscriberStatisticsResult(TypedDict):
    """Schema for 'show subscriber statistics' parsed output."""

    metrics: NotRequired[dict[MetricLabel, str]]
    call_rates: NotRequired[dict[SectionHeading, str]]


_SKIP_KEY_RE = re.compile(
    r"^(Feature Name|Direction|Client Name|===========|Switch Id|Lterm session)$",
    re.I,
)


def _is_table_row(key: str, value: str) -> bool:
    return "  " in value and len(value.split()) > 4


def _parse_subscriber_statistics_line(
    line: str, section: str | None, result: ShowSubscriberStatisticsResult
) -> None:
    if ":" not in line:
        return
    key, value = line.split(":", 1)
    key = key.strip()
    value = value.strip()
    if not key or not value:
        return
    if _SKIP_KEY_RE.match(key):
        return
    if _is_table_row(key, value):
        return
    if key == "Mean call rate per minute" and section:
        result.setdefault("call_rates", {})[section] = value
    else:
        result.setdefault("metrics", {})[key] = value


@register(OS.CISCO_IOSXE, "show subscriber statistics")
class ShowSubscriberStatisticsParser(
    BaseParser[
        ShowSubscriberStatisticsResult, "ShowSubscriberStatisticsResultWithNulls"
    ]
):
    """Parser for 'show subscriber statistics' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSubscriberStatisticsResult:
        """Parse 'show subscriber statistics' output."""
        result = ShowSubscriberStatisticsResult()
        section = None
        for line in output.splitlines():
            line = line.strip()
            if not line or set(line) <= {"-", "="}:
                continue
            if line.endswith(":") and line.count(":") == 1:
                section = line[:-1]
                continue
            _parse_subscriber_statistics_line(line, section, result)
        if not result:
            msg = "No subscriber statistics lines parsed"
            raise ValueError(msg)
        return result
