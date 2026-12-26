"""Parse IOS-XE QFP AIC signature table summaries."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines, counter_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_aic_engine_all import (  # noqa: E501
        ShowQfpAicEngineAllResultWithNulls,
    )


class ShowQfpAicEngineAllResult(TypedDict):
    """AIC protocol and downloaded regex tables."""

    protocol: str
    regex_tables_downloaded: NotRequired[int]
    total_size_of_engine_regex_tables: NotRequired[int]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature aic (?P<protocol>\S+) "
    "engine all",
    doc_template="show platform hardware qfp active feature aic <protocol> engine all",
)
class ShowQfpAicEngineAllParser(
    BaseParser[ShowQfpAicEngineAllResult, "ShowQfpAicEngineAllResultWithNulls"]
):
    """Parse QFP AIC signature table summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpAicEngineAllResult:
        """Read AIC signature table summaries from the CLI output."""
        lines = cli_lines(output)
        heading = (
            re.fullmatch(r"AIC (\S+) sig table summary", lines[0]) if lines else None
        )
        if not heading:
            raise ValueError(f"Invalid AIC heading: {lines[:1]}")
        protocol = heading[1]
        labels = {
            "Number of regex tables downloaded": "regex_tables_downloaded",
            "Total size of engine regex tables": "total_size_of_engine_regex_tables",
        }
        values = counter_fields(lines[1:], labels)
        return {"protocol": protocol, **values}
