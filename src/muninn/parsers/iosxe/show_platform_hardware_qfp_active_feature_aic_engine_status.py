"""Parse IOS-XE QFP AIC engine status."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines, counter_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_aic_engine_status import (  # noqa: E501
        ShowQfpAicEngineStatusResultWithNulls,
    )


class ShowQfpAicEngineStatusResult(TypedDict):
    """AIC protocol and engine counters."""

    protocol: str
    default_sigs: NotRequired[int]
    reg_tables: NotRequired[int]
    states: NotRequired[int]
    engine_size: NotRequired[int]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature aic (?P<protocol>\S+) "
    "engine status",
    doc_template=(
        "show platform hardware qfp active feature aic <protocol> engine status"
    ),
)
class ShowQfpAicEngineStatusParser(
    BaseParser[ShowQfpAicEngineStatusResult, "ShowQfpAicEngineStatusResultWithNulls"]
):
    """Parse QFP AIC engine status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpAicEngineStatusResult:
        """Read AIC engine status from the CLI output."""
        lines = cli_lines(output)
        heading = re.fullmatch(r"AIC (\S+) engine status", lines[0]) if lines else None
        if not heading:
            raise ValueError(f"Invalid AIC heading: {lines[:1]}")
        protocol = heading[1]
        labels = {
            "Number of default sigs": "default_sigs",
            "Number of reg tables": "reg_tables",
            "Number of states": "states",
            **{
                f"{name} engine size": "engine_size"
                for name in (protocol, protocol.capitalize())
            },
        }
        values = counter_fields(lines[1:], labels)
        return {"protocol": protocol, **values}
