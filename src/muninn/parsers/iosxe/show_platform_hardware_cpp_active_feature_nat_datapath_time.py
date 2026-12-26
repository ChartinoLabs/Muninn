"""Parse IOS-XE CPP NAT datapath timers."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    cli_lines,
    counter_value,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_cpp_active_feature_nat_datapath_time import (  # noqa: E501
        ShowPlatformHardwareCppActiveFeatureNatDatapathTimeResultWithNulls,
    )

TimeoutName = Annotated[str, SchemaDoc("Timeout category as printed by the CLI.")]


class ShowPlatformHardwareCppActiveFeatureNatDatapathTimeResult(TypedDict):
    """Timeouts and datapath timer counters."""

    timeouts: dict[TimeoutName, int]
    sage_bck: NotRequired[int]
    bage_bck: NotRequired[int]
    sysup: NotRequired[int]
    dtl_pend: NotRequired[int]


@register(OS.CISCO_IOSXE, "show platform hardware cpp active feature nat datapath time")
class ShowPlatformHardwareCppActiveFeatureNatDatapathTimeParser(
    BaseParser[
        ShowPlatformHardwareCppActiveFeatureNatDatapathTimeResult,
        "ShowPlatformHardwareCppActiveFeatureNatDatapathTimeResultWithNulls",
    ]
):
    """Parse CPP NAT datapath timers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareCppActiveFeatureNatDatapathTimeResult:
        """Read CPP NAT datapath timers."""
        lines = cli_lines(output)
        if not lines or not lines[0].startswith("Timeouts: "):
            raise ValueError(f"Expected NAT timeouts: {lines[:1]}")
        result = ShowPlatformHardwareCppActiveFeatureNatDatapathTimeResult(timeouts={})
        for item in lines[0].removeprefix("Timeouts: ").split(";"):
            if not (match := re.fullmatch(rf"(.+?)\s+({NUMBER})", item.strip())):
                raise ValueError(f"Invalid timeout: {lines[0]}")
            if (value := counter_value(match[2], item)) is not None:
                add(result["timeouts"], match[1], value, item)
        for line in lines[1:]:
            parts = re.findall(CELL, line)
            if len(parts) % 2:
                raise ValueError(f"Incomplete timers: {line}")
            for key, raw in zip(parts[::2], parts[1::2], strict=True):
                if key not in {"sage_bck", "bage_bck", "sysup", "dtl_pend"}:
                    raise ValueError(f"Unknown timer: {line}")
                if (count := counter_value(raw, line)) is not None:
                    add(cast(dict[str, int], result), key, count, line)
        return result
