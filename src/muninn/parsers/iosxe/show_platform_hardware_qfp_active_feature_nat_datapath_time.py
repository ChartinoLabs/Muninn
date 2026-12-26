"""Parse IOS-XE QFP NAT timeouts and aging counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._nat64 import NUMBER, match_row, missing, numbers
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_nat_datapath_time import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureNatDatapathTimeResultWithNulls,
    )


TimeoutName = Annotated[str, SchemaDoc("Timeout label, including multiword names.")]


class ShowPlatformHardwareQfpActiveFeatureNatDatapathTimeResult(TypedDict):
    """Timeouts and aging counters in the units printed by QFP."""

    timeouts: NotRequired[dict[TimeoutName, int | str]]
    sage_bck: NotRequired[int]
    bage_bck: NotRequired[int]
    sysup: NotRequired[int]
    dtl_pend: NotRequired[int]
    sage: NotRequired[int]
    sage_last: NotRequired[int]
    sage_restarted: NotRequired[int]
    sage_proc: NotRequired[int]
    sage_not_proc: NotRequired[int]
    health_age: NotRequired[int]


_AGING = (
    re.compile(
        rf"sage_bck (?P<sage_bck>{NUMBER}) "
        rf"bage_bck (?P<bage_bck>{NUMBER}) sysup (?P<sysup>{NUMBER})"
    ),
    re.compile(
        rf"dtl_pend (?P<dtl_pend>{NUMBER}) sage (?P<sage>{NUMBER}) "
        rf"sage_last (?P<sage_last>{NUMBER}) "
        rf"sage_restarted: (?P<sage_restarted>{NUMBER})"
    ),
    re.compile(
        rf"sage_proc: (?P<sage_proc>{NUMBER}) "
        rf"sage_not_proc: (?P<sage_not_proc>{NUMBER}) "
        rf"health_age: (?P<health_age>{NUMBER})"
    ),
)
_TIMEOUT = re.compile(rf"(.+?)\s+({NUMBER}|(?i:never))")


def _timeouts(line: str) -> dict[str, int | str]:
    timeouts: dict[str, int | str] = {}
    for item in line.removeprefix("Timeouts:").split(";"):
        name, value = match_row(_TIMEOUT, item.strip()).groups()
        if not missing(value):
            add(timeouts, name, int(value) if value.isdecimal() else value, line)
    return timeouts


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature nat datapath time")
class ShowPlatformHardwareQfpActiveFeatureNatDatapathTimeParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureNatDatapathTimeResult,
        "ShowPlatformHardwareQfpActiveFeatureNatDatapathTimeResultWithNulls",
    ]
):
    """Parse QFP NAT timeouts and aging counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureNatDatapathTimeResult:
        """Preserve the names and case of the timeout labels."""
        result: dict = {}
        for line in cli_lines(output):
            if line.startswith("Timeouts:"):
                add(result, "timeouts", _timeouts(line), line)
                continue
            for pattern in _AGING:
                if match := pattern.fullmatch(" ".join(line.split())):
                    for key, count in numbers(**match.groupdict()).items():
                        add(result, key, count, line)
                    break
            else:
                raise ValueError(f"Invalid NAT aging row: {line}")
        if not result:
            raise ValueError("No NAT timeout information")
        return cast(ShowPlatformHardwareQfpActiveFeatureNatDatapathTimeResult, result)
