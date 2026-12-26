"""Parse IOS-XE QFP IPsec policy and association counts."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import add, cli_lines, counter_value, is_placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_ipsec_spd_all import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureIpsecSpdAllResultWithNulls,
    )


Direction = Annotated[str, SchemaDoc("Direction of the active SAs.")]


class CpuLoad(TypedDict):
    """CPU percentages from the load header."""

    five_seconds_percent: NotRequired[int]
    five_seconds_interrupt_percent: NotRequired[int]
    one_minute_percent: NotRequired[int]
    five_minutes_percent: NotRequired[int]


class SaCounts(TypedDict):
    """Active and pending security associations."""

    active: NotRequired[int]
    pending: NotRequired[int]


class ShowPlatformHardwareQfpActiveFeatureIpsecSpdAllResult(TypedDict):
    """Current counts and directional SA details."""

    load: NotRequired[CpuLoad]
    time: NotRequired[str]
    contexts: NotRequired[int]
    spds: NotRequired[int]
    sps: NotRequired[int]
    sas: NotRequired[int]
    active_sas: NotRequired[dict[Direction, SaCounts]]


_PERCENT = rf"(?:\d+%|{PLACEHOLDER}%?)"
_LOAD = re.compile(
    rf"Load for five secs:\s*(?P<five_seconds_percent>{_PERCENT})/"
    rf"(?P<five_seconds_interrupt_percent>{_PERCENT});\s*"
    rf"one minute:\s*(?P<one_minute_percent>{_PERCENT});\s*"
    rf"five minutes:\s*(?P<five_minutes_percent>{_PERCENT})"
)
_CURRENT = re.compile(r"Current number (CONTEXTs|SPDs|SPs|SAs):\s*(.+)")
_ACTIVE = re.compile(rf"Active\s+(\S+)\s+SAs:\s*({NUMBER})\s+\(pending:\s*({NUMBER})\)")


def _active(row: re.Match[str]) -> SaCounts:
    counts = SaCounts()
    if (active := counter_value(row[2], row[0])) is not None:
        counts["active"] = active
    if (pending := counter_value(row[3], row[0])) is not None:
        counts["pending"] = pending
    return counts


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature ipsec spd all")
class ShowPlatformHardwareQfpActiveFeatureIpsecSpdAllParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureIpsecSpdAllResult,
        "ShowPlatformHardwareQfpActiveFeatureIpsecSpdAllResultWithNulls",
    ]
):
    """Parse QFP IPsec policy and association counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureIpsecSpdAllResult:
        """Read the summary, including the optional CPU and clock banner."""
        result: dict = {}
        for line in cli_lines(output):
            if load := _LOAD.fullmatch(line):
                percentages = {
                    key: count
                    for key, value in load.groupdict().items()
                    if (count := counter_value(value.removesuffix("%"), line))
                    is not None
                }
                if percentages:
                    add(result, "load", percentages, line)
            elif clock := re.fullmatch(r"No time source,\s+(.+)", line):
                if not is_placeholder(clock[1]):
                    add(result, "time", clock[1], line)
            elif current := _CURRENT.fullmatch(line):
                if (count := counter_value(current[2], line)) is not None:
                    add(result, current[1].lower(), count, line)
            elif row := _ACTIVE.fullmatch(line):
                add(result.setdefault("active_sas", {}), row[1], _active(row), line)
            else:
                raise ValueError(f"Invalid IPsec SPD row: {line}")
        if not result.keys() - {"load", "time"}:
            raise ValueError("Missing IPsec SPD counters")
        return cast(ShowPlatformHardwareQfpActiveFeatureIpsecSpdAllResult, result)
