"""Parser for 'show l2vpn api-statistics all' on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_api_statistics_all import (
        ShowL2vpnApiStatisticsAllResultWithNulls,
    )

Subsystem = Annotated[str, SchemaDoc("Subsystem name.")]
ApiName = Annotated[str, SchemaDoc("API or handler name.")]
CallMode = Annotated[str, SchemaDoc("API call mode, either `sync` or `async`.")]


class ApiCallSummary(TypedDict):
    """Successful and failed calls to one API in one mode."""

    ok: int
    fail: int
    avg_time_ok_ms: NotRequired[float]
    avg_time_fail_ms: NotRequired[float]


class ShowL2vpnApiStatisticsAllResult(TypedDict):
    """Schema for 'show l2vpn api-statistics all' parsed output.

    Calls are keyed by subsystem, API name and mode ("sync" or "async").
    """

    subsystems: dict[Subsystem, dict[ApiName, dict[CallMode, ApiCallSummary]]]


# "SysDB API stats"
_SUBSYSTEM_RE = re.compile(r"^(?P<subsystem>\S+) API stats$")

# "sysdb_find                      0/5          -/1.2        0/0          -/-"
_TIME = r"[\d.]+|-"
_API_RE = re.compile(
    r"^(?P<api>\S.*?)"
    r"\s+(?P<sync_ok>\d+)/(?P<sync_fail>\d+)"
    rf"\s+(?P<sync_time_ok>{_TIME})/(?P<sync_time_fail>{_TIME})"
    r"\s+(?P<async_ok>\d+)/(?P<async_fail>\d+)"
    rf"\s+(?P<async_time_ok>{_TIME})/(?P<async_time_fail>{_TIME})$"
)


def _call_summary(match: re.Match[str], mode: str) -> ApiCallSummary:
    """Build the call summary for *mode* from an API line."""
    summary: ApiCallSummary = {
        "ok": int(match[f"{mode}_ok"]),
        "fail": int(match[f"{mode}_fail"]),
    }
    if (time_ok := match[f"{mode}_time_ok"]) != "-":
        summary["avg_time_ok_ms"] = float(time_ok)
    if (time_fail := match[f"{mode}_time_fail"]) != "-":
        summary["avg_time_fail_ms"] = float(time_fail)
    return summary


@register(OS.CISCO_IOSXR, "show l2vpn api-statistics all")
class ShowL2vpnApiStatisticsAllParser(
    BaseParser[
        ShowL2vpnApiStatisticsAllResult, "ShowL2vpnApiStatisticsAllResultWithNulls"
    ]
):
    """Parser for 'show l2vpn api-statistics all' on Cisco IOS-XR.

    Example output:
        SysDB API stats
                                  |     Sync  (OK/Fail)     |     Async (OK/Fail)
        API or handler            |    Calls    | Time (ms) |    Calls    | Time (ms)
        --------------------------|-------------|-----------|-------------|-----------
        sysdb_find                      0/5          -/1.2        0/0          -/-
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnApiStatisticsAllResult:
        """Parse 'show l2vpn api-statistics all' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Call counts and average times by subsystem, API and mode.

        Raises:
            ValueError: If no API statistics are found in the output.
        """
        subsystems: dict[str, dict[str, dict[str, ApiCallSummary]]] = {}
        apis: dict[str, dict[str, ApiCallSummary]] | None = None
        for line in map(str.strip, output.splitlines()):
            if header := _SUBSYSTEM_RE.match(line):
                apis = subsystems.setdefault(header["subsystem"], {})
            elif apis is not None and (match := _API_RE.match(line)):
                apis[match["api"]] = {
                    mode: _call_summary(match, mode) for mode in ("sync", "async")
                }
        if not any(subsystems.values()):
            msg = "No L2VPN API statistics found in output"
            raise ValueError(msg)
        return {"subsystems": subsystems}
