"""Parse IOS-XE QFP SunRPC ALG statistics."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._qfp_alg import Counter, Resource, alg_lines, group, memory
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_alg_statistics_sunrpc import (  # noqa: E501
        QfpAlgStatisticsSunrpcResultWithNulls,
    )


class GlobalInfo(TypedDict):
    """Inspection and procedure counters."""

    total_pkts_passed_inspection: NotRequired[int]
    packet_types: NotRequired[dict[Counter, int]]
    procedures: NotRequired[dict[Counter, int]]
    counters: NotRequired[dict[Counter, int]]


class DropCounters(TypedDict, total=False):
    """Drops by reason."""

    total_dropped: int
    fatal_error: dict[Counter, int]
    info: dict[Counter, int]
    packets_subject_to_policy_inspection: dict[Counter, int]


class QfpAlgStatisticsSunrpcResult(TypedDict):
    """SunRPC global, drop, and memory counters."""

    global_info: GlobalInfo
    drop_counters: NotRequired[DropCounters]
    memory_management: NotRequired[dict[Resource, dict[Counter, int]]]
    counters_cleared: NotRequired[bool]


_CLEARED = r"SunRPC ALG counters cleared after display\."
_GLOBAL_LABEL = r"RPCBIND \(V3/V4\)|Duplicate XID|VFRed packets"


def _global(lines: Lines) -> GlobalInfo:
    lines.expect("Global info:")
    info = GlobalInfo()
    if (total := lines.number(r"Total pkts passed inspection:\s*(.+)")) is not None:
        info["total_pkts_passed_inspection"] = total
    # The Procedures row can be absent between packet types and global counters.
    types = lines.counts(
        r"((?!Total pkts passed inspection:|Procedures\s+-"
        rf"|(?:{_GLOBAL_LABEL}):)[^:]+):\s*"
    )
    if types:
        info["packet_types"] = types
    if row := lines.take(r"Procedures\s+-\s+(.+)"):
        info["procedures"] = group(row[0], row[1])
    if counts := lines.counts(rf"({_GLOBAL_LABEL}):\s*"):
        info["counters"] = counts
    if not info:
        raise ValueError(f"Missing SunRPC global counters: {lines.next_line}")
    return info


def _drops(lines: Lines) -> DropCounters:
    drops = DropCounters()
    if (total := lines.number(r"Total dropped:\s*(.+)")) is not None:
        drops["total_dropped"] = total
    if lines.take("Fatal error:"):
        drops["fatal_error"] = lines.counts(r"([^:]+):\s*")
    if lines.take("Info:"):
        drops["info"] = lines.counts(r"([^:]+):\s*")
    if lines.take("Packets subject to policy inspection:"):
        drops["packets_subject_to_policy_inspection"] = lines.counts(r"([^:]+):\s*")
    return drops


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature "
    r"alg statistics sunrpc (?P<clear>clear)",
    doc_template="show platform hardware qfp active feature "
    "alg statistics sunrpc <clear>",
)
@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature alg statistics sunrpc"
)
class QfpAlgStatisticsSunrpcParser(
    BaseParser[QfpAlgStatisticsSunrpcResult, "QfpAlgStatisticsSunrpcResultWithNulls"]
):
    """Parse SunRPC ALG statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> QfpAlgStatisticsSunrpcResult:
        """Read SunRPC ALG statistics from CLI output."""
        lines = alg_lines(output, "sunrpc")
        result = QfpAlgStatisticsSunrpcResult(global_info=_global(lines))
        if lines.take("Drop counters:"):
            result["drop_counters"] = _drops(lines)
        # The CLI can confirm the clear both before and after memory management.
        if lines.take(_CLEARED):
            result["counters_cleared"] = True
        if lines.take("Memory management:"):
            result["memory_management"] = memory(lines)
            if lines.take(_CLEARED):
                result["counters_cleared"] = True
        lines.finish()
        return result
