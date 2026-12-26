"""Parse IOS-XE show sdwan appqoe rm-statistics output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._appqoe import counters
from ._fields import add, blocks
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_rm_statistics import (
        ShowSdwanAppqoeRmStatisticsResultWithNulls,
    )


class SessionCounters(TypedDict):
    """Sessions allocated and freed by a client."""

    tcp_session_alloc: NotRequired[int]
    tcp_session_free: NotRequired[int]
    ssl_session_alloc: NotRequired[int]
    ssl_session_free: NotRequired[int]
    dre_session_alloc: NotRequired[int]
    dre_session_free: NotRequired[int]
    http_session_alloc: NotRequired[int]
    http_session_free: NotRequired[int]


ClientName = Annotated[str, SchemaDoc("Resource manager client name.")]


class ShowSdwanAppqoeRmStatisticsResult(TypedDict):
    """Health transitions, reservation failures, and client sessions."""

    times_sessions_health_changed_yellow: NotRequired[int]
    times_sessions_health_changed_green: NotRequired[int]
    times_service_mem_health_changed_yellow: NotRequired[int]
    times_service_mem_health_changed_green: NotRequired[int]
    overall_health_changed_yellow: NotRequired[int]
    overall_health_changed_green: NotRequired[int]
    dre_reserve_failures_due_to_health_status: NotRequired[int]
    clients: NotRequired[dict[ClientName, SessionCounters]]


@register(OS.CISCO_IOSXE, "show sdwan appqoe rm-statistics")
class ShowSdwanAppqoeRmStatisticsParser(
    BaseParser[
        ShowSdwanAppqoeRmStatisticsResult, "ShowSdwanAppqoeRmStatisticsResultWithNulls"
    ]
):
    """Parse show sdwan appqoe rm-statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeRmStatisticsResult:
        """Read show sdwan appqoe rm-statistics output."""
        lines = Lines(output, cls.command)
        health = []
        while lines.rows and not lines.next_line.startswith("Client:"):
            health.append(lines.rows.popleft())
        result = (
            cast(
                ShowSdwanAppqoeRmStatisticsResult,
                counters(health, ShowSdwanAppqoeRmStatisticsResult),
            )
            if health
            else ShowSdwanAppqoeRmStatisticsResult()
        )
        for row, body in blocks(list(lines.rows), r"Client:\s*(\S+)"):
            sessions = cast(SessionCounters, counters(body, SessionCounters))
            add(result.setdefault("clients", {}), row[1], sessions, row[0])
        return result
