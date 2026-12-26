"""Parse IOS-XR show rcmd server."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, fields
from ._igp_lines import NUMBER, Lines, numbers
from ._rcmd import Priority

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_server import ResultWithNulls


Protocol = Annotated[str, SchemaDoc("Routing protocol name.")]


class Configuration(TypedDict, total=False):
    """Threshold and disabled state for one priority."""

    threshold: int
    disabled: str


class Result(TypedDict, total=False):
    """Server status, archival settings, and protocol priorities."""

    hostname: str
    status: str
    max_events_stored: int
    event_buffer_size: int
    monitoring_interval_minutes: int
    next_processing_due_seconds: int
    last_processing_started: str
    duration_ms: int
    last_processing_status: str
    processing_count: int
    spf_processed_count: int
    rp_nodes: int
    lc_nodes: int
    diag_mode_nodes: int
    disabled_nodes: int
    inactive_nodes: int
    reports_path: str
    diagnostics_path: str
    archival_count: int
    last_archival_status: str
    last_archival_error: str
    last_archival_error_time: str
    protocols: dict[Protocol, dict[Priority, Configuration]]


_SERVER = (
    r"HostName\s*:\s*(?P<hostname>.+)",
    r"Status\s*:\s*(?P<status>.+)",
    r"Max Events Stored\s*:\s*(?P<n_max_events_stored>\S+)\s+Event "
    r"Buffer Size\s*:\s*(?P<n_event_buffer_size>\S+)",
    r"Monitoring Interval\(mins\):\s*(?P<n_monitoring_interval_minutes>\S+)\s+"
    r"Next Processing due\(secs\):\s*(?P<n_next_processing_due_seconds>\S+)",
    r"Last Processing Started\s*:\s*(?P<last_processing_started>.+)",
    r"Duration\(ms\)\s*:\s*(?P<n_duration_ms>\S+)\s+Last Processing "
    r"Status\s*:\s*(?P<last_processing_status>.+)",
    r"Processing count\s*:\s*(?P<n_processing_count>\S+)\s+SPF "
    r"Processed count\s*:\s*(?P<n_spf_processed_count>\S+)",
    r"No\. of RP Nodes\s*:\s*(?P<n_rp_nodes>\S+)\s+No\. of LC "
    r"Nodes\s*:\s*(?P<n_lc_nodes>\S+)",
    r"Diag Mode Nodes\s*:\s*(?P<n_diag_mode_nodes>\S+)\s+Disabled "
    r"Nodes\s*:\s*(?P<n_disabled_nodes>\S+)",
    r"InActive Nodes\s*:\s*(?P<n_inactive_nodes>\S+)",
    r"Archival Path",
    r"Reports\s*:\s*(?:Not-Configured|(?P<reports_path>.+))",
    r"Diagnostics\s*:\s*(?:Not-Configured|(?P<diagnostics_path>.+))",
    r"Archival count\s*:\s*(?P<n_archival_count>\S+)\s+Last Archival "
    r"Status\s*:\s*'(?P<last_archival_status>.+)'",
    r"Last Archival Error\s*:\s*'(?P<last_archival_error>.+)'",
    r"Last Archival Error Time\s*:\s*'(?:\*|(?P<last_archival_error_time>.+))'",
)


@register(OS.CISCO_IOSXR, "show rcmd server")
class ShowRcmdServerParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd server."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        lines.require(r"Routing Convergence Monitoring & Diagnostics \(RCMD\)")
        result = Result()
        while lines.line and not lines.take(r"Protocol Configuration\s*:"):
            line = lines.require(".+")[0]
            if not fields(result, line, _SERVER):
                raise ValueError(line)
        while lines.line:
            protocol = lines.require(r"(\S+):\s+Priority\s+Threshold\s+Disabled")
            protocols = result.setdefault("protocols", {})
            check_new(protocols, protocol[1], protocol[0])
            priorities = protocols[protocol[1]] = {}
            while row := lines.take(rf"(\S+)\s+{NUMBER}\s+(\S+)"):
                check_new(priorities, row[1], row[0])
                config = priorities[row[1]] = Configuration(**numbers(threshold=row[2]))
                if populated(row[3]):
                    config["disabled"] = row[3]
            if not priorities:
                raise ValueError(lines.line or protocol[0])
        if not result:
            raise ValueError("Missing RCMD server status")
        return result
