"""Parse IOS-XE BP Crimson statistics."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, labeled_fields
from ._qfp_fields import flag
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_bp_crimson_statistics import (
        ShowBpCrimsonStatisticsResultWithNulls,
    )


class Crimson(TypedDict, total=False):
    """BP initialization, database IDs, and garbage collections."""

    initialized: bool | str
    config_database_initialized: bool | str
    config_db_restorable: bool | str
    config_db_persist: bool | str
    config_lock_mgr_dbid: str
    oper_database_initialized: bool | str
    oper_lock_mgr_dbid: str
    garbage_collections: int


class Svl(TypedDict, total=False):
    """SVL registrations, updates, and notifications."""

    config_notify_mgr_id: str
    config_dyn_tables_registered: int
    config_dyn_reg_failures: int
    config_dyn_tables_deregistered: int
    config_dereg_deferred: int
    config_dereg_failures: int
    config_table_updates: int
    config_applied: int
    config_skipped: int
    oper_notify_mgr_dbid: str
    oper_dyn_tables_registered: int
    oper_dyn_reg_failures: int
    oper_dyn_tables_deregistered: int
    oper_dereg_deferred: int
    oper_dereg_failures: int
    oper_table_updates: int
    dyn_table_failures: int
    dyn_table_dereg_failures: int
    pending_notifications: int
    notifications_highwater: int
    notifications_processed: int
    notification_failures: int


class Requests(TypedDict, total=False):
    """Remote database request counters."""

    total_requests: int
    pending_requests: int
    timed_out_requests: int
    failed_requests: int


class InProgress(TypedDict, total=False):
    """Request type and identifiers."""

    type: str
    db_id: str
    batch_id: str
    op_id: str
    task_pid: int


class RemoteDb(TypedDict, total=False):
    """Requests, DBAL response time, and record release failures."""

    get_requests: Requests
    set_requests: Requests
    in_progress_requests: InProgress
    dbal_response_time_max_ms: int
    record_free_failures_total: int


class ShowBpCrimsonStatisticsResult(TypedDict):
    """Statistics for Crimson, SVL, and the remote database."""

    crimson: Crimson
    svl: Svl
    remote_db: RemoteDb


_CRIMSON = {
    "Initialized": "initialized",
    "Config database init'd": "config_database_initialized",
    "Config DB restorable": "config_db_restorable",
    "Config DB persist": "config_db_persist",
    "Config Lock mgr DBID": "config_lock_mgr_dbid",
    "Oper database init'd": "oper_database_initialized",
    "Oper Lock mgr DBID": "oper_lock_mgr_dbid",
    "Garbage collections": "garbage_collections",
}
_SVL = {
    "Config notify mgr ID": "config_notify_mgr_id",
    "Config dyn tables reg'd": "config_dyn_tables_registered",
    "Config dyn reg failures": "config_dyn_reg_failures",
    "Config dyn tables dereg'd": "config_dyn_tables_deregistered",
    "Config dereg deferred": "config_dereg_deferred",
    "Config dereg failures": "config_dereg_failures",
    "Config table updates": "config_table_updates",
    "Config applied": "config_applied",
    "Config skipped": "config_skipped",
    "Oper notify mgr DBID": "oper_notify_mgr_dbid",
    "Oper dyn tables reg'd": "oper_dyn_tables_registered",
    "Oper dyn reg failures": "oper_dyn_reg_failures",
    "Oper dyn tables dereg'd": "oper_dyn_tables_deregistered",
    "Oper dereg's deferred": "oper_dereg_deferred",
    "Oper dereg failures": "oper_dereg_failures",
    "Oper table updates": "oper_table_updates",
    "Dyn table failures": "dyn_table_failures",
    "Dyn table dereg failures": "dyn_table_dereg_failures",
    "Pending notifications": "pending_notifications",
    "Notifications highwater": "notifications_highwater",
    "Notifications processed": "notifications_processed",
    "Notification failures": "notification_failures",
}
_REQUESTS = {
    "Total Requests": "total_requests",
    "Pending Requests": "pending_requests",
    "Timed Out Requests": "timed_out_requests",
    "Failed Requests": "failed_requests",
}
_PROGRESS = {
    "Type": "type",
    "DB ID": "db_id",
    "Batch ID": "batch_id",
    "OP ID": "op_id",
    "Task PID": "task_pid",
}


def _section(lines: Lines, title: str) -> list[str]:
    lines.expect(title)
    lines.expect("-+")
    body = []
    while lines.rows and not lines.next_line.startswith("BP "):
        body.append(lines.rows.popleft())
    if not body:
        raise ValueError(f"Missing statistics under {title}")
    return body


def _remote(rows: list[str]) -> RemoteDb:
    result: dict[str, object] = {}
    headings = (
        r"(GET Requests|SET Requests|In Progress Requests|"
        r"DBAL Response Time|Record Free Failures):"
    )
    for header, body in blocks(rows, headings):
        name = header[1].lower().replace(" ", "_")
        if name == "in_progress_requests":
            entry = labeled_fields(body, _PROGRESS, {"task_pid"})
        elif name in ("get_requests", "set_requests"):
            entry = labeled_fields(body, _REQUESTS, set(_REQUESTS.values()))
        else:
            if name == "dbal_response_time":
                label, name = "MAX (ms)", "dbal_response_time_max_ms"
            else:
                label, name = "Total failures", "record_free_failures_total"
            entry = labeled_fields(body, {label: name}, {name})
            if name in entry:
                add(result, name, entry[name], header[0])
            continue
        add(result, name, entry, header[0])
    return cast(RemoteDb, result)


@register(OS.CISCO_IOSXE, "show platform software bp crimson statistics")
class ShowBpCrimsonStatisticsParser(
    BaseParser[ShowBpCrimsonStatisticsResult, "ShowBpCrimsonStatisticsResultWithNulls"]
):
    """Parse BP Crimson statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowBpCrimsonStatisticsResult:
        """Read BP Crimson statistics."""
        lines = Lines.from_rows(cli_lines(output))
        fields = labeled_fields(
            _section(lines, "BP Crimson Statistics"), _CRIMSON, {"garbage_collections"}
        )
        for name, value in fields.items():
            if isinstance(value, str) and not name.endswith("dbid"):
                fields[name] = flag(value)
        svl = labeled_fields(
            _section(lines, "BP SVL Crimson Statistics"),
            _SVL,
            set(_SVL.values()) - {"config_notify_mgr_id", "oper_notify_mgr_dbid"},
        )
        remote = _remote(_section(lines, "BP Remote DB Statistics"))
        lines.finish()
        return ShowBpCrimsonStatisticsResult(
            crimson=cast(Crimson, fields), svl=cast(Svl, svl), remote_db=remote
        )
