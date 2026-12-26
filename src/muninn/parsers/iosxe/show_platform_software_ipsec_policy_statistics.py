"""Parse IOS-XE IPsec policy statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, is_placeholder, sparse_row
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_ipsec_policy_statistics import (
        ShowPlatformSoftwareIpsecPolicyStatisticsResultWithNulls,
    )

Command = Annotated[str, SchemaDoc("PAL command name.")]
Notification = Annotated[str, SchemaDoc("PAL notification name.")]
Database = Annotated[str, SchemaDoc("PAL database name.")]


class CommandCounts(TypedDict, total=False):
    """Command requests and outcomes."""

    request: int
    reply_ok: int
    reply_err: int
    abort: int


class NotificationCounts(TypedDict, total=False):
    """Notification processing counters."""

    receive: int
    complete: int
    proc_err: int
    ignore: int


class DatabaseCounts(TypedDict, total=False):
    """Changes to one PAL database."""

    ent_add: int
    ent_del: int
    abort: int


class ShowPlatformSoftwareIpsecPolicyStatisticsResult(TypedDict):
    """PAL commands, notifications, and databases."""

    pal_commands: dict[Command, CommandCounts]
    unlabeled_command: NotRequired[CommandCounts]
    pal_notifications: NotRequired[dict[Notification, NotificationCounts]]
    databases: NotRequired[dict[Database, DatabaseCounts]]


_COMMAND = r"PAL CMD\s+REQUEST\s+REPLY OK\s+REPLY ERR\s+ABORT"
_NOTIFY = r"PAL NOTIFY\s+RECEIVE\s+COMPLETE\s+PROC ERR\s+IGNORE"
_DATABASE = r"DB NAME\s+ENT ADD\s+ENT DEL\s+ABORT"
_FOUR = r"\s+".join([NUMBER] * 4)
_THREE = r"\s+".join([NUMBER] * 3)


def _row(lines: Lines, pattern: str, gaps: tuple[int, ...]) -> re.Match[str] | None:
    """Preserve blank counters in the right-aligned PAL tables."""
    line = lines.next_line
    if len(lines.rows) > 1 and len(line.strip()) >= gaps[0] and " " not in line.strip():
        wrapped = re.fullmatch(pattern, line.strip() + " " + lines.rows[1].strip())
        if wrapped:
            lines.rows.popleft()
            lines.rows.popleft()
            return wrapped
    row = re.fullmatch(pattern, line.strip())
    if not row and line:
        # A command may have neither a printed name nor all four counters.
        if not line[: gaps[0]].strip():
            line = "-" + line[1:]
        row = re.fullmatch(pattern, sparse_row(line, gaps).strip())
    if row:
        lines.rows.popleft()
    return row


def _counts(row: re.Match[str], *fields: str) -> dict[str, int]:
    return {
        key: int(value)
        for key, value in zip(fields, row.groups()[1:], strict=True)
        if value is not None
    }


def _commands(lines: Lines) -> ShowPlatformSoftwareIpsecPolicyStatisticsResult:
    lines.expect(r"\s*" + _COMMAND)
    result = ShowPlatformSoftwareIpsecPolicyStatisticsResult(pal_commands={})
    while row := _row(lines, rf"(?:(\S+)\s+)?{_FOUR}", (25, 36, 47, 58)):
        counts = cast(
            CommandCounts, _counts(row, "request", "reply_ok", "reply_err", "abort")
        )
        if row[1] and not is_placeholder(row[1]):
            add(result["pal_commands"], row[1], counts, row[0])
        elif "unlabeled_command" in result:
            raise ValueError(f"Duplicate unlabeled PAL command: {row[0]}")
        else:
            result["unlabeled_command"] = counts
    if not result["pal_commands"]:
        raise ValueError(f"Missing PAL commands before: {lines.next_line}")
    return result


@register(OS.CISCO_IOSXE, "show platform software ipsec policy statistics")
class ShowPlatformSoftwareIpsecPolicyStatisticsParser(
    BaseParser[
        ShowPlatformSoftwareIpsecPolicyStatisticsResult,
        "ShowPlatformSoftwareIpsecPolicyStatisticsResultWithNulls",
    ]
):
    """Parse IPsec policy statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareIpsecPolicyStatisticsResult:
        """Read each table with its own column names."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        result = _commands(lines)
        if lines.take(r"\s*" + _NOTIFY):
            while row := _row(lines, rf"(\S+)\s+{_FOUR}", (25, 36, 47, 58)):
                if is_placeholder(row[1]):
                    raise ValueError(f"Missing PAL notification name: {row[0]}")
                counts = cast(
                    NotificationCounts,
                    _counts(row, "receive", "complete", "proc_err", "ignore"),
                )
                add(result.setdefault("pal_notifications", {}), row[1], counts, row[0])
        if lines.take("IPSec PAL database summary:"):
            lines.expect(r"\s*" + _DATABASE)
            while row := _row(lines, rf"(\S+)\s+{_THREE}", (30, 41, 52)):
                if is_placeholder(row[1]):
                    raise ValueError(f"Missing PAL database name: {row[0]}")
                changes = cast(
                    DatabaseCounts, _counts(row, "ent_add", "ent_del", "abort")
                )
                add(result.setdefault("databases", {}), row[1], changes, row[0])
        lines.finish()
        return result
