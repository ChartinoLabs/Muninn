"""Parse IOS-XE show lisp redundancy output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    named_blocks,
    read_fields,
)
from muninn.registry import register
from muninn.tags import ParserTag

from ._lisp_reports import NAME, values
from ._lisp_statistics import counts
from ._lisp_tables import RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_redundancy import (
        ShowLispRedundancyResultWithNulls,
    )


class Requests(TypedDict, total=False):
    """Current and maximum checkpoint requests."""

    current: int
    maximum: int


class Statistics(TypedDict, total=False):
    """Bulk synchronization and checkpoint statistics."""

    bulk_syncs_started: int
    last_bulk_sync_started: str
    last_bulk_sync_finished: str
    last_synchronization_lost: str
    queued_checkpoint_requests: Requests
    unacknowledged_checkpoint_requests: Requests


class Redundancy(TypedDict, total=False):
    """RP and peer status for one LISP router."""

    rp: str
    sso: str
    checkpoint_connection: str
    peer_redundancy_state: str
    statistics: Statistics


class ShowLispRedundancyResult(TypedDict):
    """Redundancy by LISP router ID."""

    routers: dict[RouterId, Redundancy]


_STATUS = re.compile(
    r"(?P<rp>\S+) RP|SSO (?P<sso>.+)"
    r"|Checkpoint connection (?P<checkpoint_connection>.+)"
    r"|Peer redundancy state:\s*(?P<peer_redundancy_state>.+)"
)
_LABELS = {
    "Number of Bulk Syncs started": "bulk_syncs_started",
    "Last Bulk Sync started": "last_bulk_sync_started",
    "Last Bulk Sync finished": "last_bulk_sync_finished",
    "Last time synchronization was lost": "last_synchronization_lost",
}


def _statistics(rows: list[str]) -> Statistics:
    fields: dict[str, object] = {}
    for line in rows:
        if match := re.fullmatch(
            r"(Queued|Unacknowledged)/max checkpoint requests:\s*(.+)", line
        ):
            pair = counts(line, match[2], "current", "maximum")
            add(fields, match[1].lower() + "_checkpoint_requests", pair, line)
        else:
            for key, value in read_fields(
                [line], _LABELS, {"bulk_syncs_started"}, strict=True
            ).items():
                add(fields, key, value, line)
    return cast(Statistics, fields)


def _router(rows: list[str]) -> Redundancy:
    fields: dict[str, object] = {}
    for index, line in enumerate(rows):
        if line == "Statistic:":
            add(fields, "statistics", _statistics(rows[index + 1 :]), line)
            break
        match = _STATUS.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid LISP redundancy status: {line}")
        for key, value in values(match).items():
            add(fields, key, value, line)
    if not fields:
        raise ValueError("Missing redundancy status")
    return cast(Redundancy, fields)


@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+|all) redundancy",
    doc_template="show lisp <lisp-id> redundancy",
)
@register(OS.CISCO_IOSXE, "show lisp redundancy")
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table (?P<locator_table>{NAME}) redundancy",
    doc_template="show lisp locator-table <locator-table> redundancy",
)
class ShowLispRedundancyParser(
    BaseParser[ShowLispRedundancyResult, "ShowLispRedundancyResultWithNulls"]
):
    """Parse show lisp redundancy output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispRedundancyResult:
        """Parse each router independently."""
        routers = named_blocks(
            cli_lines(output), re.compile(r"Redundancy for LISP (\d+)")
        )
        return {"routers": {key: _router(rows) for key, rows in routers.items()}}
