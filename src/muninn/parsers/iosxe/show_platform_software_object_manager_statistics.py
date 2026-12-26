"""Parse IOS-XE object manager statistics."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add, cli_lines, counter_fields, labeled_fields
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_object_manager_statistics import (
        ShowObjectManagerStatisticsResultWithNulls,
    )


class Pending(TypedDict, total=False):
    """Pending operations in a queue."""

    pending_issue: int
    pending_acknowledgement: int


class ShowObjectManagerStatisticsResult(TypedDict, total=False):
    """Queue and object counters."""

    object_update: Pending
    batch_begin: Pending
    batch_end: Pending
    command: Pending
    total_objects: int
    stale_objects: int
    resolve_objects: int
    childless_delete_objects: int
    backplane_objects: int
    error_objects: int
    number_of_bundles: int
    paused_types: int


_QUEUES = {
    "Object update": "object_update",
    "Batch begin": "batch_begin",
    "Batch end": "batch_end",
    "Command": "command",
}
_PENDING = {
    "Pending-issue": "pending_issue",
    "Pending-acknowledgement": "pending_acknowledgement",
}
_COUNTERS = {
    label: label.lower().replace("-", "_").replace(" ", "_")
    for label in (
        "Total-objects",
        "Stale-objects",
        "Resolve-objects",
        "Childless-delete-objects",
        "Backplane-objects",
        "Error-objects",
        "Number of bundles",
        "Paused-types",
    )
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software object-manager (?P<processor>\S+) "
    r"statistics",
    doc_template="show platform software object-manager <processor> statistics",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software object-manager switch (?P<state>\S+) "
    r"(?P<processor>\S+) statistics",
    doc_template=(
        "show platform software object-manager switch <state> <processor> statistics"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software object-manager switch (?P<state>\S+) "
    r"(?P<processor>\S+) active statistics",
    doc_template=(
        "show platform software object-manager switch <state> <processor> "
        "active statistics"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software object-manager FP (?P<state>\S+) "
    r"statistics",
    doc_template="show platform software object-manager FP <state> statistics",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software object-manager (?P<scope>(?!switch\b)\S+) "
    r"(?P<state>\S+) F0 statistics",
    doc_template=(
        "show platform software object-manager <scope> <state> F0 statistics"
    ),
)
class ShowObjectManagerStatisticsParser(
    BaseParser[
        ShowObjectManagerStatisticsResult, "ShowObjectManagerStatisticsResultWithNulls"
    ]
):
    """Parse object manager statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowObjectManagerStatisticsResult:
        """Read object manager statistics."""
        lines = Lines.from_rows(cli_lines(output))
        lines.take("Forwarding Manager Asynchronous Object Manager Statistics")
        result: dict[str, object] = {}
        counters = []
        for line in lines.rows:
            label, sep, tail = line.partition(":")
            if sep and (key := _QUEUES.get(label.strip())):
                add(result, key, counter_fields([tail], _PENDING), line)
            else:
                counters.append(line)
        if counters:
            result.update(labeled_fields(counters, _COUNTERS, set(_COUNTERS.values())))
        if not result:
            raise ValueError("Missing object manager statistics")
        return cast(ShowObjectManagerStatisticsResult, result)
