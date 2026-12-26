"""Parse IOS-XE pending object updates."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, labeled_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_object_manager_pending_ack_update import (  # noqa: E501
        ShowObjectManagerPendingAckUpdateResultWithNulls,
    )

UpdateId = Annotated[str, SchemaDoc("Update identifier.")]


class Update(TypedDict):
    """Object and retry counters for a pending action."""

    object_identifier: str
    description: NotRequired[str]
    action: NotRequired[str]
    pending_seconds: NotRequired[int]
    retries: NotRequired[int]
    batch_begin_retries: NotRequired[int]
    nacked_download_retries: NotRequired[int]


class ShowObjectManagerPendingAckUpdateResult(TypedDict):
    """Pending acknowledgements indexed by update identifier."""

    updates: dict[UpdateId, Update]


_LABELS = {
    "Description": "description",
    "Action": "action",
    "Pending seconds": "pending_seconds",
    "Number of retries": "retries",
    "Number of batch begin retries": "batch_begin_retries",
    "Number of nacked download retries": "nacked_download_retries",
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software object-manager (?P<scope>\S+) "
    r"(?P<state>\S+) F0 pending-ack-update",
    doc_template=(
        "show platform software object-manager <scope> <state> F0 pending-ack-update"
    ),
)
@register(OS.CISCO_IOSXE, "show platform software object-manager F0 pending-ack-update")
@register(
    OS.CISCO_IOSXE,
    r"show platform software object-manager (?P<processor>\S+) "
    r"(?P<type>\S+) pending-ack-update",
    doc_template=(
        "show platform software object-manager <processor> <type> pending-ack-update"
    ),
)
class ShowObjectManagerPendingAckUpdateParser(
    BaseParser[
        ShowObjectManagerPendingAckUpdateResult,
        "ShowObjectManagerPendingAckUpdateResultWithNulls",
    ]
):
    """Parse pending object updates."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowObjectManagerPendingAckUpdateResult:
        """Read pending object updates."""
        result = ShowObjectManagerPendingAckUpdateResult(updates={})
        for header, body in blocks(
            cli_lines(output),
            r"Update identifier:\s*(\d+),\s*Object identifier:\s*(\d+)",
        ):
            rows = []
            for line in body:
                rows.extend(
                    [line] if line.startswith("Description:") else line.split(",")
                )
            fields = labeled_fields(
                rows, _LABELS, set(_LABELS.values()) - {"description", "action"}
            )
            entry = cast(Update, {"object_identifier": header[2], **fields})
            add(result["updates"], header[1], entry, header[0])
        if not result["updates"]:
            raise ValueError("No pending updates in output")
        return result
