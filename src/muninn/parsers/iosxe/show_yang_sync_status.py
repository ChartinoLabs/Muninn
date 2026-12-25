"""Parse IOS-XE YANG synchronization status."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines, labeled_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_yang_sync_status import (
        ShowYangSyncStatusResultWithNulls,
    )


class ShowYangSyncStatusResult(TypedDict):
    """Pending work and synchronization state."""

    sync_pending: NotRequired[bool]
    pending_full_sync: NotRequired[bool]
    syncing_state: str
    sync_trigger: NotRequired[str]


_LABELS = {
    "sync pending": "sync_pending",
    "pending full sync": "pending_full_sync",
    "syncing state": "syncing_state",
    "sync trigger": "sync_trigger",
}


@register(OS.CISCO_IOSXE, "show yang sync status")
class ShowYangSyncStatusParser(
    BaseParser[ShowYangSyncStatusResult, "ShowYangSyncStatusResultWithNulls"]
):
    """Parse IOS-XE YANG synchronization status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowYangSyncStatusResult:
        """Convert only explicit true and false flags."""
        fields = labeled_fields(cli_lines(output), _LABELS)
        if "syncing_state" not in fields:
            raise ValueError("Missing YANG synchronization state")
        for key in ("sync_pending", "pending_full_sync"):
            if key in fields:
                value = str(fields[key]).casefold()
                if value not in {"true", "false"}:
                    raise ValueError(f"Invalid {key.replace('_', ' ')}: {fields[key]}")
                fields[key] = value == "true"
        return cast(ShowYangSyncStatusResult, fields)
