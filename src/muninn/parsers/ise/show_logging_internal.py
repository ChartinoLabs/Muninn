"""Parse ISE internal logging settings."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_logging_internal import (
        ShowLoggingInternalResultWithNulls,
    )


class ShowLoggingInternalResult(TypedDict):
    """Internal log destination, severity level and status."""

    log_server: str
    global_log_level: int
    status: str


@register(OS.CISCO_ISE, "show logging internal")
class ShowLoggingInternalParser(
    BaseParser[ShowLoggingInternalResult, "ShowLoggingInternalResultWithNulls"]
):
    """Read the appliance's internal logging settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LOGGING})

    @classmethod
    def parse(cls, output: str) -> ShowLoggingInternalResult:
        """Split each label from its value, preserving colons in the server address."""
        fields = {}
        for line in output.splitlines():
            label, _, value = line.partition(":")
            if value.strip():
                fields[label.strip().lower()] = value.strip()
        if not {"log server", "global loglevel", "status"} <= fields.keys():
            raise ValueError("Incomplete ISE internal logging settings")
        return ShowLoggingInternalResult(
            log_server=fields["log server"],
            global_log_level=int(fields["global loglevel"]),
            status=fields["status"],
        )
