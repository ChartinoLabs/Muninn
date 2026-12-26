"""Parse IOS-XE CPM IPC connection states."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._platform_cpm import Status, statuses
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_cpm_ipc_brief import (
        ShowPlatformSoftwareCpmIpcBriefResultWithNulls,
    )


Service = Annotated[str, SchemaDoc("IPC service name.")]


class ShowPlatformSoftwareCpmIpcBriefResult(TypedDict):
    """CPM IPC connection states by name."""

    services: dict[Service, Status]


@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>\S+) b0 ipc brief",
    doc_template="show platform software cpm switch <switch> b0 ipc brief",
)
class ShowPlatformSoftwareCpmIpcBriefParser(
    BaseParser[
        ShowPlatformSoftwareCpmIpcBriefResult,
        "ShowPlatformSoftwareCpmIpcBriefResultWithNulls",
    ]
):
    """Read CPM IPC connection states."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareCpmIpcBriefResult:
        """Parse CPM IPC connection states."""
        return ShowPlatformSoftwareCpmIpcBriefResult(
            services=statuses(output, "IPC", "ipc brief")
        )
