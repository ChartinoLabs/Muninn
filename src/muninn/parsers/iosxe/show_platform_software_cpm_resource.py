"""Parse IOS-XE CPM resource status."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._platform_cpm import Status, statuses
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_cpm_resource import (
        ShowPlatformSoftwareCpmResourceResultWithNulls,
    )


Device = Annotated[str, SchemaDoc("CPM resource name.")]


class ShowPlatformSoftwareCpmResourceResult(TypedDict):
    """CPM resource status by name."""

    devices: dict[Device, Status]


@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>\S+) b0 resource",
    doc_template="show platform software cpm switch <switch> b0 resource",
)
class ShowPlatformSoftwareCpmResourceParser(
    BaseParser[
        ShowPlatformSoftwareCpmResourceResult,
        "ShowPlatformSoftwareCpmResourceResultWithNulls",
    ]
):
    """Read CPM resource status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareCpmResourceResult:
        """Parse CPM resource status."""
        return ShowPlatformSoftwareCpmResourceResult(
            devices=statuses(output, "Device", "resource")
        )
