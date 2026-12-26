"""Parse IOS-XE SELinux status by location."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, labeled_fields
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_selinux import (
        ShowPlatformSoftwareSelinuxResultWithNulls,
    )

Location = Annotated[str, SchemaDoc("Location in the SELinux heading.")]


class Status(TypedDict):
    """SELinux state and modes for a numbered output section."""

    output_number: int
    selinux_status: NotRequired[str]
    current_mode: NotRequired[str]
    system_default: NotRequired[str]


class ShowPlatformSoftwareSelinuxResult(TypedDict):
    """SELinux status by location."""

    locations: dict[Location, Status]


_LABELS = {
    "SElinux Status": "selinux_status",
    "Current Mode": "current_mode",
    "System Default": "system_default",
}


@register(OS.CISCO_IOSXE, "show platform software selinux")
class ShowPlatformSoftwareSelinuxParser(
    BaseParser[
        ShowPlatformSoftwareSelinuxResult, "ShowPlatformSoftwareSelinuxResultWithNulls"
    ]
):
    """Parse SELinux status by location."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareSelinuxResult:
        """Read SELinux status by location."""
        result = ShowPlatformSoftwareSelinuxResult(locations={})
        for header, body in blocks(cli_lines(output), r"Output (\d+):"):
            lines = Lines.from_rows(body)
            lines.expect("=+")
            location = lines.expect("SELINUX STATUS ON (.+)")
            lines.expect("-+")
            if not lines.rows:
                raise ValueError(f"Missing SELinux status: {location[0]}")
            fields = labeled_fields(list(lines.rows), _LABELS)
            status = cast(Status, {"output_number": int(header[1]), **fields})
            add(result["locations"], location[1], status, location[0])
        if not result["locations"]:
            raise ValueError("Missing SELinux output")
        return result
