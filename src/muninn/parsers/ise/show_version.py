"""Parse ADE-OS and application versions on ISE."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ise.show_application_version_ise import (
    ShowApplicationVersionIseResult,
    parse_application,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_version import ShowVersionResultWithNulls


class ShowVersionResult(TypedDict):
    """Appliance OS build and installed ISE software."""

    os_release: str
    os_build: str
    architecture: str
    hostname: str
    application: ShowApplicationVersionIseResult


@register(OS.CISCO_ISE, "show version")
class ShowVersionParser(BaseParser[ShowVersionResult, "ShowVersionResultWithNulls"]):
    """Read the ADE-OS header and ISE version blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVersionResult:
        """Keep the OS build separate from the ISE application version."""
        fields = dict(re.findall(r"(?m)^([^:\n]+):[ \t]*(\S+)[ \t\r]*$", output))
        return ShowVersionResult(
            os_release=fields["Cisco Application Deployment Engine OS Release"],
            os_build=fields["ADE-OS Build Version"],
            architecture=fields["ADE-OS System Architecture"],
            hostname=fields["Hostname"],
            application=parse_application(output),
        )
