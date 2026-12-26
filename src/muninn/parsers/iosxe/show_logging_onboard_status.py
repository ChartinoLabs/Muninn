"""Parse IOS-XE onboard logging application status."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._routing import add
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_onboard_status import (
        ShowLoggingOnboardStatusResultWithNulls,
    )

ApplicationName = Annotated[str, SchemaDoc("Onboard logging application name.")]


class Application(TypedDict):
    """Application storage path and CLI enable status."""

    path: NotRequired[str]
    cli_enable_status: NotRequired[str]


class ShowLoggingOnboardStatusResult(TypedDict):
    """Logging status per application."""

    applications: dict[ApplicationName, Application]


_RP = r"show logging onboard rp (?P<rp>[^\s|]+) status"
_SLOT = r"show logging onboard slot (?P<slot>[^\s|]+) status"


@register(OS.CISCO_IOSXE, _SLOT, doc_template="show logging onboard slot <slot> status")
@register(OS.CISCO_IOSXE, _RP, doc_template="show logging onboard rp <rp> status")
class ShowLoggingOnboardStatusParser(
    BaseParser[
        ShowLoggingOnboardStatusResult, "ShowLoggingOnboardStatusResultWithNulls"
    ]
):
    """Read the RP and slot forms of the OBFL status report."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingOnboardStatusResult:
        """Read indented and flush-left application blocks."""
        lines = Lines(output, rf"(?:{_RP}|{_SLOT})")
        lines.expect(SEPARATOR_DASH)
        lines.expect("OBFL Application Status")
        lines.expect(SEPARATOR_DASH)
        apps: dict[str, Application] = {}
        while lines.rows:
            header = lines.expect(r"Application (.+):")
            app: Application = {}
            if path := lines.value(r"Path:\s+(.+)"):
                app["path"] = path
            if state := lines.value(r"Cli enable status:\s+(.+)"):
                app["cli_enable_status"] = state
            if not app:
                raise ValueError(f"Missing application status at {lines.next_line}")
            add(apps, header[1], app, header[0])
        if not apps:
            raise ValueError("Missing OBFL applications")
        return {"applications": apps}
