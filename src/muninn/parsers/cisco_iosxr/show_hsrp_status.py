"""Parse IOS-XR show hsrp status."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_hsrp_status import StatusWithNulls


class Status(TypedDict, total=False):
    """HSRP process and upgrade status."""

    process_started: str
    checkpoint_recovered: str
    mode: str
    issu_status: str
    big_bang_notification_received: str
    issu_completed: str
    issu_aborted: str


@register(OS.CISCO_IOSXR, "show hsrp status")
class ShowHsrpStatusParser(BaseParser[Status, "StatusWithNulls"]):
    """Parse show hsrp status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> Status:
        """Read IOS-XR hsrp status output."""
        status: Status = {}
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Process started at "):
                status["process_started"] = line.removeprefix("Process started at ")
            elif line.startswith("Checkpoint recovered "):
                status["checkpoint_recovered"] = line.removeprefix(
                    "Checkpoint recovered "
                )
            elif line.startswith("Mode is "):
                status["mode"] = line.removeprefix("Mode is ")
            elif line.startswith("ISSU is "):
                status["issu_status"] = line.removeprefix("ISSU is ")
            elif line.startswith("Big Bang notification received "):
                status["big_bang_notification_received"] = line.removeprefix(
                    "Big Bang notification received "
                )
            elif line.startswith("ISSU completed "):
                status["issu_completed"] = line.removeprefix("ISSU completed ")
            elif line.startswith("ISSU aborted "):
                status["issu_aborted"] = line.removeprefix("ISSU aborted ")
        if not status:
            raise ValueError("No HSRP status")
        return status
