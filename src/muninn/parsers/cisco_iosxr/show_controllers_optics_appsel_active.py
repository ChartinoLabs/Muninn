"""IOS-XR active optical application selections."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, fields
from ._igp_lines import Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_optics_appsel_active import (
        ResultWithNulls,
    )

Instance = Annotated[str, SchemaDoc("Application selection instance.")]


class Application(TypedDict, total=False):
    """Selected application, host, and media lane assignments."""

    app_id: str
    host_id: str
    host_description: str
    media_id: str
    media_description: str
    host_lane_count: int
    media_lane_count: int
    host_lane_assign: str
    media_lane_assign: str


class Result(TypedDict):
    """Active application by instance."""

    instances: dict[Instance, Application]


_FIELDS = (
    r"App-ID\s*:\s*(?P<app_id>\S*)",
    r"Host-ID\s*:\s*(?P<host_id>\S*)(?:\s+(?P<host_description>.+))?",
    r"Media-ID\s*:\s*(?P<media_id>\S*)(?:\s+(?P<media_description>.+))?",
    r"Host Lane Count\s*:\s*(?P<n_host_lane_count>.*)",
    r"Media Lane Count\s*:\s*(?P<n_media_lane_count>.*)",
    r"Host Lane Assign\s*:\s*(?P<host_lane_assign>\S*)",
    r"Media Lane Assign\s*:\s*(?P<media_lane_assign>\S*)",
)


@register(
    OS.CISCO_IOSXR,
    r"show controllers optics (?P<port>\d+(?:/\d+)+) appsel active",
    doc_template="show controllers optics <port> appsel active",
)
class ShowControllersOpticsAppselActiveParser(BaseParser[Result, "ResultWithNulls"]):
    """Read active optical application selections."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        result = Result(instances={})
        while lines.line:
            m = lines.require(r"Instance\s*:\s*(\S+)")
            check_new(result["instances"], m[1], m[0])
            app: Application = {}
            while fields(app, lines.line, _FIELDS):
                lines.require(".+")
            if not app:
                raise ValueError(lines.line or m[0])
            result["instances"][m[1]] = app
        if not result["instances"]:
            raise ValueError("Missing application selection")
        return result
