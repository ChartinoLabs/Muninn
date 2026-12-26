"""IOS-XR optical PRBS capabilities."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli_lines import placeholder
from ._igp_lines import Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controller_optics_prbs_capability_info import (
        ResultWithNulls,
    )


class Supported(TypedDict, total=False):
    """Supported settings listed for each PRBS parameter."""

    modes: list[str]
    patterns: list[str]
    directions: list[str]
    error_inject: list[str]


class Result(TypedDict):
    """Supported test settings and explicit exclusions."""

    supported: Supported
    unsupported_combinations: NotRequired[list[str]]


@register(
    OS.CISCO_IOSXR,
    r"show controller optics (?P<port>\d+(?:/\d+)+) prbs-capability-info",
    doc_template="show controller optics <port> prbs-capability-info",
)
@register(
    OS.CISCO_IOSXR,
    r"show controllers optics (?P<port>\d+(?:/\d+)+) prbs-capability-info",
    doc_template="show controllers optics <port> prbs-capability-info",
)
class ShowControllerOpticsPrbsCapabilityInfoParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read optical PRBS capabilities."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        lines.require("Supported:")
        supported: Supported = {}
        for label, key in (
            ("Mode", "modes"),
            ("Pattern", "patterns"),
            ("Direction", "directions"),
            ("Error-Inject", "error_inject"),
        ):
            if m := lines.take(rf"{label}:\s+(.+)"):
                values = [
                    v.strip()
                    for v in m[1].split("|")
                    if v.strip() and not placeholder(v.strip())
                ]
                if values:
                    cast(dict[str, object], supported)[key] = values
        result = Result(supported=supported)
        if lines.take("Unsupported Combinations:"):
            lines.require("None")
            result["unsupported_combinations"] = []
        if lines.line or not supported:
            raise ValueError(lines.line or "Missing PRBS capabilities")
        return result
