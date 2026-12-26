"""Parse IOS-XR FIA EGQ queue pair mappings."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NodeLocation
from muninn.tags import ParserTag

from ._cli_lines import Lines, without_prompt
from ._fia_diagshell import FiaPort, nodes, port_rows

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_fia_diagshell_diag_cosq_qpair_egq_map_location import (  # noqa: E501
        ShowControllersFiaDiagshellDiagCosqQpairEgqMapLocationResultWithNulls,
    )


class EgqMapping(TypedDict, total=False):
    """Queue pair allocation for a local port."""

    priorities: int
    base_q_pair: int
    ps: int
    core: int
    tm_port: int


ShowControllersFiaDiagshellDiagCosqQpairEgqMapLocationResult = dict[
    NodeLocation, dict[FiaPort, EgqMapping]
]

_HEADER = "Port#|Priorities|BaseQ-Pair|PS#|Core|TMPort|"
_COLUMNS = ("priorities", "base_q_pair", "ps", "core", "tm_port")


@register(
    OS.CISCO_IOSXR,
    r'show controllers fia diagshell (?P<unit>[^\s|]+) "diag cosq qpair egq map"'
    r" location (?P<location>[^\s|]+)",
    doc_template='show controllers fia diagshell <unit> "diag cosq qpair egq map" '
    "location <location>",
)
class ShowControllersFiaDiagshellDiagCosqQpairEgqMapLocationParser(
    BaseParser[
        ShowControllersFiaDiagshellDiagCosqQpairEgqMapLocationResult,
        "ShowControllersFiaDiagshellDiagCosqQpairEgqMapLocationResultWithNulls",
    ]
):
    """Parse IOS-XR FIA EGQ queue pair mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowControllersFiaDiagshellDiagCosqQpairEgqMapLocationResult:
        """Read EGQ queue pair mappings by node."""
        lines = Lines(without_prompt(output))
        result: ShowControllersFiaDiagshellDiagCosqQpairEgqMapLocationResult = {}
        for node in nodes(lines):
            lines.require("EGQ MAPPING:")
            lines.require(r"\*+")
            result[node] = cast(
                dict[str, EgqMapping], port_rows(lines, _HEADER, _COLUMNS)
            )
        return result
