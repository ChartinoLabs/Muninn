"""Parse IOS-XR show traffic-collector external-interface."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, placeholder
from ._igp_lines import Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_traffic_collector_external_interface import (
        ResultWithNulls,
    )


class Interface(TypedDict):
    """Traffic collector state of an external interface."""

    status: NotRequired[str]


class Result(TypedDict):
    """External interfaces by canonical name."""

    interfaces: dict[InterfaceName, Interface]


@register(OS.CISCO_IOSXR, "show traffic-collector external-interface")
class ShowTrafficCollectorExternalInterfaceParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read show traffic-collector external-interface output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        # Join only continuations aligned under Status, leaving other rows intact.
        output = re.sub(
            rf"(?m)^([ \t]*{INTERFACE_NAME})[ \t]*\r?\n[ \t]{{20,}}"
            rf"(?!{INTERFACE_NAME}(?:\s|$))(?=\S)",
            r"\1 ",
            output,
        )
        lines = Lines(output)
        lines.require(r"Interface\s+Status")
        lines.require(r"-+\s+-+")
        result = Result(interfaces={})
        while lines.line:
            row = lines.require(rf"({INTERFACE_NAME})(?:\s+(.+))?")
            status = row[2]
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXR)
            check_new(result["interfaces"], name, row[0])
            entry = Interface()
            if status and not placeholder(status):
                entry["status"] = status
            result["interfaces"][name] = entry
        if not result["interfaces"]:
            raise ValueError("Missing traffic collector interfaces")
        return result
