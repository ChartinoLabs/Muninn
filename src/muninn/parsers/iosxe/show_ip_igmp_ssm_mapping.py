"""Parse IOS-XE show ip igmp ssm-mapping."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import content_lines, unset
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_ssm_mapping import (
        ShowIpIgmpSsmMappingResultWithNulls,
    )


class ShowIpIgmpSsmMappingResult(TypedDict):
    """IGMP source-specific multicast mapping status."""

    ssm_mapping: str


@register(OS.CISCO_IOSXE, "show ip igmp ssm-mapping")
class ShowIpIgmpSsmMappingParser(
    BaseParser[ShowIpIgmpSsmMappingResult, "ShowIpIgmpSsmMappingResultWithNulls"]
):
    """Parse show ip igmp ssm-mapping."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSsmMappingResult:
        """Return the SSM mapping state."""
        match = re.fullmatch(r"SSM Mapping *: *(.+)", "\n".join(content_lines(output)))
        if not match or unset(match[1]):
            raise ValueError(f"Invalid SSM mapping status: {output}")
        return {"ssm_mapping": match[1]}
