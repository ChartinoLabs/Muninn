"""Parse IOS-XE MLD source-specific multicast mapping status."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import add_fields, rows
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_ssm_map import (
        ShowIpv6MldSsmMapResultWithNulls,
    )


class ShowIpv6MldSsmMapResult(TypedDict, total=False):
    """Mapping and DNS lookup states."""

    ssm_mapping: str
    dns_lookup: str


_SETTINGS = (
    re.compile(r"SSM Mapping *: *(?P<ssm_mapping>.+)"),
    re.compile(r"DNS Lookup *: *(?P<dns_lookup>.+)"),
)


@register(OS.CISCO_IOSXE, "show ipv6 mld ssm-map")
class ShowIpv6MldSsmMapParser(
    BaseParser[ShowIpv6MldSsmMapResult, "ShowIpv6MldSsmMapResultWithNulls"]
):
    """Parse show ipv6 mld ssm-map."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldSsmMapResult:
        """Preserve the reported state words."""
        settings: dict[str, object] = {}
        for line in rows(output):
            add_fields(settings, line, _SETTINGS)
        if not settings:
            raise ValueError("Missing MLD SSM mapping settings")
        return cast(ShowIpv6MldSsmMapResult, settings)
