"""Parse IOS-XE forwarding processor NAT interfaces."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, is_placeholder
from ._platform_nat_fp import config_blocks, config_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_nat_fp_active_interface import (
        ShowPlatformSoftwareNatFpActiveInterfaceResultWithNulls,
    )


class NatInterface(TypedDict, total=False):
    """Handles and NAT configuration for one interface."""

    interface_handle: int
    domain: str
    static_host_allowed: str
    qfp_handle: int


class ShowPlatformSoftwareNatFpActiveInterfaceResult(TypedDict):
    """NAT interfaces keyed by canonical name."""

    interfaces: dict[InterfaceName, NatInterface]


# The CLI prints "Inteface" in the first row.
_HEADER = r"Name:\s*([^,\s]+),\s*Inteface handle:\s*(?P<interface_handle>.*)"
_FIELDS = (
    re.compile(
        r"Domain:\s*(?P<domain>[^,]*),\s*"
        r"Static-host allowed:\s*(?P<static_host_allowed>.*)"
    ),
    re.compile(r"QFP handle:\s*(?P<qfp_handle>.*)"),
)


@register(OS.CISCO_IOSXE, "show platform software nat fp active interface")
class ShowPlatformSoftwareNatFpActiveInterfaceParser(
    BaseParser[
        ShowPlatformSoftwareNatFpActiveInterfaceResult,
        "ShowPlatformSoftwareNatFpActiveInterfaceResultWithNulls",
    ]
):
    """Parse forwarding processor NAT interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareNatFpActiveInterfaceResult:
        """Read interface handles and the associated settings."""
        interfaces: dict[str, NatInterface] = {}
        for header, lines in config_blocks(output, "interface", _HEADER):
            if is_placeholder(header[1]):
                raise ValueError(f"Invalid NAT interface: {header[0]}")
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            fields = config_fields(
                header, lines, _FIELDS, {"interface_handle", "qfp_handle"}
            )
            add(interfaces, name, cast(NatInterface, fields), header[0])
        return {"interfaces": interfaces}
