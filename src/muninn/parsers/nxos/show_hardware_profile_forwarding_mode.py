"""Parse NX-OS 'show hardware profile forwarding-mode' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

from ._tables import NUMBER, check_new, fields, lines, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_hardware_profile_forwarding_mode import (
        ShowHardwareProfileForwardingModeResultWithNulls,
    )


class Unicast(TypedDict, total=False):
    """Unicast table sizes for one address family."""

    size: int
    rpf_size: int


class ShowHardwareProfileForwardingModeResult(TypedDict, total=False):
    """Forwarding mode and hardware table sizes."""

    forwarding_mode: str
    unicast: dict[AddressFamily, Unicast]
    multicast_size: int


_PROFILE = (
    r"forwarding-mode : (?P<forwarding_mode>.+)",
    rf"multicast size = (?P<multicast_size>{NUMBER})",
)


@register(OS.CISCO_NXOS, "show hardware profile forwarding-mode")
class ShowHardwareProfileForwardingModeParser(
    BaseParser[
        ShowHardwareProfileForwardingModeResult,
        "ShowHardwareProfileForwardingModeResultWithNulls",
    ]
):
    """Parse show hardware profile forwarding-mode on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHardwareProfileForwardingModeResult:
        """Read the CLI output."""
        result = ShowHardwareProfileForwardingModeResult()
        for line in lines(output):
            if re.fullmatch("=+", line):
                continue
            if match := re.fullmatch(rf"unicast (\S+) (rpf )?size = ({NUMBER})", line):
                table = result.setdefault("unicast", {}).setdefault(match[1], {})
                key = "rpf_size" if match[2] else "size"
                check_new(table, key, line)
                if present(match[3]):
                    table[key] = int(match[3])
            elif not fields(line, _PROFILE, result, {"multicast_size"}):
                raise ValueError(f"Invalid forwarding profile: {line}")
        if not result:
            raise ValueError("No forwarding profile")
        return result
