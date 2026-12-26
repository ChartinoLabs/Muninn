"""Parser for Junos 'show lldp' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._mpls_fields import insert, junos_lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_lldp import ShowLldpResultWithNulls


class ShowLldpResult(TypedDict, total=False):
    """LLDP and MED status, timers, and advertised TLV formats."""

    lldp: str
    advertisement_interval_seconds: int
    transmit_delay_seconds: int
    hold_timer_seconds: int
    notification_interval_seconds: int
    config_trap_interval_seconds: int
    connection_hold_timer_seconds: int
    lldp_med: str
    port_id_tlv_subtype: str
    port_description_tlv_type: str


_TIMERS = {
    "Advertisement interval": "advertisement_interval_seconds",
    "Transmit delay": "transmit_delay_seconds",
    "Hold timer": "hold_timer_seconds",
    "Notification interval": "notification_interval_seconds",
    "Config Trap Interval": "config_trap_interval_seconds",
    "Connection Hold timer": "connection_hold_timer_seconds",
}
_TEXT = {
    "LLDP": "lldp",
    "LLDP MED": "lldp_med",
    "Port ID TLV subtype": "port_id_tlv_subtype",
    "Port Description TLV type": "port_description_tlv_type",
}


@register(OS.JUNIPER_JUNOS, "show lldp")
class ShowLldpParser(BaseParser[ShowLldpResult, "ShowLldpResultWithNulls"]):
    """Parse Junos 'show lldp' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpResult:
        """Read LLDP status even when the protocol is disabled."""
        result: dict[str, object] = {}
        for line in junos_lines(output, cls.command):
            label, separator, value = (part.strip() for part in line.partition(":"))
            if not separator or label not in _TEXT.keys() | _TIMERS.keys():
                raise ValueError(f"Invalid LLDP setting: {line}")
            if not populated(value):
                continue
            if label in _TEXT:
                insert(result, _TEXT[label], value, line)
            elif match := re.fullmatch(r"(\S+)\s+(?:seconds|Second\(s\))", value):
                if populated(match[1]):
                    if not match[1].isdecimal():
                        raise ValueError(f"Invalid LLDP timer: {line}")
                    insert(result, _TIMERS[label], int(match[1]), line)
            else:
                raise ValueError(f"Invalid LLDP timer: {line}")
        if not result:
            raise ValueError("Missing LLDP settings")
        return cast(ShowLldpResult, result)
