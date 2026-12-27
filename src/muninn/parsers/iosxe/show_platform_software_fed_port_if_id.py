"""Parse IOS-XE FED subport details."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_ifm import scalar
from muninn.parsers.iosxe._fields import cli_lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_port_if_id import (
        ShowPlatformSoftwareFedPortIfIdResultWithNulls,
    )


class ShowPlatformSoftwareFedPortIfIdResult(TypedDict, total=False):
    """Subport settings and operational state."""

    if_id: str
    if_name: str
    enable: bool | str
    speed: int | str
    operational_speed: int | str
    duplex: str
    operational_duplex: str
    flowctrl: str
    csco_pd_enable: bool | str
    link_state: str
    csco_pd_restart_enable: bool | str
    tdr_result: bool | str
    psecure_inactivity_time: int
    psecure_feature_type: int | str
    loopback_enable: bool | str
    default_vlan: int
    port_state: str
    mode: str


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) port if_id "
    r"(?P<if_id>(?:0x[\da-f]+|\d+))",
    doc_template="show platform software fed switch <switch> port if_id <if-id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) port if_id "
    r"(?P<if_id>(?:0x[\da-f]+|\d+))",
    doc_template="show platform software fed <mode> port if_id <if-id>",
)
class ShowPlatformSoftwareFedPortIfIdParser(
    BaseParser[
        ShowPlatformSoftwareFedPortIfIdResult,
        "ShowPlatformSoftwareFedPortIfIdResultWithNulls",
    ]
):
    """Read FED subport details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedPortIfIdResult:
        """Parse subport details."""
        rows = cli_lines(output)
        if len(rows) < 2 or rows[0] != "FED PM SUB PORT Data :":
            raise ValueError(f"Missing subport data: {rows}")
        fields: dict[str, object] = {}
        seen: set[str] = set()
        for line in rows[1:]:
            match = re.fullmatch(r"(.+?)\s*[:=]\s*(.*)", line)
            if not match:
                raise ValueError(f"Invalid subport field: {line}")
            key = "_".join(match[1].replace("defaultVlan", "default_vlan").split())
            if key in seen:
                raise ValueError(f"Duplicate subport field: {line}")
            seen.add(key)
            if (
                value := scalar(
                    ShowPlatformSoftwareFedPortIfIdResult, key, match[2], line
                )
            ) is not None:
                fields[key] = value
        return cast(ShowPlatformSoftwareFedPortIfIdResult, fields)
