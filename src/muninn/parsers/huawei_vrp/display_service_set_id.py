"""Parse Huawei VRP 'display service-set id' output."""

from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_vrp._vrp_fields import fields, interface, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_service_set_id import (
        DisplayServiceSetIdResultWithNulls,
    )


_LABELS = {
    "Service-set ID": "service_set_id",
    "Service-Set name": "service_set_name",
    "SSID": "ssid",
    "Hide SSID": "hide_ssid",
    "User isolate": "user_isolate",
    "Type": "type",
    "Maximum number of user": "maximum_users",
    "Association timeout(min)": "association_timeout_minutes",
    "Traffic profile name": "traffic_profile_name",
    "Security profile name": "security_profile_name",
    "Wlan-bss interface": "wlan_bss_interface",
    "Igmp mode": "igmp_mode",
    "Forward mode": "forward_mode",
}


class DisplayServiceSetIdResult(TypedDict, total=False):
    """Wireless service, forwarding and association settings."""

    service_set_id: Required[str]
    service_set_name: str
    ssid: str
    hide_ssid: str
    user_isolate: str
    type: str
    maximum_users: int
    association_timeout_minutes: int
    traffic_profile_name: str
    security_profile_name: str
    wlan_bss_interface: str
    igmp_mode: str
    forward_mode: str


@register(
    OS.HUAWEI_VRP,
    r"display service-set id (?P<id>\d+)",
    doc_template="display service-set id <id>",
)
class DisplayServiceSetIdParser(
    BaseParser[DisplayServiceSetIdResult, "DisplayServiceSetIdResultWithNulls"]
):
    """Parse 'display service-set id'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> DisplayServiceSetIdResult:
        """Read the reported service set id data."""
        result = fields(
            lines(output),
            _LABELS,
            numbers=(
                "maximum_users",
                "association_timeout_minutes",
            ),
        )
        if "wlan_bss_interface" in result:
            result["wlan_bss_interface"] = interface(str(result["wlan_bss_interface"]))
        if "service_set_id" not in result:
            raise ValueError("Missing display service-set id fields")
        return cast(DisplayServiceSetIdResult, result)
