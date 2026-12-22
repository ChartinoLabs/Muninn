"""Parser for 'show wlan summary' on Cisco IOS-XE wireless controllers."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wlan_summary import ShowWlanSummaryResultWithNulls

WlanId = Annotated[str, SchemaDoc("WLAN ID.")]


class WlanEntry(TypedDict):
    """One WLAN row."""

    profile_name: str
    ssid: str
    status: str
    security: NotRequired[str]
    security_6ghz: NotRequired[str]


class ShowWlanSummaryResult(TypedDict):
    """Schema for 'show wlan summary', WLANs keyed by WLAN ID."""

    number_of_wlans: NotRequired[int]
    wlans: NotRequired[dict[WlanId, WlanEntry]]


_ABSENT = {"", "-", "--", "N/A"}
_COUNT_RE = re.compile(r"^\s*Number of WLANs:\s*(?P<count>\d+)\s*$")
# ID   Profile Name   SSID   Status 2.4GHz/5GHz Security
_HEADER_RE = re.compile(
    r"^ID\s+(?P<profile>Profile Name)\s+(?P<ssid>SSID)\s+(?P<status>Status)\s+"
    r"(?P<security>(?:\S+\s)?Security)(?:\s+(?P<security_6ghz>6GHz Security))?\s*$"
)
_ROW_RE = re.compile(r"^(?P<id>\d+)\s")


@register(OS.CISCO_IOSXE, "show wlan summary")
class ShowWlanSummaryParser(
    BaseParser[ShowWlanSummaryResult, "ShowWlanSummaryResultWithNulls"]
):
    """Parser for 'show wlan summary'.

    Columns are cut at the header positions (ID, Profile Name, SSID, Status,
    2.4GHz/5GHz Security and, when printed, 6GHz Security), because profile
    names and SSIDs can fill their 32-character columns and security strings
    contain spaces, e.g. ``[WPA2 + WPA3][PSK][AES]``. A WLAN whose 6 GHz
    security column is blank omits ``security_6ghz``.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWlanSummaryResult:
        """Read the WLAN count and every WLAN row under the header."""
        result = ShowWlanSummaryResult()
        columns: tuple[int, int, int, int, int | None] | None = None
        for line in output.splitlines():
            line = line.rstrip()
            if match := _COUNT_RE.match(line):
                result["number_of_wlans"] = int(match["count"])
            elif match := _HEADER_RE.match(line):
                columns = (
                    match.start("profile"),
                    match.start("ssid"),
                    match.start("status"),
                    match.start("security"),
                    match.start("security_6ghz") if match["security_6ghz"] else None,
                )
            elif columns and _ROW_RE.match(line):
                profile, ssid, status, security, six = columns
                entry = WlanEntry(
                    profile_name=line[profile:ssid].strip(),
                    ssid=line[ssid:status].strip(),
                    status=line[status:security].strip(),
                )
                if (value := line[security:six].strip()) not in _ABSENT:
                    entry["security"] = value
                if six is not None and (six_ghz := line[six:].strip()) not in _ABSENT:
                    entry["security_6ghz"] = six_ghz
                result.setdefault("wlans", {})[line[:profile].strip()] = entry
        if result.get("number_of_wlans") == 0:
            result.setdefault("wlans", {})
        if not result:
            raise ValueError("No WLAN summary in the output")
        return result
