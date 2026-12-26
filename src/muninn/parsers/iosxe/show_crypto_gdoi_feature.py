"""IOS-XE GDOI feature support by key server and group member."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import (
    CELL,
    GdoiLines,
    GroupName,
    KeyServerAddress,
    MemberId,
    expect_header,
    insert,
    present,
)
from muninn.parsers.iosxe._security import PLACEHOLDER
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_feature import (
        ShowCryptoGdoiFeatureResultWithNulls,
    )


class FeatureSupport(TypedDict, total=False):
    """Version and support reported by one participant."""

    version: str
    feature_supported: str


class FeatureGroup(TypedDict, total=False):
    """Support tables for one GDOI group."""

    key_servers: dict[KeyServerAddress, FeatureSupport]
    members: dict[MemberId, FeatureSupport]


class ShowCryptoGdoiFeatureResult(TypedDict):
    """Feature support by group name."""

    groups: dict[GroupName, FeatureGroup]


def _support(row: str, address: str, heading: re.Match[str]) -> FeatureSupport:
    """Keep a multiword state together, including when the version is blank."""
    entry = FeatureSupport()
    cell = CELL.search(row, len(address))
    if not cell:
        return entry
    # A long address can push even a lone version into the support column.
    version, support = heading.start(2), heading.start(3)
    gap = cell.start() - len(address)
    if cell.start() >= (version + support) / 2 and gap > support - version:
        supported = row[cell.start() :]
    else:
        if present(cell[0]):
            entry["version"] = cell[0]
        supported = row[cell.end() :].strip()
    if present(supported):
        entry["feature_supported"] = supported
    return entry


def _participants(
    lines: GdoiLines, heading: re.Match[str]
) -> dict[str, FeatureSupport]:
    entries: dict[str, FeatureSupport] = {}
    while row := lines.take(r"([\da-fA-F:.]+)(?:\s+(.+))?"):
        address = row[1]
        try:
            ip_address(address)
        except ValueError as exc:
            raise ValueError(f"Invalid GDOI participant: {row[0]}") from exc
        raw = row[0]
        if not row[2] and (
            wrapped := lines.take(rf"(?:\d+\.\d+\.\d+|{PLACEHOLDER})(?:\s+.+)?")
        ):
            raw += " " + wrapped[0]
        entry = _support(raw, address, heading)
        insert(entries, address, entry, row[0])
    if not entries:
        raise ValueError(f"Missing GDOI participants: {lines.next_line}")
    return entries


@register(OS.CISCO_IOSXE, "show crypto gdoi feature gikev2")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature cts-sgt")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature crl-check")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature pfs")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature long-sa-lifetime")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature ip-d3p")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature gdoi-interop-ack")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature gdoi-mib")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature gm-removal")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature policy-replace")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature suite-b")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature ckm")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature dp-recovery")
@register(OS.CISCO_IOSXE, "show crypto gdoi feature")
class ShowCryptoGdoiFeatureParser(
    BaseParser[ShowCryptoGdoiFeatureResult, "ShowCryptoGdoiFeatureResultWithNulls"]
):
    """Parse the shared GDOI feature tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiFeatureResult:
        """Keep key server and member IDs in separate namespaces."""
        lines = GdoiLines(output, r"show crypto gdoi feature(?: \S+)?")
        groups: dict[str, FeatureGroup] = {}
        while lines.rows:
            header = expect_header(lines, r"Group Name:\s*(\S+)")
            group = FeatureGroup()
            columns = r"\s+(Version)\s+(Feature Supported)"
            if ks := lines.take(r"(Key Server ID)" + columns):
                group["key_servers"] = _participants(lines, ks)
            if gm := lines.take(r"(Group Member ID)" + columns):
                group["members"] = _participants(lines, gm)
            if not group:
                raise ValueError(f"Missing GDOI feature table: {lines.next_line}")
            insert(groups, header[1], group, header[0])
        if not groups:
            raise ValueError("Missing GDOI feature groups")
        return {"groups": groups}
