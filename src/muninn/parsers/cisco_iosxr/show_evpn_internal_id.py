"""Parse IOS-XR show evpn internal-id."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

from ._evpn_internal import read_table, summary_rows
from .show_evpn_internal_label import EthernetTag, NextHop, PathId, SegmentId

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_internal_id import (
        ShowEvpnInternalIdResultWithNulls,
    )


class IdPath(TypedDict):
    """Internal ID path with an optional forwarding role."""

    role: NotRequired[str]
    internal_id: NotRequired[str]


class InternalId(TypedDict):
    """Internal ID and its summary path list."""

    encapsulation: NotRequired[str]
    internal_id: NotRequired[str]
    paths: NotRequired[dict[NextHop, dict[PathId, IdPath]]]


InternalIds = dict[Evi, dict[SegmentId, dict[EthernetTag, InternalId]]]


def id_path(role: str | None, value: str | None) -> IdPath:
    """Keep the role and ID only when printed."""
    path = IdPath()
    if role and not placeholder(role):
        path["role"] = role
    if value and not placeholder(value):
        path["internal_id"] = value
    return path


def read_summary(entry: InternalId, lines: Lines) -> None:
    """Index the summary paths by hop and hexadecimal ID."""
    for row in summary_rows(lines):
        paths = entry.setdefault("paths", {}).setdefault(row[3], {})
        check_new(paths, row[1], row[0])
        paths[row[1]] = id_path(row[2], row[4])


def internal_id(encap: str, value: str) -> InternalId:
    """Extract the two data columns after the VPN, segment and tag."""
    entry = InternalId()
    if encap and not placeholder(encap):
        entry["encapsulation"] = encap
    if value and not placeholder(value):
        entry["internal_id"] = value
    return entry


def _entry(lines: Lines, encap: str, value: str) -> InternalId:
    entry = internal_id(encap, value)
    read_summary(entry, lines)
    return entry


@register(OS.CISCO_IOSXR, "show evpn internal-id")
class ShowEvpnInternalIdParser(
    BaseParser[InternalIds, "ShowEvpnInternalIdResultWithNulls"]
):
    """Parse IOS-XR show evpn internal-id."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> InternalIds:
        """Read internal IDs and summary paths."""
        return read_table(output, "Internal ID", _entry)
