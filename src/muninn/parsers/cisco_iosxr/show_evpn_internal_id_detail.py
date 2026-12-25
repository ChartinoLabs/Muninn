"""Parse IOS-XR show evpn internal-id detail."""

from typing import TYPE_CHECKING, ClassVar, NotRequired

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

from ._evpn_internal import PathType, Resolution, path_rows, read_table, resolution
from .show_evpn_internal_id import (
    IdPath,
    InternalId,
    id_path,
    internal_id,
    read_summary,
)
from .show_evpn_internal_label import EthernetTag, NextHop, SegmentId

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_internal_id_detail import (
        ShowEvpnInternalIdDetailResultWithNulls,
    )


class IdDetail(InternalId):
    """Resolution and individual paths for an internal ID."""

    multipaths: NotRequired[Resolution]
    multipaths_internal_id: NotRequired[str]
    pathlists: NotRequired[dict[PathType, dict[NextHop, IdPath]]]


Details = dict[Evi, dict[SegmentId, dict[EthernetTag, IdDetail]]]


def _entry(lines: Lines, encap: str, value: str) -> IdDetail:
    entry = IdDetail(**internal_id(encap, value))
    if status := resolution(lines):
        entry["multipaths"] = status
    if (multi := lines.take(r"Multi-paths Internal ID: (\S+)")) and not placeholder(
        multi[1]
    ):
        entry["multipaths_internal_id"] = multi[1]
    for kind, row in path_rows(lines):
        paths = entry.setdefault("pathlists", {}).setdefault(kind, {})
        check_new(paths, row[3], row[0])
        paths[row[3]] = id_path(row[2] or row[4], row[5])
    read_summary(entry, lines)
    return entry


@register(OS.CISCO_IOSXR, "show evpn internal-id detail")
class ShowEvpnInternalIdDetailParser(
    BaseParser[Details, "ShowEvpnInternalIdDetailResultWithNulls"]
):
    """Parse IOS-XR show evpn internal-id detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Details:
        """Read internal IDs with multipath resolution details."""
        return read_table(output, "Internal ID", _entry)
