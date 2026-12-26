"""Parse IOS-XE QFP cts client interface output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_cts_client_interface import (  # noqa: E501
        QfpCtsClientInterfaceResultWithNulls,
    )


class CtsClient(TypedDict):
    """Interface number, policy settings, SGT caching, and diagnostics."""

    interface_id: NotRequired[int]
    enable: NotRequired[int]
    policy: NotRequired[int]
    trust: NotRequired[int]
    propagate: NotRequired[int]
    internal: NotRequired[int]
    sgt: NotRequired[int]
    sgt_caching_ingress: NotRequired[int]
    sgt_caching_egress: NotRequired[int]
    in_dbg: NotRequired[int]
    in_err: NotRequired[int]
    out_dbg: NotRequired[int]
    out_err: NotRequired[int]


class QfpCtsClientInterfaceResult(TypedDict):
    """TrustSec clients by interface."""

    interfaces: dict[InterfaceName, CtsClient]


def _client(lines: Lines, identifier: str) -> CtsClient:
    entry = counters(interface_id=identifier)
    if flags := lines.take(
        rf"Enable=({NUMBER}),\s*Policy=({NUMBER}),\s*Trust=({NUMBER}),"
        rf"\s*Propagate=({NUMBER}),\s*Internal=({NUMBER})"
    ):
        entry.update(
            counters(
                enable=flags[1],
                policy=flags[2],
                trust=flags[3],
                propagate=flags[4],
                internal=flags[5],
            )
        )
    if sgt := lines.take(
        rf"SGT=({NUMBER}),\s*SGT_caching_in=({NUMBER})\s+SGT_caching_eg=({NUMBER})"
    ):
        entry.update(
            counters(sgt=sgt[1], sgt_caching_ingress=sgt[2], sgt_caching_egress=sgt[3])
        )
    if debug := lines.take(
        rf"IN_dbg/\s*IN_err=({NUMBER})/({NUMBER}),\s*"
        rf"OUT_dbg/\s*OUT_err=({NUMBER})/({NUMBER})"
    ):
        entry.update(
            counters(
                in_dbg=debug[1], in_err=debug[2], out_dbg=debug[3], out_err=debug[4]
            )
        )
    return CtsClient(**entry)


@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature cts client interface"
)
class ShowQfpCtsClientInterfaceParser(
    BaseParser[QfpCtsClientInterfaceResult, "QfpCtsClientInterfaceResultWithNulls"]
):
    """Parse QFP cts client interface output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> QfpCtsClientInterfaceResult:
        """Read the CLI output."""
        output = re.sub(r"(Interface \S+)\s*\n\s*(?=\()", r"\1", output)
        lines = Lines(output, cls.command)
        interfaces: dict[str, CtsClient] = {}
        while lines.rows:
            row = lines.expect(rf"Interface (\S+)\(({NUMBER})\):")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            add(interfaces, name, _client(lines, row[2]), row[0])
        return {"interfaces": interfaces}
