"""Parse IOS-XE QFP cef-mpls urpf output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, read_fields
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_cef_mpls_urpf import (  # noqa: E501
        QfpCefMplsUrpfResultWithNulls,
    )


class QfpCefMplsUrpfResult(TypedDict, total=False):
    """uRPF mode, permissions, ACL, bind target, and lookup words."""

    urpf_mode: str
    allow_default_route: str
    allow_self_ping: str
    acl_id: int
    bind_target_type: str
    bind_target: str
    lookup_info_w0: str
    lookup_info_w1: str


_LABELS = {
    "uRPF mode": "urpf_mode",
    "allow_default_route": "allow_default_route",
    "allow_self_ping": "allow_self_ping",
    "ACL ID": "acl_id",
    "BIND TGT": "bind_target",
    "Lookup Info W0": "lookup_info_w0",
    "Lookup Info W1": "lookup_info_w1",
}


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature cef-mpls urpf "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) (?P<address_family>[^\s|]+)",
    doc_template="show platform hardware qfp active feature cef-mpls urpf "
    "<interface> <address-family>",
)
class ShowQfpCefMplsUrpfParser(
    BaseParser[QfpCefMplsUrpfResult, "QfpCefMplsUrpfResultWithNulls"]
):
    """Parse QFP cef-mpls urpf output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MPLS, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> QfpCefMplsUrpfResult:
        """Read the CLI output."""
        lines = Lines(
            output,
            "show platform hardware qfp active feature "
            rf"cef-mpls urpf {INTERFACE_ARGUMENT} \S+",
        )
        lines.expect(r"=== uRPF Information ===")
        fields = read_fields(list(lines.rows), _LABELS, {"acl_id"}, strict=True)
        if not fields:
            raise ValueError("Missing uRPF information")
        if target := fields.pop("bind_target", None):
            match = re.fullmatch(rf"({CELL}):\s*({CELL})", str(target))
            if not match:
                raise ValueError(f"Invalid BIND TGT: {target}")
            if has_value(match[1]):
                fields["bind_target_type"] = match[1]
            if has_value(match[2]):
                fields["bind_target"] = match[2]
        return cast(QfpCefMplsUrpfResult, fields)
