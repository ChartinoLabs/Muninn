"""Parse IOS-XE FED port manager security settings."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fed_access import (
    AsicId,
    access_fields,
    fed_lines,
    table_rows,
)
from muninn.parsers.iosxe._fields import add, is_placeholder, labeled_fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_pm_if_id import (
        ShowPlatformSoftwareFedSecurityFedPmIfIdResultWithNulls,
    )


class PlatformFlags(TypedDict):
    """Port classification flags and authentication policy."""

    accsec_logical_id: NotRequired[str]
    security_feature_flags: NotRequired[str]
    la_accsec_auth_acl_bh: NotRequired[str]
    l2_port_accsec_ftr: NotRequired[str]
    la_accsec_table_ftr_type: NotRequired[str]
    la_accsec_table_mask_type: NotRequired[str]


class ShowPlatformSoftwareFedSecurityFedPmIfIdResult(TypedDict):
    """Port security information and optional L2 platform flags."""

    iif_id: NotRequired[str]
    iif_name: str
    auth_behavior_value: NotRequired[int]
    auth_behavior_desc: NotRequired[str]
    secure_feature_flags: NotRequired[str]
    secure_feature_desc: NotRequired[str]
    psec_inactivity_time: NotRequired[int]
    l2_port_platform: NotRequired[dict[AsicId, PlatformFlags]]


_LABELS = {
    "Auth Behavior Value": "auth_behavior_value",
    "Auth Behavior Desc": "auth_behavior_desc",
    "Secure Feature Flags": "secure_feature_flags",
    "Secure Feature Desc": "secure_feature_desc",
    "PSec Inactivity Time": "psec_inactivity_time",
}
_FLAGS = {
    "@la_accsec_auth_acl_bh": "la_accsec_auth_acl_bh",
    "@l2_port_accsec_ftr": "l2_port_accsec_ftr",
    "@la_accsec_table_ftr_type": "la_accsec_table_ftr_type",
    "@la_accsec_table_mask_type": "la_accsec_table_mask_type",
}


def _platform(lines: Lines) -> dict[str, PlatformFlags]:
    asics: dict[str, PlatformFlags] = {}
    pattern = (
        r"Security Feature Flags:\s*(.+?) \(Asic: (\d+); "
        rf"Accsec Logical ID: ({NUMBER})\)"
    )
    for row in table_rows(lines, pattern):
        fields = []
        while lines.next_line.startswith("@"):
            fields.append(lines.rows.popleft())
        flags = cast(PlatformFlags, labeled_fields(fields, _FLAGS))
        if not is_placeholder(row[3]):
            flags["accsec_logical_id"] = row[3]
        if not is_placeholder(row[1]):
            flags["security_feature_flags"] = row[1]
        add(asics, row[2], flags, row[0])
    return asics


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"security-fed pm if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template="show platform software fed <mode> security-fed pm if-id <if-id>",
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed pm if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed pm if-id <if-id>"
    ),
)
class ShowPlatformSoftwareFedSecurityFedPmIfIdParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedPmIfIdResult,
        "ShowPlatformSoftwareFedSecurityFedPmIfIdResultWithNulls",
    ]
):
    """Parse FED port manager security settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSecurityFedPmIfIdResult:
        """Read port manager security settings."""
        lines = fed_lines(output)
        lines.take("Platform Security PM Information")
        if_id = lines.value(rf"IIF-ID\s*=\s*([\da-fA-F]+|{PLACEHOLDER})")
        name = lines.expect(r"IIF-Name\s*=\s*(\S+)")[1]
        rows = []
        while row := lines.take(r"[^=]+=.*"):
            rows.append(row[0])
        fields = access_fields(
            rows, _LABELS, {"auth_behavior_value", "psec_inactivity_time"}
        )
        result = cast(ShowPlatformSoftwareFedSecurityFedPmIfIdResult, fields)
        if if_id:
            result["iif_id"] = if_id
        result["iif_name"] = canonical_interface_name(name, os=OS.CISCO_IOSXE)
        if lines.take("L2 Port Platform Information"):
            result["l2_port_platform"] = _platform(lines)
        lines.finish()
        return result
