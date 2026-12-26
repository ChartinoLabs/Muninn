"""Parse IOS-XE IPsec SADB objects."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, counter_value
from ._security import Lines, has_value, table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_ipsec_sadb_all import (
        ShowPlatformSoftwareIpsecSadbAllResultWithNulls,
    )

SadbId = Annotated[str, SchemaDoc("IPsec SADB object ID.")]


class SadbObject(TypedDict, total=False):
    """SADB completion and reference counts."""

    hint: str
    complete: bool | str
    ref_count: int
    cfg_count: int
    acl_ref: int


class ShowPlatformSoftwareIpsecSadbAllResult(TypedDict):
    """SADB objects keyed by SADB ID."""

    objects: dict[SadbId, SadbObject]


@register(
    OS.CISCO_IOSXE,
    r"show platform software ipsec (?P<location>\S+) (?P<switch>\S+) f0 sadb all",
    doc_template="show platform software ipsec <location> <switch> f0 sadb all",
)
class ShowPlatformSoftwareIpsecSadbAllParser(
    BaseParser[
        ShowPlatformSoftwareIpsecSadbAllResult,
        "ShowPlatformSoftwareIpsecSadbAllResultWithNulls",
    ]
):
    """Parse IPsec SADB objects."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareIpsecSadbAllResult:
        """Read the SADB object table."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("IPsec SADB object table:")
        header = lines.expect(
            r"SADB-ID\s+Hint\s+Complete\s+#RefCnt\s+#CfgCnt\s+#ACL-Ref"
        )[0]
        lines.expect("-+")
        objects: dict[str, SadbObject] = {}
        while lines.rows:
            line = lines.rows.popleft()
            key, hint, complete, ref, cfg, acl = table_fields(line, header)
            if not key.isdecimal() or not any((hint, complete, ref, cfg, acl)):
                raise ValueError(f"Invalid SADB object: {line}")
            entry = SadbObject()
            if has_value(hint):
                entry["hint"] = hint
            if has_value(complete):
                entry["complete"] = {"true": True, "false": False}.get(
                    complete.lower(), complete
                )
            if (value := counter_value(ref, line)) is not None:
                entry["ref_count"] = value
            if (value := counter_value(cfg, line)) is not None:
                entry["cfg_count"] = value
            if (value := counter_value(acl, line)) is not None:
                entry["acl_ref"] = value
            add(objects, key, entry, line)
        if not objects:
            raise ValueError("Missing SADB objects")
        return {"objects": objects}
