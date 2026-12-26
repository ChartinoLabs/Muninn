"""Parse IOS-XE dynamic forwarding processor NAT mappings."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add
from ._platform_nat_fp import (
    MAPPING,
    MappingFields,
    MappingId,
    config_blocks,
    config_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_nat_fp_active_mapping_dynamic import (  # noqa: E501
        ShowPlatformSoftwareNatFpActiveMappingDynamicResultWithNulls,
    )


class DynamicMapping(MappingFields, total=False):
    """Dynamic mapping settings and CGM classification."""

    pool_name: str
    cgm_class_group: str
    cgm_class_id: int
    dynamic_pat: str


class ShowPlatformSoftwareNatFpActiveMappingDynamicResult(TypedDict):
    """Dynamic mappings indexed by mapping ID."""

    mappings: dict[MappingId, DynamicMapping]


_FIELDS = (
    *MAPPING,
    re.compile(r"Domain:\s*(?P<domain>[^,]*),\s*Lookup:\s*(?P<lookup>[^,]*)"),
    re.compile(r"Pool name:\s*(?P<pool_name>[^,]*),\s*Pool id:\s*(?P<pool_id>.*)"),
    re.compile(
        r"CGM class group:\s*(?P<cgm_class_group>[^,]*),\s*"
        r"CGM class id:\s*(?P<cgm_class_id>.*)"
    ),
    re.compile(r"Dynamic PAT:\s*(?P<dynamic_pat>.*)"),
)


@register(OS.CISCO_IOSXE, "show platform software nat fp active mapping dynamic")
class ShowPlatformSoftwareNatFpActiveMappingDynamicParser(
    BaseParser[
        ShowPlatformSoftwareNatFpActiveMappingDynamicResult,
        "ShowPlatformSoftwareNatFpActiveMappingDynamicResultWithNulls",
    ]
):
    """Parse dynamic forwarding processor NAT mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareNatFpActiveMappingDynamicResult:
        """Read each mapping, including all printed flags."""
        mappings: dict[str, DynamicMapping] = {}
        for header, lines in config_blocks(
            output, "dynamic mapping", r"Mapping id:\s*(\d+)"
        ):
            fields = config_fields(header, lines, _FIELDS, {"pool_id", "cgm_class_id"})
            if not fields:
                raise ValueError(f"Missing dynamic mapping details: {header[0]}")
            add(mappings, header[1], cast(DynamicMapping, fields), header[0])
        return {"mappings": mappings}
