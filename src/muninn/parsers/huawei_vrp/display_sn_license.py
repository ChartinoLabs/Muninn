"""Parse Huawei VRP 'display sn license' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_sn_license import (
        DisplaySnLicenseResultWithNulls,
    )


class DisplaySnLicenseResult(TypedDict):
    """Electronic serial number for licensing."""

    esn: str


@register(OS.HUAWEI_VRP, "display sn license")
class DisplaySnLicenseParser(
    BaseParser[DisplaySnLicenseResult, "DisplaySnLicenseResultWithNulls"]
):
    """Parse 'display sn license'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplaySnLicenseResult:
        """Read the reported sn license data."""
        rows = lines(output)
        match = re.fullmatch(r"ESN of device:\s*(\S+)", rows[0])
        if len(rows) != 1 or not match or not populated(match[1]):
            raise ValueError(f"Invalid ESN output: {rows}")
        return {"esn": match[1]}
