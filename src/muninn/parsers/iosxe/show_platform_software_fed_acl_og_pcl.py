"""Parse IOS-XE FED object group lookups."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_acl import YN
from ._fields import CELL, add, cli_lines, is_placeholder, sparse_row
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_og_pcl import (
        ShowFedAclOgPclResultWithNulls,
    )


LookupId = Annotated[str, SchemaDoc("Object group lookup ID.")]


class Lookup(TypedDict, total=False):
    """Object group counts and hardware state."""

    protocol: str
    num_ogs: int
    ref_count: int
    bits_used: int
    prefixes: int
    in_hw: bool


class ShowFedAclOgPclResult(TypedDict):
    """Object group lookups by ID."""

    lookups: dict[LookupId, Lookup]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl og-pcl",
    doc_template="show platform software fed <mode> acl og-pcl",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl og-pcl",
    doc_template="show platform software fed switch <switch> acl og-pcl",
)
class ShowFedAclOgPclParser(
    BaseParser[ShowFedAclOgPclResult, "ShowFedAclOgPclResultWithNulls"]
):
    """Parse FED object group lookups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclOgPclResult:
        """Read FED object group lookups."""
        lines = Lines.from_rows(cli_lines(output))
        header = lines.expect(
            r"lkup-id\s+proto\s+num-ogs\s+ref-cnt\s+bits-used\s+prefixes\s+in HW"
        )
        lines.expect("-+")
        gaps = tuple(
            header[0].index(label) - 1
            for label in (
                "proto",
                "num-ogs",
                "ref-cnt",
                "bits-used",
                "prefixes",
                "in HW",
            )
        )
        lookups: dict[str, Lookup] = {}
        while lines.rows:
            line = lines.rows.popleft()
            pattern = (
                rf"(0x[\da-fA-F]+)\s+({CELL})\s+{NUMBER}\s+{NUMBER}"
                rf"\s+{NUMBER}\s+{NUMBER}\s+{YN}"
            )
            row = re.fullmatch(pattern, line) or re.fullmatch(
                pattern, sparse_row(line, gaps)
            )
            if not row:
                raise ValueError(f"Invalid row: {line}")
            entry = Lookup()
            if not is_placeholder(row[2]):
                entry["protocol"] = row[2]
            if row[3]:
                entry["num_ogs"] = int(row[3])
            if row[4]:
                entry["ref_count"] = int(row[4])
            if row[5]:
                entry["bits_used"] = int(row[5])
            if row[6]:
                entry["prefixes"] = int(row[6])
            if row[7]:
                entry["in_hw"] = row[7] == "Y"
            add(lookups, row[1], entry, row[0])
        if not lookups:
            raise ValueError("Missing object group lookups")
        return {"lookups": lookups}
