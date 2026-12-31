"""Parse OneAccess OneOS 'show ip vrf brief' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, unwrap_names
from muninn.parsers.oneaccess_oneos._oneos_fields import COUNT, insert, port, present
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_ip_vrf_brief import (
        ShowIpVrfBriefResultWithNulls,
    )


class Vrf(TypedDict):
    """VRF identifier and printed interface list."""

    vrf_id: NotRequired[int]
    interfaces: NotRequired[list[str]]


class ShowIpVrfBriefResult(TypedDict):
    """VRF identifiers and member interfaces."""

    vrfs: dict[VrfName, Vrf]


@register(OS.ONEACCESS_ONEOS, "show ip vrf brief")
class ShowIpVrfBriefParser(
    BaseParser[ShowIpVrfBriefResult, "ShowIpVrfBriefResultWithNulls"]
):
    """Parse 'show ip vrf brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VRF})

    @classmethod
    def parse(cls, output: str) -> ShowIpVrfBriefResult:
        """Read VRF identifiers and member interfaces."""
        rows = cli_lines(output, cls.command)
        if rows and " ".join(rows[0].split()) == "VRF Name VRF Id Interfaces":
            rows.pop(0)
        vrfs: dict[str, Vrf] = {}
        current: Vrf | None = None
        for raw in unwrap_names(rows):
            row = raw.strip()
            # A member on its own is indented under Interfaces. A full VRF
            # name may leave only one space before its numeric ID.
            if raw[:2].isspace() and re.fullmatch(r"\S+ \d[\d/.]*", row):
                if current is None:
                    raise ValueError(f"Orphan VRF interface: {row}")
                current.setdefault("interfaces", []).append(port(row))
            elif match := re.fullmatch(
                rf"(\S+)\s+({COUNT})(?:\s+(\S+ \d[\d/.]*))?", row
            ):
                current = Vrf()
                if present(match[2]):
                    current["vrf_id"] = int(match[2])
                insert(vrfs, match[1], current, row)
                if match[3]:
                    current["interfaces"] = [port(match[3])]
            else:
                raise ValueError(f"Unexpected VRF row: {row}")
        if not vrfs:
            raise ValueError("Missing VRFs")
        return {"vrfs": vrfs}
