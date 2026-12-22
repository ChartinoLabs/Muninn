"""Parser for 'admin show environment fan' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.admin_show_environment_fan import (
        AdminShowEnvironmentFanResultWithNulls,
    )

FanName = Annotated[
    str, SchemaDoc("Fan name from the column heading, such as `FAN_0`.")
]
FanLocation = Annotated[str, SchemaDoc("Fan tray or power module location.")]


class FanEntry(TypedDict):
    """Schema for a single fan speed reading."""

    speed_rpm: int


class FanTrayEntry(TypedDict):
    """Schema for a single fan tray (FRU) in the environment fan output."""

    fru_type: str
    fans: dict[FanName, FanEntry]


# Dict keyed by location (e.g. '0/FT0', '0/PM0').
AdminShowEnvironmentFanResult = dict[FanLocation, FanTrayEntry]


@register(OS.CISCO_IOSXR, "admin show environment fan")
class AdminShowEnvironmentFanParser(
    BaseParser[AdminShowEnvironmentFanResult, "AdminShowEnvironmentFanResultWithNulls"]
):
    """Parser for 'admin show environment fan' command on Cisco IOS-XR.

    Parses fan tray locations, FRU types, and individual fan RPM readings
    from the tabular output.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    # Matches the first line of a fan tray entry:
    #   0/FT0      NC55-5516-FAN       6192    3870    6214  ...
    _TRAY_LINE = re.compile(
        r"^(?P<location>\S+)\s+(?P<fru_type>\S+)"
        r"(?P<rpms>(?:\s+\d+)+)\s*$"
    )

    # Matches a continuation line (indented, RPM values only):
    #                                      6420    4029    6390  ...
    _CONTINUATION_LINE = re.compile(r"^\s+(?P<rpms>(?:\d+\s*)+)$")

    @classmethod
    def parse(cls, output: str) -> AdminShowEnvironmentFanResult:
        """Parse 'admin show environment fan' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Dict keyed by fan tray location with FRU type and per-fan RPM.

        Raises:
            ValueError: If no trays are found or fan headings are missing or repeated.
        """
        result: AdminShowEnvironmentFanResult = {}
        names: list[str] = []
        in_heading = False
        fans: dict[str, FanEntry] | None = None

        for line in output.splitlines():
            fields = line.split()
            if fields[:3] == ["Location", "FRU", "Type"]:
                names = fields[3:]
                in_heading = True
                fans = None
                continue

            if in_heading and fields and line[0].isspace():
                names.extend(fields)
                continue
            in_heading = False

            if tray := cls._TRAY_LINE.match(line):
                fans = {}
                result[tray["location"]] = FanTrayEntry(
                    fru_type=tray["fru_type"], fans=fans
                )
                readings = tray["rpms"]
            elif fans is not None and (
                continuation := cls._CONTINUATION_LINE.match(line)
            ):
                readings = continuation["rpms"]
            else:
                continue

            for rpm in readings.split():
                index = len(fans)
                if index >= len(names):
                    msg = f"Missing fan heading for reading {index + 1}"
                    raise ValueError(msg)
                name = names[index]
                if name in fans:
                    msg = f"Duplicate fan name: {name}"
                    raise ValueError(msg)
                fans[name] = FanEntry(speed_rpm=int(rpm))

        if not result:
            msg = "No fan tray entries found in output"
            raise ValueError(msg)

        return result
