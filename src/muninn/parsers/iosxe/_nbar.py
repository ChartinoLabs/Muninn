"""Protocol pack sections shared by IOS-XE NBAR reports."""

import re
from typing import Annotated, NotRequired, TypedDict, cast

from muninn.schema import SchemaDoc

from ._fields import is_placeholder, read_fields

PackName = Annotated[str, SchemaDoc("Protocol pack name.")]
PackVersion = Annotated[str, SchemaDoc("Protocol pack version.")]


class ProtocolPack(TypedDict):
    """Protocol pack metadata."""

    publisher: NotRequired[str]
    nbar_engine_version: NotRequired[str]
    creation_time: NotRequired[str]
    nbar_pp_level: NotRequired[int]
    file: NotRequired[str]
    state: NotRequired[str]


_LABELS = {
    "Version": "version",
    "Publisher": "publisher",
    "NBAR Engine Version": "nbar_engine_version",
    "Creation time": "creation_time",
    "NBAR PP level": "nbar_pp_level",
    "File": "file",
    "State": "state",
}


def protocol_packs(lines: list[str]) -> dict[PackName, dict[PackVersion, ProtocolPack]]:
    """Keep each loaded version even when pack names repeat."""
    packs: dict[str, dict[str, ProtocolPack]] = {}
    name = None
    rows: list[str] = []
    for line in lines:
        if match := re.fullmatch(r"Name:\s+(.+)", line):
            if name:
                _add_pack(packs, name, rows)
            name = match[1]
            rows = []
        elif name:
            rows.append(line)
        else:
            raise ValueError(f"Expected protocol pack name: {line}")
    if not name:
        raise ValueError("Missing protocol pack")
    _add_pack(packs, name, rows)
    return packs


def _add_pack(
    packs: dict[str, dict[str, ProtocolPack]], name: str, rows: list[str]
) -> None:
    fields = read_fields(rows, _LABELS, {"nbar_pp_level"}, strict=True)
    version = str(fields.pop("version", ""))
    versions = packs.setdefault(name, {})
    if is_placeholder(name) or not version or version in versions:
        raise ValueError(f"Missing or duplicate pack version for {name}: {rows}")
    versions[version] = cast(ProtocolPack, fields)
