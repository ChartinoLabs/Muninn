"""Parse IOS-XE MPLS end-of-stack choices."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, is_placeholder
from ._mpls import NUMBER, PLACEHOLDER, MplsLines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_mpls_fp_active_eos import (
        ShowPlatformSoftwareMplsFpActiveEosResultWithNulls,
    )


ChoiceId = Annotated[str, SchemaDoc("EOS choice identifier.")]


class EosChoice(TypedDict, total=False):
    """Parallel type and index lists preserve the CLI path order."""

    number_of_paths: int
    next_object_types: list[str]
    next_object_indices: list[str]
    aom_id: int
    cpp_handle: str
    cpp_status: str
    flags: int


class ShowPlatformSoftwareMplsFpActiveEosResult(TypedDict):
    """Reported entry count and choices indexed by their hexadecimal ID."""

    number_of_entries: NotRequired[int]
    choices: dict[ChoiceId, EosChoice]


_CHOICE = rf"EOS Choice (0x[\da-fA-F]+), Number of paths:\s*{NUMBER}"
_DETAIL = rf"aom id:\s*{NUMBER}, CPP handle:\s*({CELL}) \((.+)\), flags:\s*{NUMBER}"
_OBJECTS = rf"({PLACEHOLDER}|[^,\s]+(?:,\s*[^,\s]+)*)"


def _choice(lines: MplsLines, header: re.Match[str]) -> EosChoice:
    entry = EosChoice()
    if header[2]:
        entry["number_of_paths"] = int(header[2])
    types = lines.accept(rf"Next Object Type:\s*{_OBJECTS}")
    indices = lines.accept(rf"Next Object Index:\s*{_OBJECTS}")
    if types and not is_placeholder(types[1]):
        entry["next_object_types"] = re.split(r",\s*", types[1])
    if indices and not is_placeholder(indices[1]):
        entry["next_object_indices"] = re.split(r",\s*", indices[1])
    if detail := lines.accept(_DETAIL):
        _set_detail(entry, detail)
    return entry


def _set_detail(entry: EosChoice, detail: re.Match[str]) -> None:
    if detail[1]:
        entry["aom_id"] = int(detail[1])
    if not is_placeholder(detail[2]):
        entry["cpp_handle"] = detail[2]
    if not is_placeholder(detail[3]):
        entry["cpp_status"] = detail[3]
    if detail[4]:
        entry["flags"] = int(detail[4])


@register(OS.CISCO_IOSXE, "show platform software mpls fp active eos")
class ShowPlatformSoftwareMplsFpActiveEosParser(
    BaseParser[
        ShowPlatformSoftwareMplsFpActiveEosResult,
        "ShowPlatformSoftwareMplsFpActiveEosResultWithNulls",
    ]
):
    """Parse MPLS end-of-stack choices."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareMplsFpActiveEosResult:
        """Read the announced count and each EOS choice block."""
        lines = MplsLines("\n".join(cli_lines(output)))
        total = lines.take(rf"Number of EOS Choice entries:\s*{NUMBER}")
        result = ShowPlatformSoftwareMplsFpActiveEosResult(choices={})
        if total[1]:
            result["number_of_entries"] = int(total[1])
        while lines.line:
            header = lines.take(_CHOICE)
            add(result["choices"], header[1], _choice(lines, header), header[0])
        if not result["choices"]:
            raise ValueError("Missing EOS choice entries")
        return result
