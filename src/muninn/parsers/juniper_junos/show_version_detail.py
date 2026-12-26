"""Parser for 'show version detail' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._chassis import check_new, lines
from .show_version import ShowVersionParser, ShowVersionResult

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_version_detail import (
        ShowVersionDetailResultWithNulls,
    )


ProgramName = Annotated[str, SchemaDoc("Name of a program or action package.")]


class Build(TypedDict):
    """One release and its build provenance."""

    release: str
    built_by: str
    built_on: str


class Smartd(TypedDict):
    """SMART monitoring daemon version and build banner."""

    version: str
    date: str
    revision: str
    platform: str
    build: str
    copyright: NotRequired[str]


class ShowVersionDetailResult(ShowVersionResult):
    """Version details including kernel and per-program builds."""

    kernel: NotRequired[str]
    builds: NotRequired[dict[ProgramName, list[Build]]]
    smartd: NotRequired[Smartd]


_BUILD = re.compile(r"(\S+) release (\S+) built by (\S+) on (.+)")
_SMARTD = re.compile(r"smartd (\S+) (\S+) (\S+) \[([^]]+)\] (.+)")


def _detail(result: ShowVersionDetailResult, row: str) -> None:
    if match := _BUILD.fullmatch(row):
        builds = result.setdefault("builds", {}).setdefault(match[1], [])
        builds.append(Build(release=match[2], built_by=match[3], built_on=match[4]))
    elif match := re.fullmatch(r"KERNEL (.+) built", row):
        check_new(result, "kernel", row)
        result["kernel"] = match[1]
    elif match := _SMARTD.fullmatch(row):
        check_new(result, "smartd", row)
        result["smartd"] = Smartd(
            version=match[1],
            date=match[2],
            revision=match[3],
            platform=match[4],
            build=match[5],
        )
    elif row.startswith("Copyright ") and "smartd" in result:
        check_new(result["smartd"], "copyright", row)
        result["smartd"]["copyright"] = row
    else:
        raise ValueError(f"Invalid build row: {row}")


@register(OS.JUNIPER_JUNOS, "show version detail no-forwarding")
@register(OS.JUNIPER_JUNOS, "show version detail")
class ShowVersionDetailParser(
    BaseParser[ShowVersionDetailResult, "ShowVersionDetailResultWithNulls"]
):
    """Parse 'show version detail' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVersionDetailResult:
        """Parse the CLI output."""
        rows = lines(output, r"show version detail(?: no-forwarding)?")
        start = next(
            (
                i
                for i, row in enumerate(rows)
                if row.startswith("KERNEL ")
                or _BUILD.fullmatch(row)
                or _SMARTD.fullmatch(row)
            ),
            len(rows),
        )
        result = cast(
            ShowVersionDetailResult, ShowVersionParser.parse_version_lines(rows[:start])
        )
        for row in rows[start:]:
            _detail(result, row.strip())
        return result
