"""Parse Linux curl -V output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._shell_output import command_lines

if TYPE_CHECKING:
    from muninn.nulls.linux.curl_version import CurlVersionResultWithNulls

Library = Annotated[str, SchemaDoc("Library name from the curl version banner.")]


class CurlVersionResult(TypedDict):
    """curl build, linked libraries, and capabilities."""

    version: str
    platform: str
    libraries: dict[Library, str]
    backends: NotRequired[list[str]]
    release_date: NotRequired[str]
    protocols: NotRequired[list[str]]
    features: NotRequired[list[str]]


@register(OS.LINUX, "curl -V", doc_template="curl -V")
class CurlVersionParser(BaseParser[CurlVersionResult, "CurlVersionResultWithNulls"]):
    """Parse curl -V on Linux."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> CurlVersionResult:
        """Read the CLI output."""
        rows = command_lines(output, "curl -V")
        if not rows or not (
            banner := re.fullmatch(r"curl (\S+) \(([^)]+)\) (.+)", rows[0])
        ):
            raise ValueError(f"Invalid curl banner: {rows[:1]}")
        result = CurlVersionResult(version=banner[1], platform=banner[2], libraries={})
        for item in banner[3].split():
            if m := re.fullmatch(r"\(([^)]+)\)", item):
                result.setdefault("backends", []).append(m[1])
                continue
            name, separator, version = item.partition("/")
            if not separator or not name or not version or name in result["libraries"]:
                raise ValueError(rows[0])
            result["libraries"][name] = version
        for row in rows[1:]:
            label, sep, value = row.partition(": ")
            if not sep or label.lower().replace("-", "_") in result:
                raise ValueError(row)
            if label not in {"Release-Date", "Protocols", "Features"}:
                raise ValueError(row)
            if populated(value):
                result.update(
                    {
                        label.lower().replace("-", "_"): value
                        if label == "Release-Date"
                        else value.split()
                    }
                )
        return result
