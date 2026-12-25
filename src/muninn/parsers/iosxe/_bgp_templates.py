"""Common IOS-XE peer template headers and configuration sections."""

import re
from collections.abc import Iterator
from typing import Annotated, TypedDict

from muninn.parsers.iosxe._bgp import NUMBER, bgp_lines, present
from muninn.schema import SchemaDoc

TemplateName = Annotated[str, SchemaDoc("BGP peer template name.")]


class TemplateHeader(TypedDict, total=False):
    """Template index and local and inherited policy masks."""

    index: int
    local_policy_mask: str
    inherited_policy_mask: str


_TEMPLATE = re.compile(rf"Template:\s*([^,]+),\s*index:\s*({NUMBER})\.?")
_MASKS = re.compile(r"Local policies:\s*(\S+),\s*Inherited polices:\s*(\S+)")


def template_blocks(output: str) -> Iterator[tuple[str, TemplateHeader, list[str]]]:
    """Split at each template and read its common header."""
    output = re.sub(r",\s*\n\s*(?=index:)", ", ", output)
    lines = [line.strip() for line in bgp_lines(output)]
    seen: set[str] = set()
    start = 0
    while start < len(lines):
        line = lines[start]
        if not seen and re.match(r"(?:\S+[>#]\s*)?show ip bgp template ", line, re.I):
            start += 1
            continue
        match = _TEMPLATE.fullmatch(line)
        if not match or match[1] in seen:
            raise ValueError(f"Invalid or duplicate BGP template: {line}")
        seen.add(match[1])
        header: TemplateHeader = {}
        if match[2].isdigit():
            header["index"] = int(match[2])
        start += 1
        if start < len(lines) and (pair := _MASKS.fullmatch(lines[start])):
            if present(pair[1]):
                header["local_policy_mask"] = pair[1]
            if present(pair[2]):
                header["inherited_policy_mask"] = pair[2]
            start += 1
        end = start
        while end < len(lines) and not lines[end].startswith("Template:"):
            end += 1
        yield match[1], header, lines[start:end]
        start = end
    if not seen:
        raise ValueError("No BGP templates found")


def sections(lines: list[str], title: str) -> Iterator[tuple[str, list[str]]]:
    """Yield each printed local or inherited section, including empty sections."""
    headings = {f"Locally configured {title}:", f"Inherited {title}:"}
    current: str | None = None
    rows: list[str] = []
    for line in lines:
        if line in headings:
            headings.remove(line)
            if current:
                yield current, rows
            current, rows = line, []
        elif current:
            rows.append(line)
        else:
            raise ValueError(f"Expected template section: {line}")
    if current:
        yield current, rows
