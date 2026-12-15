"""Shared IOS XR forwarding row and path decoding."""

import re
from typing import TypedDict

from muninn.os import OS
from muninn.utils import canonical_interface_name

PREFIX_ROW = re.compile(
    r"^\s*(?:\d+\s+)?\S+\s+(?P<prefix>[0-9a-fA-F:.]+/\d+)\s+"
    r"(?P<interface>\S+)\s+(?P<hop>\S+)\s+\d+\s*$"
)


TE_ROW = re.compile(r"^\s*(?:\d+\s+)?\S+\s+TE: (\d+)\s+(\S+)\s+(\S+)\s+\d+\s*$")


class PathDetails(TypedDict, total=False):
    """Attributes of an installed path, independent of its label."""

    priority: int
    weight: int
    mtu: int


def add_detail(line: str, path: PathDetails) -> None:
    """Read only the forwarding attributes, ignoring internal identifiers."""
    if match := re.search(r"Version: \d+, Priority: (\d+)", line):
        path["priority"] = int(match[1])
    elif match := re.search(r"Backup path idx: \d+, Weight: (\d+)", line):
        path["weight"] = int(match[1])
    elif match := re.search(r"MAC/Encaps: \S+, MTU: (\d+)", line):
        path["mtu"] = int(match[1])


def interface(name: str) -> str:
    """Expand abbreviated XR interface names."""
    return canonical_interface_name(name, os=OS.CISCO_IOSXR)


def unique_path(paths: dict[str, PathDetails], hop: str) -> PathDetails | None:
    """Retain path presence but omit ambiguous details for repeated next hops."""
    if hop in paths:
        paths[hop] = {}
        return None
    paths[hop] = {}
    return paths[hop]
