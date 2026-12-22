"""Process boundaries and LSA tables shared by IOS OSPF database commands."""

import re
from typing import TypeVar

_Lsa = TypeVar("_Lsa")

_HEADER = re.compile(r"OSPF Router with (?:ID|id)\s*\((\S+)\)\s*\(Process ID (\d+)\)")


def split_processes(output: str) -> list[tuple[str, int, list[str]]]:
    """Keep each process's area and LSA lines together."""
    sections: list[tuple[str, int, list[str]]] = []
    processes: dict[int, list[str]] = {}
    current: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line or "#show " in line:
            continue
        if match := _HEADER.fullmatch(line):
            pid = int(match[2])
            if pid not in processes:
                processes[pid] = []
                sections.append((match[1], pid, processes[pid]))
            current = processes[pid]
        elif sections:
            current.append(line)
    if not sections:
        msg = "Missing OSPF process header"
        raise ValueError(msg)
    return sections


def add_lsa(
    lsas: dict[str, dict[str, _Lsa]], link_id: str, adv_router: str, entry: _Lsa
) -> None:
    """Merge repeated table rows only when all LSA fields agree."""
    routers = lsas.setdefault(link_id, {})
    if routers.setdefault(adv_router, entry) != entry:
        msg = (
            f"Conflicting LSA for link ID {link_id} and advertising router {adv_router}"
        )
        raise ValueError(msg)
