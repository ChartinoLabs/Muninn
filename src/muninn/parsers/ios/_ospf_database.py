"""Process boundaries shared by IOS OSPF database commands."""

import re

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
