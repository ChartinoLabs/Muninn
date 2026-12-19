"""Compare the three ways to get a result, on large synthetic outputs.

Prints the Markdown tables in docs/user-guide/output-strategies.md. Each measurement
runs in its own process and the median is reported. The full run takes a while and
needs about 4 GB of memory; ``--scale 0.01`` is enough to check that it works.
"""

import argparse
import gc
import json
import re
import resource
import statistics
import subprocess
import sys
import time
import types
from pathlib import Path
from typing import Any

import generate_schemas

from muninn import BaseParser, Muninn
from muninn.nulls import fill_nulls

FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "parsers"
STRATEGIES = ("parse", "parse_with_nulls", "pydantic")


def _ip(i: int) -> str:
    return f"{1 + (i >> 24) % 200}.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}"


def _prefix(i: int) -> str:
    return f"{1 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24"


def _nat(count: int) -> str:
    header = "Pro Inside global  Inside local  Outside local  Outside global\n"
    return header + "".join(
        f"tcp {_ip(i)}:{1024 + i % 60000}  10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}"
        f":{1024 + i % 60000}  198.51.100.{i % 250}:443  198.51.100.{i % 250}:443\n"
        for i in range(count)
    )


def _routes(count: int) -> str:
    return "Gateway of last resort is not set\n\n" + "".join(
        f"B        {_prefix(i)} [20/0] via 10.{i % 200}.0.1, 1w4d\n"
        for i in range(count)
    )


def _bgp(count: int) -> str:
    fixture = FIXTURES / "iosxe" / "show_ip_bgp" / "001_basic" / "input.txt"
    return fixture.read_text().split(" *>")[0] + "".join(
        f" *>  {_prefix(i):<16} 10.10.10.2               0             0 "
        f"{100 + i % 60000} 3356 {1000 + i % 5000} i\n"
        for i in range(count)
    )


def _interfaces(count: int) -> str:
    fixture = FIXTURES / "cisco_iosxr" / "show_interfaces" / "001_basic" / "input.txt"
    header = re.compile(r"^\S+(?= is .*line protocol)", re.MULTILINE)
    text = fixture.read_text()
    starts = [match.start() for match in header.finditer(text)]
    blocks = [text[a:b] for a, b in zip(starts, [*starts[1:], len(text)], strict=True)]
    return "".join(
        header.sub(f"TenGigE0/0/0/{i % 48}.{i}", blocks[i % len(blocks)])
        for i in range(count)
    )


# OS, command, entries, output
CASES = (
    ("iosxe", "show ip nat translations", 1_000_000, _nat),
    ("iosxe", "show ip route", 1_000_000, _routes),
    ("iosxe", "show ip bgp", 1_000_000, _bgp),
    ("iosxr", "show interfaces", 10_000, _interfaces),
)


def _model(parser: type[BaseParser[object, object]]) -> Any:  # noqa: ANN401
    """Build the Pydantic model in memory, for parsers outside the pilot."""
    source = generate_schemas.ModelsWriter(sys.modules[parser.__module__]).source()
    generated = types.ModuleType("generated")
    sys.modules["generated"] = generated
    exec(source, generated.__dict__)
    return getattr(generated, parser.__name__.removesuffix("Parser") + "Model")


def _size(root: object) -> int:
    """Return the memory held by a result, counting shared objects once."""
    seen: set[int] = set()
    stack, total = [root], 0
    while stack:
        item = stack.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        total += sys.getsizeof(item)
        if isinstance(item, dict):
            stack += [*item, *item.values()]
        elif isinstance(item, (list, set)):
            stack += item
        elif hasattr(item, "__pydantic_fields_set__"):
            stack += [item.__dict__, item.__pydantic_fields_set__]
    return total


def measure(case: int, strategy: str, scale: float) -> dict[str, float]:
    """Measure one strategy on one command in this process."""
    os, command, count, build = CASES[case]
    runtime = Muninn()
    runtime.load_builtin_parsers()
    (candidate,) = runtime.registry.get_parser_candidates(os, command)
    parser = candidate.parser_cls
    schema = parser.result_schema()
    model = _model(parser) if strategy == "pydantic" else None
    raw = build(int(count * scale))
    gc.collect()

    start = time.perf_counter()
    result: Any = parser.parse(raw)
    parsed = time.perf_counter()
    if model:
        result = model.model_validate(result)
    elif strategy == "parse_with_nulls":
        result = fill_nulls(result, schema)
    done = time.perf_counter()

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    data = result.model_dump(mode="json") if model else result
    return {
        "parse": parsed - start,
        "added": done - parsed,
        "memory": _size(result) / 1e6,
        "peak": peak,
        "json": len(json.dumps(data, separators=(",", ":"))) / 1e6,
    }


def _median(case: int, strategy: str, scale: float, runs: int) -> dict[str, float]:
    command = [sys.executable, __file__, "--one", str(case), strategy]
    samples = [
        json.loads(
            subprocess.run(
                [*command, "--scale", str(scale)],
                check=True,
                stdout=subprocess.PIPE,
            ).stdout
        )
        for _ in range(runs)
    ]
    return {key: statistics.median(s[key] for s in samples) for key in samples[0]}


def main() -> None:
    """Print one table per command."""
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--scale", type=float, default=1.0, help="multiply entry counts")
    cli.add_argument("--runs", type=int, default=3, help="runs per measurement")
    cli.add_argument("--one", nargs=2, help=argparse.SUPPRESS)
    args = cli.parse_args()
    if args.one:
        print(json.dumps(measure(int(args.one[0]), args.one[1], args.scale)))  # noqa: T201
        return
    for case, (os, command, count, _) in enumerate(CASES):
        lines = [
            f"**{os} `{command}`, {int(count * args.scale):,} entries**\n",
            "| Strategy | Parse | Added | Result in memory | Peak process | JSON |",
            "|---|---|---|---|---|---|",
        ]
        for strategy in STRATEGIES:
            r = _median(case, strategy, args.scale, args.runs)
            lines.append(
                f"| `{strategy}` | {r['parse']:.1f} s | {r['added']:.2f} s "
                f"| {r['memory']:,.0f} MB | {r['peak']:,.0f} MB | {r['json']:,.0f} MB |"
            )
        print("\n".join(lines), end="\n\n", flush=True)  # noqa: T201


if __name__ == "__main__":
    main()
