"""Check physical port substitutions against the complete parsed fixture."""

import json
import re
from pathlib import Path

import pytest

from muninn.os import OS
from muninn.runtime import Muninn
from muninn.utils import canonical_interface_name

_SHORT = "Gi Te Et Fa Fi Tw Twe Fo Fou Hu Ap".split()
_LONG = (
    "GigabitEthernet TenGigabitEthernet Ethernet FastEthernet FiveGigabitEthernet "
    "TwoGigabitEthernet TwentyFiveGigE FortyGigabitEthernet FourHundredGigE "
    "HundredGigE AppGigabitEthernet FourHundredGigabitEthernet HundredGigabitEthernet"
).split()
_PORT = re.compile(
    rf"(?<![\w-])({'|'.join(_SHORT + _LONG)})"
    # Fixed-width columns can truncate a port after a slash (OSPF TI-LFA).
    r"( ?\d+(?:/\d+)*(?:[.:]\d+|/)?)(?![\w/.-])( *)"
)


def _swap(match: re.Match[str], source: str, target: str) -> str:
    """Preserve column positions where padding permits."""
    prefix, number, padding = match.groups()
    if prefix != source:
        return match[0]
    width = len(padding) + len(source) - len(target)
    if len(padding) > 1 and width > 0:
        padding = " " * width
    return target + number + padding


def _canonical(prefix: str) -> str:
    return canonical_interface_name(prefix + "1", os=OS.CISCO_IOS).removesuffix("1")


def test_physical_ports(runtime: Muninn, ios_fixture: tuple[str, str, Path]) -> None:
    """Undo each substitution in keys and values, leaving unrelated names intact."""
    platform, command, folder = ios_fixture
    raw = (folder / "input.txt").read_text()
    base = json.dumps(runtime.parse(platform, command, raw))
    occupied = {m[1] for m in _PORT.finditer(base)}
    for source in sorted({m[1] for m in _PORT.finditer(raw)}):
        for target in _SHORT if source in _SHORT else _LONG:
            # Never merge distinct ports or rename an existing alias in the result.
            if source == target or {target, _canonical(target)} & occupied:
                continue
            swapped = _PORT.sub(lambda m, s=source, t=target: _swap(m, s, t), raw)
            result = json.dumps(runtime.parse(platform, command, swapped))
            undo = {target: source, _canonical(target): _canonical(source)}
            pattern = rf"(?<![\w-])({'|'.join(undo)})(?= ?\d)"
            restored = re.sub(pattern, lambda m, names=undo: names[m[1]], result)
            assert json.loads(restored) == json.loads(base), (source, target)


@pytest.mark.parametrize(
    "prefix", ["Port-channel", "Virtual-Access", "Wlan-GigabitEthernet"]
)
def test_wrapped_cdp(runtime: Muninn, prefix: str) -> None:
    """Change only the Multilink ports in the wrapped fixture."""
    folder = Path(__file__).parent / "iosxe/show_cdp_neighbors/001_all_wrapped"
    raw = (folder / "input.txt").read_text().replace("Multilink", prefix)
    expected = (folder / "expected.json").read_text().replace("Multilink", prefix)
    assert runtime.parse("iosxe", "show cdp neighbors", raw) == json.loads(expected)


@pytest.mark.parametrize("prefix", ["Tw", "Twe", "Ap", "Fi"])
def test_wrapped_lldp(runtime: Muninn, prefix: str) -> None:
    """Change both ports, including the one glued to the device ID."""
    folder = Path(__file__).parent / "ios/show_lldp_neighbors/003_wrapped_device_name"
    raw = (folder / "input.txt").read_text().replace("Gi", prefix)
    expected = (
        (folder / "expected.json")
        .read_text()
        .replace("GigabitEthernet", _canonical(prefix))
    )
    assert runtime.parse("ios", "show lldp neighbors", raw) == json.loads(expected)


def test_cdp_detail_five_gigabit(runtime: Muninn) -> None:
    """Substitute Fi for GigabitEthernet on both sides of the existing links."""
    folder = (
        Path(__file__).parent / "ios/show_cdp_neighbors_detail/001_multiple_neighbors"
    )
    raw = (folder / "input.txt").read_text().replace("GigabitEthernet", "Fi")
    expected = (
        (folder / "expected.json")
        .read_text()
        .replace("GigabitEthernet", "FiveGigabitEthernet")
    )
    assert runtime.parse("ios", "show cdp neighbors detail", raw) == json.loads(
        expected
    )


def test_lldp_full_width_device_id(runtime: Muninn) -> None:
    """Use the review probe's full-width Polycom ID in the mixed fixture."""
    folder = Path(__file__).parent / "ios/show_lldp_neighbors/002_mixed_capabilities"
    raw = (
        (folder / "input.txt")
        .read_text()
        .replace("Polycom VVX 500     Gi1/0/2", "Polycom VVX 500 abcdGi1/0/2")
    )
    expected = (
        (folder / "expected.json")
        .read_text()
        .replace("Polycom VVX 500", "Polycom VVX 500 abcd")
    )
    assert runtime.parse("iosxe", "show lldp neighbors", raw) == json.loads(expected)


@pytest.mark.parametrize("detail", [False, True], ids=["summary", "detail"])
@pytest.mark.parametrize(
    ("port", "expected"),
    [
        *(
            (name, name)
            for name in (
                "F1",
                "B5",
                "T1",
                "ge1",
                "GE1",
                "XGE1",
                "FE1",
                "GE0/0/1",
                "swp1",
                "eno1",
                "xe-0/0/1",
                "1/1/1",
                "0012.7fff.04d7",
            )
        ),
        ("mgmt0", "Management0"),
        ("eth0", "Ethernet0"),
        ("gi1", "GigabitEthernet1"),
        ("te1", "TenGigabitEthernet1"),
        ("lo0", "Loopback0"),
        ("Tw1", "TwoGigabitEthernet1"),
        ("Twe1", "TwentyFiveGigE1"),
        ("Ap1", "AppGigabitEthernet1"),
        ("Fi1", "FiveGigabitEthernet1"),
        ("Fou1", "FourHundredGigabitEthernet1"),
    ],
)
def test_lldp_remote_ports(
    runtime: Muninn, detail: bool, port: str, expected: str
) -> None:
    """Change only the remote ID, checking detail fallback keys as well."""
    root = Path(__file__).parent / "ios"
    if detail:
        folder = root / "show_lldp_neighbors_detail/002_not_advertised_fields"
        raw = (
            (folder / "input.txt")
            .read_text()
            .replace("Port id: g2", "Port id: " + port)
        )
        result = (
            (folder / "expected.json").read_text().replace('"g2"', json.dumps(expected))
        )
        command = "show lldp neighbors detail"
    else:
        folder = root / "show_lldp_neighbors/003_wrapped_device_name"
        raw = (folder / "input.txt").read_text().replace("Gi0/0", port)
        result = (
            (folder / "expected.json")
            .read_text()
            .replace("GigabitEthernet0/0", expected)
        )
        command = "show lldp neighbors"
    assert runtime.parse("iosxe", command, raw) == json.loads(result)
