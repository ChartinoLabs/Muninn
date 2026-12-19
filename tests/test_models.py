"""Generated Pydantic models must match the parsers they come from."""

import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from muninn.models.iosxe.show_ip_interface import ShowIpInterfaceModel

_TESTS = Path(__file__).parent
_SCRIPT = _TESTS.parent / "scripts" / "generate_models.py"
_MODELS = _TESTS.parent / "src" / "muninn" / "models"
_CASES = [
    (f"{path.parent.name}.{path.stem}", case)
    for path in sorted(_MODELS.glob("*/*.py"))
    for case in sorted((_TESTS / "parsers" / path.parent.name / path.stem).glob("*/"))
]


def test_models_are_up_to_date() -> None:
    """A schema change must be committed together with its regenerated model."""
    result = subprocess.run(
        [sys.executable, str(_SCRIPT), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    ("module", "case"), _CASES, ids=[f"{module}/{case.name}" for module, case in _CASES]
)
def test_model_matches_parser_output(module: str, case: Path) -> None:
    """The model keeps everything the parser returned and adds only nulls."""
    name = module.split(".")[1].title().replace("_", "") + "Model"
    model = getattr(importlib.import_module(f"muninn.models.{module}"), name)
    result = model.parse((case / "input.txt").read_text())
    expected = json.loads((case / "expected.json").read_text())
    assert result.model_dump(exclude_unset=True) == expected


def test_unreported_field_is_none() -> None:
    """An interface without an MTU line still has the field."""
    result = ShowIpInterfaceModel.parse(
        "GigabitEthernet4 is administratively down, line protocol is down\n"
        "  Internet protocol processing disabled\n"
    )
    assert result.interfaces["GigabitEthernet4"].mtu is None
    assert result.model_dump()["interfaces"]["GigabitEthernet4"]["mtu"] is None
