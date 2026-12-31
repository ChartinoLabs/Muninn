# Installation

## Requirements

Muninn requires Python 3.11 or later.

## Install from PyPI

```bash
pip install muninn-parsers
```

Or with [uv](https://docs.astral.sh/uv/):

```bash
uv add muninn-parsers
```

## Install from Source

```bash
git clone https://github.com/ChartinoLabs/Muninn.git
cd Muninn
pip install .
```

## Verify Installation

```python
import muninn

print(muninn.__version__)
```

## Dependencies

Muninn has minimal dependencies:

- [netutils](https://netutils.readthedocs.io/) - Network utility functions
- [pydantic-settings](https://docs.pydantic.dev/latest/concepts/pydantic_settings/) - Configuration management

## Install Footprint

Muninn is much smaller to install than Genie, whose parsers can't be installed without the rest of the framework:

| Install | Packages | Size on disk |
|---|---|---|
| `muninn-parsers` 0.20.0 | 9 | 57 MB |
| `genie` 26.11 | 58 | 345 MB |
| `genie` and `pyats` 26.11 | 100 | 410 MB |

Measured on 2026-12-31 with Python 3.12 on Linux x86_64. Package counts include dependencies, and sizes are for the `site-packages` directory of a new virtual environment:

```bash
uv venv --python 3.12 muninn-env
uv pip install --python muninn-env/bin/python muninn-parsers
uv pip list --python muninn-env/bin/python
du -sm muninn-env/lib/python3.12/site-packages
```
