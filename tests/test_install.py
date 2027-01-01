"""Packaging sanity: imports, version consistency, console script."""

from __future__ import annotations

import importlib
import pkgutil
import tomllib
from importlib.metadata import entry_points, version
from pathlib import Path

import probequill

ROOT = Path(__file__).resolve().parents[1]


def test_every_module_imports():
    names = [m.name for m in pkgutil.walk_packages(probequill.__path__, "probequill.")]
    assert len(names) >= 20
    for name in names:
        importlib.import_module(name)


def test_version_is_consistent():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["version"] == probequill.__version__ == version("probequill")


def test_console_script_registered():
    scripts = {ep.name: ep.value for ep in entry_points(group="console_scripts")}
    assert scripts.get("probequill") == "probequill.cli:run"
