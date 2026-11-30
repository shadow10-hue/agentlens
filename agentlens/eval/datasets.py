"""Jeux de référence versionnés (YAML).

La version effective d'un jeu = ``<version déclarée>+<sha256 du contenu, 12 car.>`` : toute
modification du fichier change l'empreinte, ce qui rend les comparaisons de régression traçables.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..config import ROOT

DATASETS_DIR = ROOT / "datasets"


@dataclass
class Case:
    id: str
    input: str
    expect: dict[str, Any] = field(default_factory=dict)
    rubric: str = ""
    reference: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass
class Dataset:
    name: str
    agent: str
    version: str
    cases: list[Case]
    path: Path

    @property
    def fingerprint(self) -> str:
        return f"{self.version}+{hashlib.sha256(self.path.read_bytes()).hexdigest()[:12]}"


def load_dataset(path_or_name: str | Path) -> Dataset:
    p = Path(path_or_name)
    if not p.exists():
        p = DATASETS_DIR / f"{path_or_name}.yaml"
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    cases = [Case(**c) for c in data["cases"]]
    ids = [c.id for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError(f"identifiants de cas dupliqués dans {p}")
    return Dataset(name=data["name"], agent=data["agent"], version=str(data["version"]), cases=cases, path=p)


def datasets_for(agent: str) -> list[Dataset]:
    return [d for d in (load_dataset(p) for p in sorted(DATASETS_DIR.glob("*.yaml"))
                        if not p.name.startswith("judge_")) if d.agent == agent]
