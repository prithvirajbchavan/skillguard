"""Configuration: severity weights, verdict thresholds, rule overrides (skillguard.toml)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .models import Severity

DEFAULT_WEIGHTS = {"info": 0.0, "low": 2.0, "medium": 6.0, "high": 15.0, "critical": 35.0}


@dataclass
class Config:
    weights: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    decay: float = 0.5  # n-th hit of the same rule counts weight * decay**(n-1)
    scale: float = 40.0  # score = 100 * (1 - exp(-raw / scale))
    block_score: int = 60
    review_score: int = 20
    disabled_rules: set[str] = field(default_factory=set)
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    ignore_paths: list[str] = field(default_factory=list)
    allow_domains: list[str] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: str | Path) -> Config:
        p = Path(path)
        try:
            data = tomllib.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ValueError(f"Config file not found: {p}") from exc
        except tomllib.TOMLDecodeError as exc:
            raise ValueError(f"Config file {p} is not valid TOML: {exc}") from exc
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict) -> Config:
        cfg = cls()
        weights = data.get("weights", {})
        for key, val in weights.items():
            if key not in DEFAULT_WEIGHTS:
                raise ValueError(f"Unknown severity in [weights]: {key!r}")
            cfg.weights[key] = float(val)
        scoring = data.get("scoring", {})
        cfg.decay = float(scoring.get("decay", cfg.decay))
        cfg.scale = float(scoring.get("scale", cfg.scale))
        cfg.block_score = int(scoring.get("block_score", cfg.block_score))
        cfg.review_score = int(scoring.get("review_score", cfg.review_score))
        if not 0 < cfg.decay <= 1 or cfg.scale <= 0:
            raise ValueError("[scoring] decay must be in (0,1] and scale must be > 0")
        rules = data.get("rules", {})
        cfg.disabled_rules = {str(r) for r in rules.get("disable", [])}
        for rid, sev in rules.get("severity", {}).items():
            cfg.severity_overrides[str(rid)] = Severity.parse(sev)
        cfg.ignore_paths = [str(p) for p in data.get("ignore", {}).get("paths", [])]
        cfg.allow_domains = [
            str(d).lower() for d in data.get("network", {}).get("allow_domains", [])
        ]
        return cfg


def load_config(path: str | Path | None) -> Config:
    """Load a config file, or look for ./skillguard.toml, or use defaults."""
    if path:
        return Config.from_file(path)
    default = Path("skillguard.toml")
    return Config.from_file(default) if default.is_file() else Config()
