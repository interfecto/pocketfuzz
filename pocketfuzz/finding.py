"""Findings: what made the target fail, saved so it can be replayed and reported.

A finding directory holds ``finding.json`` (what happened, the cases that led up to it, the probe
log and the probe settings) and ``session.json`` (the unchanged session), so it can be replayed on
its own. An inline finding's cases are changed packets, and it has a session only when its probe
replays one.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .mutate import Case, Change
from .session import Session
from .target import NO_REPLY, REFUSED, UNREACHABLE, Target

#: What a confirmed probe failure means, as (kind, label).
KINDS = {
    REFUSED: ("service-died", "service died, host alive"),
    UNREACHABLE: ("host-gone", "host gone"),
    NO_REPLY: ("hang", "service hangs"),
}


@dataclass
class Finding:
    number: int
    state: str  # the probe state that confirmed the failure; a key of KINDS
    target: Target
    seed: int
    found_at: float  # Unix time
    cases: list[Case | Change]  # oldest first; the last one reached the target just before it failed
    probe: str  # the probe and its settings, to replay the finding the same way
    timeout: float
    down_after: float
    probes: list[dict] = field(default_factory=list)  # the probe log, from the first failed probe on
    back_after: float | None = None  # seconds the target was down, if it came back by itself

    @property
    def kind(self) -> str:
        return KINDS[self.state][0]

    @property
    def label(self) -> str:
        label = KINDS[self.state][1]
        if self.back_after is not None:
            label += f", back after {self.back_after:.1f} s"
        return label

    @property
    def trigger(self) -> Case | Change | None:
        return self.cases[-1] if self.cases else None

    def to_json(self) -> dict:
        return {
            "number": self.number,
            "kind": self.kind,
            "label": self.label,
            "state": self.state,
            "target": str(self.target),
            "transport": self.target.transport,
            "seed": self.seed,
            "found_at": self.found_at,
            "back_after": self.back_after,
            "cases": [case.to_json() for case in self.cases],
            "probe": self.probe,
            "timeout": self.timeout,
            "down_after": self.down_after,
            "probes": self.probes,
        }

    @classmethod
    def from_json(cls, obj: dict) -> Finding:
        return cls(
            number=obj["number"],
            state=obj["state"],
            target=Target.parse(obj["target"], obj["transport"]),
            seed=obj["seed"],
            found_at=obj["found_at"],
            cases=[(Change if "before" in case else Case).from_json(case) for case in obj["cases"]],
            probe=obj["probe"],
            timeout=obj["timeout"],
            down_after=obj["down_after"],
            probes=obj["probes"],
            back_after=obj["back_after"],
        )


def finding_dir(findings_root: Path, finding: Finding) -> Path:
    return findings_root / f"{finding.number:03d}-{finding.kind}"


def save_finding(directory: Path, finding: Finding, session: Session | None) -> None:
    """Writes the finding into ``directory``. Each file is replaced in one step, so a reader
    never sees half a file."""
    directory.mkdir(parents=True, exist_ok=True)
    if session is not None:
        _write_json(directory / "session.json", session.to_json())
    _write_json(directory / "finding.json", finding.to_json())


def load_finding(directory: str | Path) -> tuple[Finding, Session | None]:
    directory = Path(directory)
    try:
        finding = Finding.from_json(json.loads((directory / "finding.json").read_text(encoding="utf-8")))
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"{directory / 'finding.json'} is not a pocketfuzz finding ({error!r})") from None
    saved = directory / "session.json"
    if saved.exists() or any(isinstance(case, Case) for case in finding.cases):  # those need it
        return finding, Session.from_json(json.loads(saved.read_text(encoding="utf-8")))
    return finding, None


def _write_json(path: Path, obj: object) -> None:
    partial = path.with_name(path.name + ".partial")
    partial.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    os.replace(partial, path)
