"""Campaign plans: a session, a target and settings in one JSON file.

The FlipCTL app starts campaigns from plans, so nobody types an address on a D-pad and the target
is always one the owner wrote down on purpose::

    {"name": "Camera RTSP", "session": "camera.pcap", "target": "192.168.1.40:554",
     "probe": "session", "rate": 10, "timeout": 0.5}

``session`` is relative to the plan file. ``name`` (default: the file name) and ``probe``
(default: ``session``) are optional, and every other key is a ``Settings`` field. Without a
``seed``, each campaign gets a random one.

A plan with ``inline`` is for an inline campaign, on the target's live traffic. Its value is the
address this device takes on the bridge::

    {"name": "Camera, live", "target": "192.168.1.40:554", "inline": "192.168.1.250/24", "every": 20}

Such a plan needs a ``session`` only for the session probe (its default probe is ``connect``),
``transport`` says ``udp`` when there is no session to tell, and ``ports`` names the two Ethernet
ports when they aren't ``end0`` and ``end1``.
"""

from __future__ import annotations

import dataclasses
import json
import secrets
from dataclasses import dataclass
from pathlib import Path

from .campaign import Settings
from .probe import make_probe
from .relay import link_address
from .session import Session, load_session
from .target import Target

_SETTINGS = {field.name for field in dataclasses.fields(Settings)}


class PlanError(ValueError):
    """A plan file can't be used."""


@dataclass(frozen=True)
class Plan:
    path: Path
    name: str
    session: Session | None  # an inline plan may have none
    target: Target
    probe: str
    settings: dict  # Settings fields from the file; see ``make_settings``
    inline: str = ""  # this device's address on the bridge; empty for a plan that replays its session
    ports: tuple[str, ...] = ("end0", "end1")

    def make_settings(self, **defaults: object) -> Settings:
        """The settings for one campaign: the plan's, then ``defaults`` for what the plan leaves
        out, and a fresh random seed unless the plan fixes one."""
        return Settings(**{"seed": secrets.randbits(32), **defaults, **self.settings})


def load_plan(path: str | Path) -> Plan:
    path = Path(path)
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as error:
        raise PlanError(f"{path.name}: {error}") from None
    if not isinstance(obj, dict) or "target" not in obj or not {"session", "inline"} & set(obj):
        raise PlanError(f'{path.name}: a plan needs "target", and "session" or "inline"')
    unknown = set(obj) - {"name", "session", "target", "probe", "inline", "transport", "ports"} - _SETTINGS
    if unknown:
        raise PlanError(f"{path.name}: unknown keys {', '.join(sorted(unknown))}")
    inline = str(obj.get("inline", ""))
    ports = obj.get("ports", ["end0", "end1"])
    settings = {key: value for key, value in obj.items() if key in _SETTINGS}
    try:
        address = Target.parse(str(obj["target"]))
        session = None
        if "session" in obj:
            session = load_session(path.parent / str(obj["session"]), port=address.port)
        transport = str(obj.get("transport", session.transport if session else "tcp"))
        target = dataclasses.replace(address, transport=transport)
        probe = str(obj.get("probe", "session" if session else "connect"))
        # All of it is checked now, so a plan that is listed can also start.
        if session is not None and session.transport != transport:
            raise ValueError(f"the session is {session.transport} but the transport is {transport}")
        make_probe(probe, target, session, Settings(**settings).timeout)
        if "inline" in obj:
            link_address(inline, target)
        if not (isinstance(ports, list) and len(ports) == 2 and all(isinstance(port, str) for port in ports)):
            raise ValueError('"ports" must name two ports')
    except (ValueError, TypeError, OverflowError, RecursionError, OSError) as error:
        raise PlanError(f"{path.name}: {error}") from None
    return Plan(path, str(obj.get("name", path.stem)), session, target, probe, settings, inline, tuple(ports))


def load_plans(directory: str | Path) -> tuple[list[Plan], list[str]]:
    """Every ``*.json`` plan in ``directory``, sorted by name, and an error line per bad file."""
    plans, errors = [], []
    for path in sorted(Path(directory).glob("*.json")):
        try:
            plans.append(load_plan(path))
        except PlanError as error:
            errors.append(str(error))
    return sorted(plans, key=lambda plan: plan.name.lower()), errors
