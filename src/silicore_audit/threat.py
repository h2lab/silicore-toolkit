# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Explicit, project-specific assumptions for threat-aware audits."""

from dataclasses import dataclass
from enum import StrEnum, auto, unique
from types import MappingProxyType

from pyGdbToolkit.shared.rtos import ProjectDescription
from pyGdbToolkit.shared.rtos.camelot import NAME as CAMELOT
from pyGdbToolkit.shared.rtos.zephyr import NAME as ZEPHYR


@unique
class Trust(StrEnum):
    """Assumed trust, not an observation of component integrity."""

    TRUSTED = auto()
    UNTRUSTED = auto()
    UNKNOWN = auto()


@unique
class Controllability(StrEnum):
    """Assumed attacker control, independent of the trust classification."""

    CONTROLLED = auto()
    NOT_CONTROLLED = auto()
    UNKNOWN = auto()


@dataclass(frozen=True)
class RtosSecurityProperties:
    """RTOS-specific defaults used when constructing an audit assumption."""

    name: str
    trusted_component_kinds: tuple[str, ...]


RTOS_SECURITY_PROPERTIES = MappingProxyType(
    {
        CAMELOT: RtosSecurityProperties(CAMELOT, ("kernel",)),
        ZEPHYR: RtosSecurityProperties(ZEPHYR, ("kernel",)),
    }
)


@dataclass(frozen=True)
class ComponentAssumption:
    """Trust and control assumptions for one declared software component."""

    name: str
    kind: str
    trust: Trust
    controllability: Controllability

    def __post_init__(self) -> None:
        """Reject ambiguous identities and unsupported classifications."""
        if any(not isinstance(value, str) or not value.strip() for value in (self.name, self.kind)):
            raise ValueError("component name and kind must not be empty")
        if not isinstance(self.trust, Trust) or not isinstance(
            self.controllability, Controllability
        ):
            raise ValueError("invalid component trust or controllability")


@dataclass(frozen=True)
class ThreatModel:
    """One immutable revision of assumptions for an audit project."""

    model_id: str
    version: int
    name: str
    rtos: str
    components: tuple[ComponentAssumption, ...]

    def __post_init__(self) -> None:
        """Validate identity, revision and distinct component assumptions."""
        if any(
            not isinstance(value, str) or not value.strip()
            for value in (self.model_id, self.name, self.rtos)
        ):
            raise ValueError("threat model identity, name and RTOS must not be empty")
        if type(self.version) is not int or self.version < 1:
            raise ValueError("threat model version must be a positive integer")
        if not isinstance(self.components, tuple) or not all(
            isinstance(component, ComponentAssumption) for component in self.components
        ):
            raise ValueError("invalid component assumptions")
        identities = [(component.kind, component.name) for component in self.components]
        if len(identities) != len(set(identities)):
            raise ValueError("duplicate component assumptions")


def project_threat_model(
    model_id: str,
    name: str,
    rtos: str,
    project: ProjectDescription,
    *,
    compromised_applications: bool = False,
) -> ThreatModel:
    """Create initial assumptions from a declared RTOS project.

    Parameters
    ----------
    model_id : str
        Stable identifier for subsequent revisions.
    name : str
        Auditor-facing model name.
    rtos : str
        RTOS identifier with known security properties.
    project : ProjectDescription
        Declared software components, not proof of the running image.
    compromised_applications : bool
        Assume declared applications are attacker-controlled. This does not
        infer the identity or compromise of individual runtime tasks.

    Returns
    -------
    ThreatModel
        Initial revision; unspecified components remain unknown.

    Raises
    ------
    ValueError
        If the RTOS or model is invalid.
    """
    properties = RTOS_SECURITY_PROPERTIES.get(rtos)
    if properties is None:
        raise ValueError(f"Unsupported RTOS security properties: {rtos}")
    if type(compromised_applications) is not bool:
        raise ValueError("compromised_applications must be a boolean")
    components = []
    for component in project.components:
        trust = Trust.UNKNOWN
        control = Controllability.UNKNOWN
        if component.kind in properties.trusted_component_kinds:
            trust = Trust.TRUSTED
        elif compromised_applications and component.kind == "application":
            trust = Trust.UNTRUSTED
            control = Controllability.CONTROLLED
        components.append(ComponentAssumption(component.name, component.kind, trust, control))
    return ThreatModel(model_id, 1, name, rtos, tuple(components))
