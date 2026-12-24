# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Explicit, project-specific assumptions for threat-aware audits."""

from dataclasses import dataclass
from enum import StrEnum, auto, unique
import re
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


@unique
class Fallibility(StrEnum):
    """Whether an element is assumed capable of failing."""

    YES = auto()
    NO = auto()
    UNKNOWN = auto()


@unique
class ThreatElementKind(StrEnum):
    """Generic kinds of elements classified by the auditor."""

    COMPONENT = auto()
    ELF = auto()
    TASK = auto()
    INPUT = auto()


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
class TaskAssignment:
    """An auditor-declared task-to-application relationship, not an observation."""

    task: str
    application: str

    def __post_init__(self) -> None:
        """Require nonempty task and application identifiers."""
        if any(
            not isinstance(value, str) or not value.strip()
            for value in (self.task, self.application)
        ):
            raise ValueError("task and application names must not be empty")


@dataclass(frozen=True)
class ThreatElement:
    """An identifiable project element and its explicit security assumptions."""

    identifier: int
    kind: ThreatElementKind
    name: str
    subtype: str
    origin: str
    trust: Trust | None
    controllability: Controllability | None
    fallibility: Fallibility = Fallibility.UNKNOWN
    parent: int | None = None
    path: str | None = None
    sha256: str | None = None

    def __post_init__(self) -> None:
        """Validate element identity, attributes and artifact provenance."""
        if type(self.identifier) is not int or self.identifier < 1:
            raise ValueError("invalid threat element identifier")
        if not isinstance(self.kind, ThreatElementKind):
            raise ValueError("invalid threat element kind")
        if any(
            not isinstance(value, str) or not value.strip() for value in (self.name, self.subtype)
        ):
            raise ValueError("threat element name and subtype must not be empty")
        if self.origin not in ("project", "auditor"):
            raise ValueError("invalid threat element origin")
        if self.kind == ThreatElementKind.COMPONENT:
            if self.trust is not None or self.controllability is not None:
                raise ValueError("component classifications belong to the component assumption")
        elif not isinstance(self.trust, Trust) or not isinstance(
            self.controllability, Controllability
        ):
            raise ValueError("invalid threat element classifications")
        if not isinstance(self.fallibility, Fallibility):
            raise ValueError("invalid threat element fallibility")
        if self.parent is not None and (type(self.parent) is not int or self.parent < 1):
            raise ValueError("invalid threat element parent")
        if self.kind == ThreatElementKind.ELF:
            if not isinstance(self.path, str) or not self.path:
                raise ValueError("ELF element requires a project artifact path")
            if self.sha256 is not None and (
                not isinstance(self.sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", self.sha256)
            ):
                raise ValueError("invalid ELF artifact digest")
        elif self.path is not None or self.sha256 is not None:
            raise ValueError("only ELF elements have artifact provenance")


@dataclass(frozen=True)
class ThreatModel:
    """One immutable revision of assumptions for an audit project."""

    model_id: str
    version: int
    name: str
    rtos: str
    components: tuple[ComponentAssumption, ...]
    tasks: tuple[TaskAssignment, ...] = ()
    declaration_name: str | None = None
    declaration_sha256: str | None = None
    elements: tuple[ThreatElement, ...] = ()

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
        if not isinstance(self.tasks, tuple) or not all(
            isinstance(task, TaskAssignment) for task in self.tasks
        ):
            raise ValueError("invalid task assignments")
        task_names = [task.task for task in self.tasks]
        if len(task_names) != len(set(task_names)):
            raise ValueError("duplicate task assignments")
        applications = {
            component.name for component in self.components if component.kind == "application"
        }
        if any(task.application not in applications for task in self.tasks):
            raise ValueError("task assignment requires a declared application")
        if (self.declaration_name is None) != (self.declaration_sha256 is None):
            raise ValueError("declaration name and digest must be supplied together")
        if self.declaration_name is not None and (
            not isinstance(self.declaration_name, str)
            or not self.declaration_name.strip()
            or not isinstance(self.declaration_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", self.declaration_sha256)
        ):
            raise ValueError("invalid declaration name or SHA-256 digest")
        if not isinstance(self.elements, tuple) or not all(
            isinstance(element, ThreatElement) for element in self.elements
        ):
            raise ValueError("invalid threat elements")
        elements = {element.identifier: element for element in self.elements}
        if len(elements) != len(self.elements):
            raise ValueError("duplicate threat element identifier")
        component_ids = {(component.kind, component.name) for component in self.components}
        for element in self.elements:
            if element.kind == ThreatElementKind.COMPONENT:
                if (
                    element.subtype,
                    element.name,
                ) not in component_ids or element.parent is not None:
                    raise ValueError("invalid component element")
            elif element.kind == ThreatElementKind.ELF and element.parent is None:
                raise ValueError("ELF element requires a component parent")
            elif element.parent is not None:
                parent = elements.get(element.parent)
                if parent is None or parent.kind != ThreatElementKind.COMPONENT:
                    raise ValueError("threat element requires a component parent")
                if element.kind == ThreatElementKind.INPUT:
                    raise ValueError("input elements cannot have a component parent")
        component_elements = [
            (element.subtype, element.name)
            for element in self.elements
            if element.kind == ThreatElementKind.COMPONENT
        ]
        if len(component_elements) != len(set(component_elements)):
            raise ValueError("duplicate component element")
        for kind in (ThreatElementKind.TASK, ThreatElementKind.INPUT):
            names = [element.name for element in self.elements if element.kind == kind]
            if len(names) != len(set(names)):
                raise ValueError("duplicate threat element name")
        assignments = {assignment.task: assignment.application for assignment in self.tasks}
        for element in self.elements:
            if element.kind != ThreatElementKind.TASK:
                continue
            parent = elements.get(element.parent) if element.parent is not None else None
            application = (
                parent.name if parent is not None and parent.subtype == "application" else None
            )
            if assignments.get(element.name) != application:
                raise ValueError("task element and application assignment disagree")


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
