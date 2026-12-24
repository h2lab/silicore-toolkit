# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""User-interface independent lifecycle of one agent conversation over pyGdbServer."""

import asyncio
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from functools import partial
import json
import math
import os
from pathlib import Path
from typing import Self
from uuid import uuid4

from ..audit import AuditContext, AuditContextManager
from ..analysis import AnalysisProvider
from ..firmware import FirmwareWorkspace
from ..metrics import MetricsRecorder, estimated_tokens
from ..project_firmware import project_firmware_functions
from ..camelot import project_camelot_exchange
from ..projects import SavedProject
from .approval import AuditorApprover
from .confidentiality import TEST_DATA_WARNING, Redactor
from .context import RpcRequester, fetch_target_context
from .contracts import JsonObject, TargetContext, ToolDefinition
from .gateway import ToolGateway
from .instructions import agent_instructions
from .knowledge import KnowledgeClient
from .orchestrator import (
    AgentBudget,
    AgentEvent,
    AgentGeneration,
    AgentNotice,
    AgentOrchestrator,
    AgentSink,
    AgentText,
    AgentToolResults,
    OrchestratorError,
    RunOutcome,
)
from .policy import ProtectionPolicy
from .project.details import project_details
from .project.elf import ElfError, ElfInspector
from .provider import (
    AuthenticationState,
    LlmProvider,
    ModelCatalogue,
    ProviderStatus,
    ProviderUsage,
    UsageReporter,
)
from .recollection import MIN_RECOLLECTION_CHARS, build_recollection
from .skills import SkillBrowser, SkillError
from .store import ContextStore, HistoryEntry, StoreError, StoredSession
from .sources import SourceBrowser, SourceError
from .tools import ToolCatalogue

_READY = {AuthenticationState.AUTHENTICATED, AuthenticationState.NOT_REQUIRED}
_HISTORY_PAGE = 1000
_MAX_RECALLED_ENTRIES = 4096
# Settings fields granting source disclosure, and the provider each one applies to.
_SOURCE_CONSENTS = {
    "copilot_allow_project_sources": "github-copilot",
    "openai_allow_project_sources": "openai",
}
_SOURCE_DISCLOSURES = {
    "github-copilot": ("GitHub Copilot", "--copilot-allow-project-sources"),
    "openai": ("the OpenAI-compatible endpoint", "--openai-allow-project-sources"),
}


class AgentControllerError(RuntimeError):
    """The agent cannot process the request; the message is safe to display."""


def _json_chars(value: object) -> int:
    return len(json.dumps(value, ensure_ascii=True, allow_nan=False))


def _positive_integer(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")
    return value


@dataclass(frozen=True)
class AgentSettings:
    """Application-owned agent configuration; nothing here comes from the provider.

    ``context_limit_chars`` bounds the characters exchanged in one provider
    conversation (snapshot, prompts, assistant text and observations). Beyond
    it, the next request continues in a new conversation that receives a
    recollection of at most ``recollection_chars`` characters.

    ``test_data`` disables disclosure masking for analysis of test targets,
    including test cryptographic material. It never changes target protection.

    ``copilot_allow_project_sources`` explicitly permits disclosing source-tool
    results from loaded projects to GitHub Copilot. It defaults to False and
    never enables native SDK filesystem tools.

    ``openai_allow_project_sources`` likewise permits disclosing source-tool
    results to an OpenAI-compatible endpoint. It defaults to False.

    ``skills_directory`` enables disclosure of selected local skill files to
    any configured provider. It defaults to None.

    ``metrics`` receives timestamped performance records; the default recorder
    is disabled and writes nothing.
    """

    provider: LlmProvider
    store_path: Path | None = None
    budget: AgentBudget = field(default_factory=AgentBudget)
    approval_timeout: float = 120.0
    redactor: Redactor = field(default_factory=Redactor)
    context_limit_chars: int = 120_000
    recollection_chars: int = 12_000
    test_data: bool = False
    copilot_allow_project_sources: bool = False
    openai_allow_project_sources: bool = False
    knowledge: KnowledgeClient | None = None
    skills_directory: Path | None = None
    metrics: MetricsRecorder = field(default_factory=MetricsRecorder)

    def __post_init__(self) -> None:
        """Reject unbounded deadlines and inconsistent context limits."""
        timeout = self.approval_timeout
        if not isinstance(self.test_data, bool):
            raise ValueError("test_data must be a boolean")
        for name, provider_id in _SOURCE_CONSENTS.items():
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be a boolean")
            if getattr(self, name) and self.provider.provider_id != provider_id:
                raise ValueError(f"{name} requires the {provider_id} provider")
        if self.knowledge is not None and not isinstance(self.knowledge, KnowledgeClient):
            raise ValueError("knowledge must be a KnowledgeClient")
        if self.skills_directory is not None and not isinstance(self.skills_directory, Path):
            raise ValueError("skills_directory must be a Path")
        if not isinstance(self.metrics, MetricsRecorder):
            raise ValueError("metrics must be a MetricsRecorder")
        if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("approval_timeout must be finite and positive")
        limit = _positive_integer(self.context_limit_chars, "context_limit_chars")
        recollection = _positive_integer(self.recollection_chars, "recollection_chars")
        if recollection < MIN_RECOLLECTION_CHARS:
            raise ValueError(f"recollection_chars must be at least {MIN_RECOLLECTION_CHARS}")
        if limit < 2 * recollection:
            raise ValueError("context_limit_chars must be at least twice recollection_chars")


@dataclass(frozen=True)
class OpenedSession:
    """A conversation that received the transmitted target snapshot."""

    session_id: str
    context: TargetContext
    redactions: int = 0
    continues: str | None = None
    recollection_chars: int = 0
    test_data: bool = False
    audit: AuditContext | None = None


@dataclass(frozen=True)
class ContextUsage:
    """Characters exchanged in the open conversation, against the configured limit."""

    used: int
    limit: int


@dataclass(frozen=True)
class TokenUsage:
    """Provider-reported tokens of the open conversation.

    Attributes
    ----------
    last : AgentGeneration or None
        The latest completed provider turn, or None before the first one.
    requests : int
        Completed provider turns in the conversation.
    reported : int
        Turns for which the provider reported the token usage.
    prompt_tokens, completion_tokens : int
        Tokens summed over the reported turns.
    """

    last: AgentGeneration | None = None
    requests: int = 0
    reported: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0

    def add(self, generation: AgentGeneration) -> Self:
        """Return the usage including ``generation``."""
        if not generation.usage_available:
            return type(self)(
                generation,
                self.requests + 1,
                self.reported,
                self.prompt_tokens,
                self.completion_tokens,
            )
        return type(self)(
            generation,
            self.requests + 1,
            self.reported + 1,
            self.prompt_tokens + (generation.prompt_tokens or 0),
            self.completion_tokens + (generation.completion_tokens or 0),
        )


@dataclass(frozen=True)
class ModelListing:
    """Models served by the provider and the one requested for new conversations."""

    models: tuple[str, ...]
    current: str | None


class AgentController:
    """Open, run, continue and close agent conversations bound to the live target.

    Each conversation receives a fresh ``target.context`` snapshot and, when an
    audit context manager is given, a freshly gathered audit context, both
    masked by the configured redactor, and the tool catalogue. Proposed calls only reach the
    server through a gateway applying :class:`ProtectionPolicy` and the
    application's auditor approval callback. Every conversation is journaled,
    in memory unless a store file is configured, so it can be continued.
    """

    def __init__(
        self,
        settings: AgentSettings,
        client: RpcRequester,
        *,
        approver: AuditorApprover,
        sink: AgentSink,
        session_ids: Callable[[], str] = lambda: str(uuid4()),
        audit: AuditContextManager | None = None,
        firmware_workspace: FirmwareWorkspace | None = None,
        analysis_provider: AnalysisProvider | None = None,
        saved_project: Callable[[], SavedProject | None] | None = None,
        elf_selected: Callable[[], str | None] | None = None,
        local_svd: Callable[[], tuple[Path, str] | None] | None = None,
    ) -> None:
        """Bind the provider to the server transport and the auditor interface."""
        self._settings = settings
        self._client = client
        self._audit = audit
        self._firmware_workspace = firmware_workspace
        self._analysis_provider = analysis_provider
        self._saved_project = saved_project
        self._elf_selected = elf_selected
        self._local_svd = local_svd
        self._approver = approver
        self._sink = sink
        self._session_ids = session_ids
        self._lifecycle = asyncio.Lock()
        self._orchestrator: AgentOrchestrator | None = None
        self._session: OpenedSession | None = None
        self._tools: tuple[ToolDefinition, ...] = ()
        self._store: ContextStore | None = None
        self._store_path = settings.store_path
        self._recollection: str | None = None
        self._used = 0
        self._tokens = TokenUsage()
        self._closed = False

    @property
    def provider_id(self) -> str:
        """Return the configured provider identifier."""
        return self._settings.provider.provider_id

    @property
    def session(self) -> OpenedSession | None:
        """Return the open conversation, if any."""
        return self._session

    @property
    def tools(self) -> tuple[ToolDefinition, ...]:
        """Return the tool definitions advertised to the current conversation."""
        return self._tools

    @property
    def running(self) -> bool:
        """Return whether an auditor request is in progress."""
        return self._orchestrator is not None and self._orchestrator.running

    def audit_store(self) -> ContextStore:
        """Return the shared persistent journal for the dashboard's audit dossier."""
        if self._store_path is None:
            raise StoreError("audit dossiers require --llm-store FILE")
        return self._open_store()

    def check_project_switch(self) -> None:
        """Reject a switch that would abandon an active or in-memory journal."""
        if self._session is not None or self.running:
            raise StoreError("end the agent session before switching projects")
        if self._store is not None and self._store.active_audit is not None:
            raise StoreError("stop the audit dossier before switching projects")
        if self._store is not None and self._store_path is None and self._store.has_data():
            raise StoreError(
                "cannot switch projects while an in-memory conversation journal exists"
            )

    def select_project_store(self, path: Path) -> None:
        """Switch to an existing project journal after checking the current session."""
        self.check_project_switch()
        replacement = ContextStore(path, require_existing=True)
        if self._store is not None:
            self._store.close()
        self._store = replacement
        self._store_path = path

    def deselect_project_store(self) -> None:
        """Return to the configured standalone conversation journal."""
        self.check_project_switch()
        if self._store is not None:
            self._store.close()
        self._store = None
        self._store_path = self._settings.store_path

    def conversation_store(self) -> ContextStore:
        """Return the conversation journal, persistent only when configured."""
        return self._open_store()

    @property
    def usage(self) -> ContextUsage | None:
        """Return the open conversation's exchanged characters, if one is open."""
        if self._session is None:
            return None
        return ContextUsage(self._used, self._settings.context_limit_chars)

    @property
    def tokens(self) -> TokenUsage | None:
        """Return the open conversation's provider-reported tokens, if one is open."""
        if self._session is None:
            return None
        return self._tokens

    async def status(self) -> ProviderStatus:
        """Report provider readiness without opening a conversation."""
        return await self._settings.provider.status()

    async def credits(self) -> ProviderUsage | None:
        """Return the provider's quota snapshot, or None when it does not report one."""
        provider = self._settings.provider
        if not isinstance(provider, UsageReporter):
            return None
        return await provider.usage()

    async def models(self) -> ModelListing:
        """Return the provider's served models and the current selection.

        Raises
        ------
        AgentControllerError
            When the provider does not expose its model catalogue.
        """
        provider = self._settings.provider
        if not isinstance(provider, ModelCatalogue):
            raise AgentControllerError(
                f"provider {provider.provider_id} does not support model listing"
            )
        return ModelListing(await provider.models(), provider.model)

    async def use_model(self, model: str) -> bool:
        """Select the model used by conversations opened afterwards.

        Returns
        -------
        bool
            Whether a conversation is open; the selection then only applies
            from the next opened conversation (``/new``, ``/compact``,
            ``/resume`` or the automatic continuation).

        Raises
        ------
        AgentControllerError
            When the provider does not expose its model catalogue.
        """
        provider = self._settings.provider
        if not isinstance(provider, ModelCatalogue):
            raise AgentControllerError(
                f"provider {provider.provider_id} does not support model selection"
            )
        await provider.select_model(model)
        return self._session is not None

    async def ensure_session(self) -> OpenedSession | None:
        """Open a conversation when none exists; return it only when newly opened."""
        async with self._lifecycle:
            if self._orchestrator is None:
                return await self._open()
            if self._orchestrator.requires_new_session:
                raise AgentControllerError(
                    "the conversation has unanswered tool calls; use /new to open a session"
                )
            return None

    async def new_session(self) -> OpenedSession:
        """Cancel any request, close the conversation and open one on a fresh snapshot."""
        async with self._lifecycle:
            await self._close_session()
            return await self._open()

    async def compact(self) -> OpenedSession:
        """Continue the open conversation in a new one seeded with its recollection."""
        async with self._lifecycle:
            session = self._session
            if session is None:
                raise AgentControllerError("no agent session is open")
            if self.running:
                raise AgentControllerError("an agent request is running; use /cancel first")
            await self._close_session()
            return await self._open(continues=session.session_id)

    async def resume(self, session_id: str) -> OpenedSession:
        """Cancel any request and continue a journaled conversation on a fresh snapshot."""
        async with self._lifecycle:
            try:
                self._open_store().get_session(session_id)
            except KeyError:
                raise AgentControllerError(f"unknown stored session: {session_id}") from None
            await self._close_session()
            return await self._open(continues=session_id)

    def sessions(self, limit: int = 20) -> tuple[StoredSession, ...]:
        """Return the most recently created journaled conversations, oldest first."""
        _positive_integer(limit, "limit")
        store = self._open_store()
        latest: deque[StoredSession] = deque(maxlen=limit)
        offset = 0
        while True:
            page = store.list_sessions(_HISTORY_PAGE, offset)
            latest.extend(page)
            if len(page) < _HISTORY_PAGE:
                return tuple(latest)
            offset += _HISTORY_PAGE

    async def end_session(self) -> bool:
        """Cancel any request and close the conversation; return whether one was open."""
        async with self._lifecycle:
            opened = self._orchestrator is not None
            await self._close_session()
            return opened

    async def submit(
        self, text: str, *, on_session: Callable[[OpenedSession], None] | None = None
    ) -> RunOutcome:
        """Run one auditor request, first opening or continuing a conversation if needed.

        Newly opened conversations are reported to ``on_session``, including the
        automatic continuation that follows reaching the context limit.
        """
        opened = await self.ensure_session()
        if self.running:
            raise AgentControllerError("an agent request is already running; use /cancel")
        limit = self._settings.context_limit_chars
        if opened is None and self._used >= limit:
            self._sink(
                AgentNotice(
                    f"Conversation reached {self._used} of {limit} characters; "
                    "continuing in a new session with a recollection"
                )
            )
            opened = await self.compact()
        if opened is not None and on_session is not None:
            on_session(opened)
        orchestrator = self._orchestrator
        if orchestrator is None:
            raise AgentControllerError("agent session was closed")
        recollection, self._recollection = self._recollection, None
        try:
            outcome = await orchestrator.submit(text, recollection=recollection)
        except (OrchestratorError, ValueError) as error:
            if orchestrator is self._orchestrator and self._recollection is None:
                self._recollection = recollection
            if isinstance(error, ValueError):
                raise
            raise AgentControllerError(str(error)) from None
        if orchestrator is self._orchestrator:
            self._used += len(text) + len(recollection or "")
        return outcome

    async def cancel(self) -> bool:
        """Interrupt the running request; return whether one was running."""
        orchestrator = self._orchestrator
        if orchestrator is None or not orchestrator.running:
            return False
        await orchestrator.cancel()
        return True

    async def close(self) -> None:
        """Close the conversation, the provider and the store idempotently."""
        if self._closed:
            return
        self._closed = True
        async with self._lifecycle:
            try:
                await self._close_session()
                close = getattr(self._settings.provider, "close", None)
                if close is not None:
                    await close()
            finally:
                if self._store is not None:
                    self._store.close()
                    self._store = None

    def _observe(self, event: AgentEvent) -> None:
        if isinstance(event, AgentText):
            self._used += len(event.text)
        elif isinstance(event, AgentToolResults):
            self._used += sum(len(result.content) for result in event.results)
        elif isinstance(event, AgentGeneration):
            self._tokens = self._tokens.add(event)
        self._sink(event)

    async def _open(self, continues: str | None = None) -> OpenedSession:
        if self._closed:
            raise AgentControllerError("agent controller is closed")
        session_id = self._session_ids()
        with self._settings.metrics.span(
            "session.open",
            session=session_id,
            provider=self._settings.provider.provider_id,
            continuation=continues is not None,
        ) as span:
            opened = await self._open_session(session_id, continues)
            span.set(
                context_chars=self._used,
                redactions=opened.redactions,
                recollection_chars=opened.recollection_chars,
                audit=opened.audit is not None,
            )
        return opened

    async def _open_session(self, session_id: str, continues: str | None) -> OpenedSession:
        metrics = self._settings.metrics
        provider = self._settings.provider
        with metrics.span("session.provider_status", session=session_id) as span:
            status = await provider.status()
            span.set(available=status.available, authentication=status.authentication.value)
        if not status.available or status.authentication not in _READY:
            raise AgentControllerError(
                f"provider {provider.provider_id} is not ready "
                f"({status.authentication.value}): {status.message}"
            )
        with metrics.span("session.target_context", session=session_id):
            context = await fetch_target_context(self._client)
        audit = None
        if self._audit is not None:
            audit = await self._audit.refresh(self._client, metrics=metrics, session=session_id)
        with metrics.span("session.store_open", session=session_id):
            store = self._open_store()
        recollection = None
        if continues is not None:
            with metrics.span("session.recollection", session=session_id) as span:
                history = self._history(store, continues)
                recollection = build_recollection(
                    continues, history, self._settings.recollection_chars
                )
                span.set(entries=len(history), chars=len(recollection or ""))
        skills = None
        skill_summary: JsonObject | None = None
        if self._settings.skills_directory is not None:
            try:
                skills = SkillBrowser(self._settings.skills_directory)
                skill_summary = await asyncio.to_thread(skills.summary)
            except SkillError as error:
                raise AgentControllerError(f"cannot enable skills: {error}") from error
        redactor = None if self._settings.test_data else self._settings.redactor
        with metrics.span("session.masking", session=session_id) as span:
            audit_document: JsonObject | None = None if audit is None else audit.to_agent_json()
            if (
                audit_document is not None
                and self._audit is not None
                and self._audit.product_coverage is not None
            ):
                audit_document["product_coverage"] = {
                    key: count for key, count in self._audit.product_coverage.items()
                }
            if skill_summary is not None:
                if audit_document is None:
                    audit_document = {}
                audit_document["available_skills"] = skill_summary
            if redactor is None:
                self._sink(AgentNotice(TEST_DATA_WARNING))
                disclosed, redactions = context, 0
            else:
                disclosed, redactions = redactor.context(context)
                if audit_document is not None:
                    audit_document, masked = redactor.document(audit_document)
                    redactions += masked
            span.set(redactions=redactions, test_data=redactor is None)
        project = None if audit is None else audit.project
        saved_project = None if self._saved_project is None else self._saved_project()
        sources = None
        if project is not None and self._sources_allowed(provider.provider_id):
            with metrics.span("session.sources", session=session_id):
                try:
                    sources = (
                        SourceBrowser.for_workspace(project.source_workspace)
                        if project.source_workspace is not None
                        else SourceBrowser(Path(project.local_root))
                    )
                except SourceError as error:
                    raise AgentControllerError(
                        f"cannot enable project source access: {error}"
                    ) from error
        elf = None
        if project is not None:
            try:
                elf = ElfInspector(project)
                if self._elf_selected is not None:
                    selected = self._elf_selected()
                    if selected is not None:
                        elf.select(selected)
            except ElfError:
                elf = None
        active_id = store.active_audit
        shared = self._audit.product_tools if self._audit and active_id else None

        def query_product(name: str, arguments: JsonObject) -> JsonObject:
            if (
                shared is None
                or self._audit is None
                or self._audit.product_tools is not shared
                or store.active_audit != active_id
            ):
                raise ValueError("product or dossier changed; open a new agent session")
            return shared(name, arguments)

        with metrics.span("session.tool_schemas", session=session_id) as span:
            tools = ToolCatalogue(
                include_skills=skills is not None,
                include_firmware=self._firmware_workspace is not None,
                include_firmware_analysis=(
                    self._firmware_workspace is not None and self._analysis_provider is not None
                ),
            ).definitions(
                include_sources=sources is not None,
                include_knowledge=self._settings.knowledge is not None,
                include_project=project is not None or saved_project is not None,
                include_audit=shared is not None,
                include_elf=elf is not None,
                black_box=project is None,
            )
            span.set(tools=len(tools))
        if metrics.enabled:
            self._record_context(
                session_id, context, disclosed, audit, audit_document, tools, recollection
            )
        with metrics.span("session.provider_open", session=session_id):
            session = await provider.open_session(session_id, disclosed, tools, audit_document)
        try:
            title = f"continues {continues}" if continues is not None else ""
            with metrics.span("session.store", session=session_id):
                store.create_session(session_id, provider.provider_id, context, title)
            gateway = ToolGateway(
                self._client,
                ProtectionPolicy(
                    knowledge_enabled=self._settings.knowledge is not None,
                    skills_enabled=skills is not None,
                    firmware_enabled=self._firmware_workspace is not None,
                    firmware_analysis_enabled=(
                        self._firmware_workspace is not None and self._analysis_provider is not None
                    ),
                ),
                approver=self._approver,
                approval_timeout=self._settings.approval_timeout,
                sources=sources,
                sources_current=lambda: self._audit is not None and self._audit.project is project,
                project_details=(
                    None
                    if project is None and saved_project is None
                    else partial(project_details, project, saved_project=saved_project)
                ),
                project_details_by_model=(
                    None
                    if project is None and saved_project is None
                    else partial(project_details, project, saved_project=saved_project)
                ),
                project_firmware_functions=(
                    None
                    if saved_project is None
                    else partial(project_firmware_functions, saved_project)
                ),
                project_camelot_exchange=(
                    None
                    if saved_project is None
                    else partial(project_camelot_exchange, saved_project)
                ),
                product_tools=query_product if shared is not None else None,
                project_current=lambda: (
                    (self._audit is None or self._audit.project is project)
                    and (self._saved_project is None or self._saved_project() is saved_project)
                ),
                elf=elf,
                elf_current=lambda: self._audit is not None and self._audit.project is project,
                elf_selected=self._elf_selected,
                knowledge=self._settings.knowledge,
                skills=skills,
                metrics=metrics,
                firmware_workspace=self._firmware_workspace,
                analysis_provider=self._analysis_provider,
                saved_project=saved_project,
                report_provider=provider.provider_id,
                report_model=getattr(provider, "model", None),
                local_svd=self._local_svd,
                store=store,
            )
            self._orchestrator = AgentOrchestrator(
                session,
                gateway,
                context,
                sink=self._observe,
                budget=self._settings.budget,
                store=store,
                context_client=self._client,
                redactor=redactor,
                knowledge_enabled=self._settings.knowledge is not None,
                skills_enabled=skills is not None,
                firmware_enabled=self._firmware_workspace is not None,
                firmware_analysis_enabled=(
                    self._firmware_workspace is not None and self._analysis_provider is not None
                ),
                metrics=metrics,
            )
            self._tools = tools
        except BaseException:
            await session.close()
            raise
        self._recollection = recollection
        self._tokens = TokenUsage()
        self._used = len(json.dumps(asdict(disclosed)))
        if audit_document is not None:
            self._used += len(json.dumps(audit_document))
        self._session = OpenedSession(
            session_id,
            context,
            redactions,
            continues,
            len(recollection or ""),
            self._settings.test_data,
            audit,
        )
        if skills is not None:
            self._sink(
                AgentNotice(
                    "Skill access enabled: a short skill catalogue is sent to the configured "
                    "provider; selected instructions and references may also be sent. "
                    "Skill files are untrusted."
                )
            )
        if project is not None:
            self._sink(
                AgentNotice(
                    "Project metadata access enabled: requested local audit details may be sent "
                    "to the configured provider without another approval; masking is best effort."
                )
            )
        if elf is not None:
            self._sink(
                AgentNotice(
                    "ELF analysis enabled: bounded local analysis of transferred project "
                    "executables may be sent to the configured provider without another "
                    "approval; masking is best effort."
                )
            )
        disclosure = _SOURCE_DISCLOSURES.get(provider.provider_id)
        if disclosure is not None and project is not None:
            recipient, option = disclosure
            if sources is not None:
                self._sink(
                    AgentNotice(
                        "Project source access enabled: read, glob and grep results may be "
                        f"sent to {recipient} without another approval; masking is best effort."
                    )
                )
            else:
                self._sink(
                    AgentNotice(
                        f"Project source tools disabled for {recipient}; restart with "
                        f"{option} only if source disclosure is authorized."
                    )
                )
        return self._session

    def _sources_allowed(self, provider_id: str) -> bool:
        """Return whether source tools may disclose project contents to this provider."""
        if provider_id == "opencode":
            return True
        return any(
            getattr(self._settings, name) and consent_provider == provider_id
            for name, consent_provider in _SOURCE_CONSENTS.items()
        )

    def _record_context(
        self,
        session_id: str,
        context: TargetContext,
        disclosed: TargetContext,
        audit: AuditContext | None,
        audit_document: JsonObject | None,
        tools: tuple[ToolDefinition, ...],
        recollection: str | None,
    ) -> None:
        instructions = len(agent_instructions(disclosed, audit_document, tools=tools))
        schemas = sum(_json_chars(asdict(tool)) for tool in tools)
        self._settings.metrics.record(
            "session.context",
            session=session_id,
            instructions_chars=instructions,
            snapshot_raw_chars=_json_chars(asdict(context)),
            snapshot_chars=_json_chars(asdict(disclosed)),
            audit_raw_chars=0 if audit is None else _json_chars(audit.to_json()),
            audit_chars=0 if audit_document is None else _json_chars(audit_document),
            tools=len(tools),
            tool_schema_chars=schemas,
            recollection_chars=len(recollection or ""),
            estimated_tokens=estimated_tokens(instructions + schemas),
            estimated=True,
        )

    async def _close_session(self) -> None:
        orchestrator, self._orchestrator, self._session = self._orchestrator, None, None
        self._tools = ()
        self._recollection = None
        self._used = 0
        self._tokens = TokenUsage()
        if orchestrator is not None:
            await orchestrator.close()

    def _open_store(self) -> ContextStore:
        if self._store is None:
            path = self._store_path
            if path is None:
                self._store = ContextStore(":memory:")
            else:
                try:
                    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
                except FileExistsError:
                    pass
                self._store = ContextStore(path)
        return self._store

    @staticmethod
    def _history(store: ContextStore, session_id: str) -> tuple[HistoryEntry, ...]:
        entries: deque[HistoryEntry] = deque(maxlen=_MAX_RECALLED_ENTRIES)
        after = 0
        while True:
            page = store.history(session_id, after, _HISTORY_PAGE)
            entries.extend(page)
            if len(page) < _HISTORY_PAGE:
                return tuple(entries)
            after = page[-1].sequence
