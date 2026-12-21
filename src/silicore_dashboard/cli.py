# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Command-line launcher for silicore-dashboard."""

import argparse
import asyncio
from collections.abc import Mapping
import os
from pathlib import Path
import sys

from .app import SilicoreDashboardApp
from .analysis.angr import AngrProvider
from .analysis.ghidra import GhidraProvider
from .analysis.provider import AnalysisError, AnalysisProvider
from .firmware import default_firmware_workspace
from .llm.controller import AgentSettings
from .llm.confidentiality import Redactor
from .llm.knowledge import KnowledgeClient, KnowledgeError, read_knowledge_token
from .llm.registry import ProviderRegistry, default_registry
from .llm.skills import SkillError, bundled_skills_directory
from .metrics import JsonlMetricsRecorder, MetricsError, MetricsRecorder


def _parser(registry: ProviderRegistry) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="silicore-dashboard",
        description="Connect to pyGdbServer with a Rich interactive dashboard.",
    )
    parser.add_argument(
        "url",
        nargs="?",
        default="ws://127.0.0.1:1234",
        help="JSON-RPC WebSocket URL (default: ws://127.0.0.1:1234)",
    )
    parser.add_argument(
        "--firmware-workspace",
        type=Path,
        default=default_firmware_workspace(),
        metavar="DIR",
        help="Local workspace for imported and acquired firmware images",
    )
    ghidra = parser.add_argument_group("Optional Ghidra analysis")
    ghidra.add_argument(
        "--enable-ghidra",
        action="store_true",
        help="Enable local Ghidra Headless analysis of firmware images",
    )
    ghidra.add_argument(
        "--ghidra-home",
        type=Path,
        metavar="DIR",
        help="Ghidra installation directory (or use GHIDRA_HOME)",
    )
    ghidra.add_argument(
        "--ghidra-language",
        metavar="LANGUAGE_ID",
        help="Ghidra language ID for raw BIN images, including processor and byte order",
    )
    agent = parser.add_argument_group("Agent CLI")
    agent.add_argument(
        "--llm",
        choices=registry.ids,
        metavar="PROVIDER",
        help=f"Enable the agent CLI with this provider ({', '.join(registry.ids)})",
    )
    agent.add_argument(
        "--llm-store",
        type=Path,
        metavar="FILE",
        help="SQLite file retaining agent conversations and target snapshots (default: memory)",
    )
    agent.add_argument(
        "--llm-redact",
        action="append",
        default=[],
        metavar="REGEX",
        help="Also mask matches of REGEX before disclosure to the provider (repeatable)",
    )
    agent.add_argument(
        "--llm-test-data",
        action="store_true",
        help=(
            "Disclose test data unchanged, including cryptographic material; production data "
            "requires a local model on trusted equipment, not an external provider"
        ),
    )
    agent.add_argument(
        "--llm-context-limit",
        type=int,
        default=AgentSettings.context_limit_chars,
        metavar="CHARS",
        help="Characters exchanged before continuing in a new session (default: %(default)s)",
    )
    agent.add_argument(
        "--knowledge-url",
        metavar="URL",
        help="pyGdbKnowledge API base URL; enables local knowledge tools",
    )
    agent.add_argument(
        "--llm-skills",
        action="store_true",
        help="Enable bounded skill tools and disclose requested skills to the configured provider",
    )
    agent.add_argument(
        "--llm-skills-dir",
        type=Path,
        metavar="DIR",
        help="Use skills from DIR instead of the bundled directory; requires --llm-skills",
    )
    agent.add_argument(
        "--knowledge-rd-token",
        type=Path,
        metavar="FILE",
        help="File containing the pyGdbKnowledge read-only bearer token",
    )
    agent.add_argument(
        "--metrics",
        type=Path,
        metavar="FILE",
        help="Append timestamped agent performance records to this JSON Lines file",
    )
    registry.add_arguments(parser)
    return parser


def agent_settings(
    parser: argparse.ArgumentParser,
    arguments: argparse.Namespace,
    registry: ProviderRegistry,
    environ: Mapping[str, str],
) -> AgentSettings | None:
    """Build the agent configuration, reporting invalid options through the parser."""
    copilot_sources: bool = getattr(arguments, "copilot_allow_project_sources", False)
    if copilot_sources and arguments.llm != "github-copilot":
        parser.error("--copilot-allow-project-sources requires --llm github-copilot")
    openai_sources: bool = getattr(arguments, "openai_allow_project_sources", False)
    if openai_sources and arguments.llm != "openai":
        parser.error("--openai-allow-project-sources requires --llm openai")
    if arguments.knowledge_rd_token is not None and arguments.knowledge_url is None:
        parser.error("--knowledge-rd-token requires --knowledge-url")
    if arguments.llm_skills_dir is not None and not arguments.llm_skills:
        parser.error("--llm-skills-dir requires --llm-skills")
    if arguments.llm is None:
        if (
            arguments.llm_store is not None
            or arguments.llm_redact
            or arguments.llm_test_data
            or arguments.llm_context_limit != AgentSettings.context_limit_chars
            or arguments.knowledge_url is not None
            or arguments.knowledge_rd_token is not None
            or arguments.metrics is not None
            or arguments.llm_skills
        ):
            parser.error(
                "agent options, including --knowledge-url, --knowledge-rd-token and --metrics, "
                "require --llm"
            )
        return None
    if arguments.llm_test_data and arguments.llm_redact:
        parser.error("--llm-test-data cannot be combined with --llm-redact")
    try:
        redactor = Redactor.with_patterns(arguments.llm_redact)
        provider = registry.create(arguments.llm, arguments, environ)
        skills_directory = None
        if arguments.llm_skills:
            skills_directory = arguments.llm_skills_dir or bundled_skills_directory()
        knowledge = None
        if arguments.knowledge_url is not None:
            token = (
                read_knowledge_token(arguments.knowledge_rd_token)
                if arguments.knowledge_rd_token is not None
                else None
            )
            knowledge = KnowledgeClient(arguments.knowledge_url, token)
    except ValueError as error:
        parser.error(str(error))
    except (KnowledgeError, SkillError) as error:
        parser.error(str(error))
    store = arguments.llm_store.expanduser() if arguments.llm_store is not None else None
    metrics = MetricsRecorder()
    if arguments.metrics is not None:
        try:
            metrics = JsonlMetricsRecorder.open(arguments.metrics.expanduser())
        except OSError as error:
            parser.error(f"--metrics: cannot open {arguments.metrics}: {error.strerror}")
    try:
        return AgentSettings(
            provider,
            store_path=store,
            redactor=redactor,
            context_limit_chars=arguments.llm_context_limit,
            test_data=arguments.llm_test_data,
            copilot_allow_project_sources=copilot_sources,
            openai_allow_project_sources=openai_sources,
            knowledge=knowledge,
            skills_directory=skills_directory,
            metrics=metrics,
        )
    except ValueError as error:
        close_metrics(metrics)
        parser.error(f"--llm-context-limit: {error}")


def analysis_provider(
    parser: argparse.ArgumentParser,
    arguments: argparse.Namespace,
    environ: Mapping[str, str],
) -> AnalysisProvider:
    """Select angr by default or validate an explicitly enabled Ghidra installation."""
    home_option: Path | None = arguments.ghidra_home
    language_id: str | None = arguments.ghidra_language
    if not arguments.enable_ghidra:
        if home_option is not None or language_id is not None:
            parser.error("--ghidra-home and --ghidra-language require --enable-ghidra")
        return AngrProvider()
    home = home_option
    if home is None:
        configured_home = environ.get("GHIDRA_HOME", "").strip()
        if configured_home:
            home = Path(configured_home)
    if home is None:
        parser.error("--enable-ghidra requires --ghidra-home or GHIDRA_HOME")
    try:
        return GhidraProvider(home, language_id)
    except AnalysisError as error:
        parser.error(f"--enable-ghidra: {error}")


def close_metrics(metrics: MetricsRecorder) -> bool:
    """Close the metrics destination, reporting a failure on standard error.

    Returns
    -------
    bool
        False when metrics were not fully written.
    """
    try:
        metrics.close()
    except MetricsError as error:
        print(f"silicore-dashboard: {error}", file=sys.stderr)
        return False
    return True


def main() -> None:
    """Run the interactive dashboard."""
    registry = default_registry()
    parser = _parser(registry)
    arguments = parser.parse_args()
    provider = analysis_provider(parser, arguments, os.environ)
    agent = agent_settings(parser, arguments, registry, os.environ)
    try:
        asyncio.run(
            SilicoreDashboardApp(
                arguments.url,
                agent,
                firmware_workspace=arguments.firmware_workspace,
                analysis_provider=provider,
            ).run_async()
        )
    finally:
        metrics_failed = agent is not None and not close_metrics(agent.metrics)
    if metrics_failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
