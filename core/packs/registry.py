"""Pack/tool registry, input auto-detection, and the `python -m core.packs.registry` CLI.

Deterministic: no network, no LLM, nothing from the input is executed. Every report leaves `run_pack`
scrubbed (secrets redacted, control characters stripped, strings capped), whatever the analyzer did.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

import yaml

from core.packs.export import render_reports as to_markdown
from core.packs.export import to_json
from core.packs.gcp_sre import logs as sre_logs
from core.packs.gcp_sre import nodetrace, tfgcp
from core.packs.inputs import YamlAliasError, is_env_file, iter_files, load_structured
from core.packs.mcp_gov import injection, manifest
from core.security import snippet
from core.types import SEVERITY_ORDER, AnalysisReport, Finding

SCRUB_MAX_CHARS = 2_000


class Analyzer(Protocol):
    def __call__(self, path: Path, **opts: Any) -> AnalysisReport: ...


class UnknownInputError(ValueError):
    pass


PACK_TOOLS: dict[str, dict[str, Analyzer]] = {
    "mcp_gov": {"mcp_manifest": manifest.analyze_file, "connector_scan": injection.analyze_file},
    "gcp_sre": {"gcp_tf": tfgcp.analyze_file, "sre_logs": sre_logs.analyze_file, "node_trace": nodetrace.analyze_file},
}
# Extra tools that also run (when no --tool is given) on a file another tool was auto-detected for.
COMPANIONS: dict[tuple[str, str], tuple[tuple[str, Callable[[Path], bool]], ...]] = {
    ("gcp_sre", "sre_logs"): (("node_trace", nodetrace.looks_like_node_trace),),
}
# Tools that consume the same input kind as another (auto-detected) tool.
INPUT_KIND = {"node_trace": "sre_logs"}
TEXT_SUFFIXES = frozenset({".md", ".txt", ".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".json", ".yml", ".yaml",
                           ".toml", ".ps1", ".rb", ".go", ".html", ".cfg", ".ini"})
TEXT_NAMES = frozenset({"SKILL", "SKILL.MD", "DOCKERFILE"})


def _load(path: Path) -> tuple[Any, Exception | None]:
    """(parsed JSON/YAML content, None), or (None, the error) when it is unreadable, unparseable, too large, too
    deeply nested or uses YAML aliases."""
    try:
        return load_structured(path), None
    except (OSError, ValueError, yaml.YAMLError, RecursionError) as exc:
        return None, exc


def _detect_mcp_gov(path: Path) -> str | None:
    if is_env_file(path):
        return "connector_scan"  # reported as SCAN-SKIPPED, never read
    if path.suffix.lower() in {".json", ".yml", ".yaml"}:
        data, error = _load(path)
        # A structure the loader refuses to expand goes to the manifest tool, which then fails closed (INPUT-ERROR).
        if manifest.looks_like_manifest(data) or isinstance(error, YamlAliasError | RecursionError):
            return "mcp_manifest"
    # Every other connector file is scanned: an extensionless install script or a native binary is part of what gets
    # released. connector_scan reports what it cannot read instead of skipping it.
    return None if injection.is_ignored(path) else "connector_scan"


def _detect_gcp_sre(path: Path) -> str | None:
    if is_env_file(path):
        return None
    suffix = path.suffix.lower()
    if suffix == ".json":
        data, error = _load(path)
        if tfgcp.looks_like_terraform_json(data):
            return "gcp_tf"
        # A .json that cannot be loaded (oversized, not UTF-8, too deep, malformed) may be a Terraform state: it goes to
        # gcp_tf, which fails closed with INPUT-ERROR. Only a JSON-lines log export, which json.loads alone rejects, is
        # still read as a log.
        is_json_lines_log = isinstance(error, json.JSONDecodeError) and sre_logs.looks_like_log(path)
        if error is not None and not is_json_lines_log:
            return "gcp_tf"
    if suffix in {".json", ".jsonl", ".ndjson", ".csv", ".log", ".txt"}:
        return "sre_logs" if sre_logs.looks_like_log(path) or nodetrace.looks_like_node_trace(path) else None
    return None


DETECTORS: dict[str, Callable[[Path], str | None]] = {"mcp_gov": _detect_mcp_gov, "gcp_sre": _detect_gcp_sre}


def detect_tool(pack: str, path: Path) -> str:
    """Pick the tool for an input by filename and content; raise UnknownInputError if nothing fits."""
    path = Path(path)
    if pack not in PACK_TOOLS:
        raise ValueError(f"unknown pack {pack!r}; expected one of {sorted(PACK_TOOLS)}")
    if path.is_dir():
        raise UnknownInputError(f"{path} is a directory; use run_pack to analyze every file in it")
    tool = DETECTORS[pack](path)
    if tool is None:
        raise UnknownInputError(f"cannot detect a {pack} tool for {path}")
    return tool


def _scrub(value: Any) -> Any:
    if isinstance(value, str):
        return snippet(value, SCRUB_MAX_CHARS)
    if isinstance(value, dict):
        return {_scrub(k) if isinstance(k, str) else k: _scrub(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_scrub(v) for v in value]
    return value


def scrub_report(report: AnalysisReport) -> AnalysisReport:
    """Enforce the untrusted-text invariant on every string in a report, including metrics and summary."""
    return AnalysisReport.model_validate(_scrub(report.model_dump()))


def _input_error(pack: str, tool: str, path: Path, exc: Exception) -> AnalysisReport:
    """Fail closed: an input the analyzer cannot read may hide anything, so it blocks at `--fail-on high`."""
    return AnalysisReport(
        pack=pack, tool=tool, input=str(path), summary="input could not be analyzed",  # type: ignore[arg-type]
        findings=[Finding(rule_id="INPUT-ERROR", title=f"Could not analyze input: {type(exc).__name__}",
                          severity="high", category="input", resource=str(path), location=str(path),
                          evidence={"error": str(exc)[:500]},
                          recommendation="Fix or remove the file; it cannot be cleared until it can be analyzed.")],
    )


def _analyze(pack: str, chosen: str, path: Path, explicit_tool: str | None, opts: dict[str, Any]) -> list[AnalysisReport]:
    """One tool (plus its companions) on one file. Inputs are untrusted, so any analyzer crash is an INPUT-ERROR."""
    try:
        reports = [PACK_TOOLS[pack][chosen](path, **opts)]
        if explicit_tool is None:
            reports += [PACK_TOOLS[pack][name](path, **opts) for name, applies in COMPANIONS.get((pack, chosen), ())
                        if applies(path)]
        return reports
    except Exception as exc:  # noqa: BLE001 - the analyzers are pure; a crash means malformed input, never a pass
        return [_input_error(pack, chosen, path, exc)]


def run_pack(pack: str, input_path: Path, tool: str | None = None, **opts: Any) -> list[AnalysisReport]:
    """Run one tool (given or detected) on a file, or every recognizable file of a directory."""
    input_path = Path(input_path)
    if pack not in PACK_TOOLS:
        raise ValueError(f"unknown pack {pack!r}; expected one of {sorted(PACK_TOOLS)}")
    if tool is not None and tool not in PACK_TOOLS[pack]:
        raise ValueError(f"unknown tool {tool!r} for pack {pack}; expected one of {sorted(PACK_TOOLS[pack])}")
    if not input_path.exists():
        raise FileNotFoundError(input_path)

    if not input_path.is_dir():
        chosen = tool or detect_tool(pack, input_path)
        return [scrub_report(r) for r in _analyze(pack, chosen, input_path, tool, opts)]

    reports: list[AnalysisReport] = []
    # Connector intake must see `dist/`, `node_modules/` and `.envrc`: that is where payloads hide.
    for file in iter_files(input_path, include_hidden_and_vendored=pack == "mcp_gov"):
        try:
            detected = detect_tool(pack, file)
        except UnknownInputError:
            continue
        if tool is not None and INPUT_KIND.get(tool, tool) != detected:
            continue
        reports.extend(_analyze(pack, tool or detected, file, tool, opts))
    return [scrub_report(r) for r in reports]


def _coerce(value: str) -> Any:
    for cast in (int, float):
        try:
            return cast(value)
        except ValueError:
            pass
    return {"true": True, "false": False}.get(value.lower(), value)


def parse_opts(pairs: list[str]) -> dict[str, Any]:
    opts: dict[str, Any] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise argparse.ArgumentTypeError(f"--opt expects key=value, got {pair!r}")
        opts[key.replace("-", "_")] = _coerce(value)
    return opts


def render(reports: list[AnalysisReport], fmt: str) -> str:
    return to_json(reports) if fmt == "json" else to_markdown(reports)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m core.packs.registry", description="Run deterministic domain tools.")
    parser.add_argument("pack", choices=sorted(PACK_TOOLS))
    parser.add_argument("path", type=Path)
    parser.add_argument("--tool", help="tool name (default: auto-detect)")
    parser.add_argument("--format", choices=["md", "json"], default="md")
    parser.add_argument("--out", type=Path, help="write output to FILE instead of stdout")
    parser.add_argument("--fail-on", choices=sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.__getitem__),
                        help="exit 2 if any finding is at or above this severity")
    parser.add_argument("--opt", action="append", default=[], metavar="KEY=VALUE",
                        help="tool option, e.g. --opt allowed_scopes=docs.read --opt lag_threshold=5000")
    args = parser.parse_args(argv)

    try:
        reports = run_pack(args.pack, args.path, args.tool, **parse_opts(args.opt))
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    output = render(reports, args.format)
    if args.out:
        args.out.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output if output.endswith("\n") else output + "\n")
    if args.fail_on and any(r.blocking(args.fail_on) for r in reports):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
