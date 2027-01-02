"""CycloneDX software bill of materials for the HOL Plugin Release workflow.

The SBOM lists the third-party packages a plugin release ships or starts:
the non-development entries of ``package-lock.json``, exact ``==`` pins in
``requirements*.txt`` files other than development ones, registry and git
packages in ``uv.lock``, and the packages its MCP servers launch through npx,
bunx, pnpx or uvx. Only the plugin folder itself is read; nested folders,
symbolic links and oversized files are skipped. The document carries no run
time, so it is identical for a given commit and the digest recorded in the
release evidence identifies it exactly.

Like the rest of the release workflow tooling, this runs once per release in
GitHub Actions. Python owns local input reads and exact attested JSON bytes; a
matching native runtime can select components without receiving their values.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import re
import sys
import zlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from .guard.mdm.runtime_request import runtime_answer
from .native_capability_projection import project_report
from .native_report_render import NativeReportUnavailableError
from .plugin_release_sbom_admission import (
    NativeReleaseSbomAdmissionError,
    select_component_ordinals,
)

tomllib = importlib.import_module("tomllib" if sys.version_info >= (3, 11) else "tomli")

SPEC_VERSION = "1.6"
MAX_COMPONENTS = 50_000
_MAX_FILE_BYTES = 32 * 1024 * 1024
_DEV_REQUIREMENTS = frozenset(
    {
        "dev",
        "develop",
        "development",
        "test",
        "tests",
        "testing",
        "lint",
        "docs",
        "doc",
        "ci",
        "typing",
    }
)

Ecosystem = Literal["npm", "pypi"]
Scope = Literal["required", "optional"]


@dataclass(frozen=True)
class SbomComponent:
    ecosystem: Ecosystem
    name: str
    version: str | None
    scope: Scope
    sha512: str | None
    source: str
    vcs_url: str | None = None

    @property
    def purl(self) -> str:
        segments = "/".join(quote(part, safe="._-~") for part in self.name.split("/"))
        version = f"@{quote(self.version, safe='._-~')}" if self.version else ""
        # A git checkout is not the registry release of the same name and version.
        qualifier = f"?vcs_url={quote(self.vcs_url, safe='')}" if self.vcs_url else ""
        return f"pkg:{self.ecosystem}/{segments}{version}{qualifier}"


@dataclass(frozen=True)
class SbomSummary:
    format: Literal["CycloneDX"]
    spec_version: str
    sha256: str
    components: int


@dataclass(frozen=True)
class PluginReleaseSbom:
    document: str
    summary: SbomSummary


def _read(path: Path) -> str | None:
    """A regular file directly in the plugin folder, or nothing."""

    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _sbom_project(body: dict[str, object]) -> object:
    try:
        return project_report(body, runtime_answer)
    except NativeReportUnavailableError as error:
        raise NativeReleaseSbomAdmissionError("native_release_sbom_projection_unavailable") from error


def _parse_components(kind: str, candidates: Iterable[dict[str, object]]) -> list[SbomComponent]:
    result: list[SbomComponent] = []
    rows: list[dict[str, object]] = []
    size = 0

    def flush() -> None:
        answer = _sbom_project(
            {
                "op": "release_sbom_parse",
                "kind": kind,
                "python_minor": sys.version_info.minor,
                "rows": rows,
            }
        )
        if not isinstance(answer, list) or len(answer) > len(rows):
            raise NativeReleaseSbomAdmissionError("invalid native SBOM candidates")
        for row in answer:
            if (
                not isinstance(row, dict)
                or set(row)
                != {
                    "ecosystem",
                    "name",
                    "version",
                    "scope",
                    "sha512",
                    "source",
                    "vcs_url",
                }
                or row["ecosystem"] not in ("npm", "pypi")
                or row["scope"] not in ("required", "optional")
                or not isinstance(row["name"], str)
                or not isinstance(row["source"], str)
                or any(
                    row[field] is not None and not isinstance(row[field], str)
                    for field in ("version", "sha512", "vcs_url")
                )
                or (row["sha512"] is not None and re.fullmatch("[a-f0-9]{128}", row["sha512"]) is None)
            ):
                raise NativeReleaseSbomAdmissionError("invalid native SBOM component")
            result.append(SbomComponent(**row))

    for row in candidates:
        width = len(json.dumps(row, ensure_ascii=True, default=str)) + 128
        if rows and (size + width > 1024 * 1024 or len(rows) >= 4096):
            flush()
            rows, size = [], 0
        rows.append(row)
        size += width
    if rows:
        flush()
    return result


def _npm_fields(name: str, entry: Mapping[str, object]) -> dict[str, object]:
    ignored = entry.get("dev") is True or entry.get("link") is True
    return {
        "name": name,
        "entry": {
            **{key: entry.get(key) is True for key in ("dev", "link", "optional", "devOptional")},
            **{
                key: value if not ignored and isinstance(value := entry.get(key), str) else None
                for key in ("version", "integrity")
            },
        },
    }


def _npm_tree(dependencies: object) -> Iterable[dict[str, object]]:
    if isinstance(dependencies, Mapping):
        for name, entry in dependencies.items():
            if isinstance(name, str) and isinstance(entry, Mapping):
                yield _npm_fields(name, entry)
                yield from _npm_tree(entry.get("dependencies"))


def npm_components(text: str) -> list[SbomComponent]:
    try:
        lock = json.loads(text)
    except ValueError:
        return []
    if not isinstance(lock, Mapping):
        return []
    packages = lock.get("packages")
    if not isinstance(packages, Mapping):
        return _parse_components("npm", _npm_tree(lock.get("dependencies")))
    return _parse_components(
        "npm",
        (
            _npm_fields(
                alias if isinstance(alias := entry.get("name"), str) else key.rsplit("node_modules/", 1)[1],
                entry,
            )
            for key, entry in packages.items()
            if isinstance(key, str) and "node_modules/" in key and isinstance(entry, Mapping)
        ),
    )


def _requirements_wire(text: str, source: str) -> Iterable[dict[str, object]]:
    for raw in text.splitlines():
        line = raw.strip()
        # These forms cannot contain a pin under the native grammar. They
        # need not enter the bounded transport, regardless of their length.
        if not line or line.startswith(("#", "-")) or "==" not in line:
            continue
        if len(json.dumps(line, ensure_ascii=True)) > 1024 * 1024:
            encoded = projectable_requirement_line(line)
            yield {"line_zlib": encoded, "source": source}
        else:
            yield {"line": line, "source": source}


def projectable_requirement_line(line: str) -> str:
    # Lossless bounded compression is framing only; Rust still parses the
    # complete line, including extras and the suffix. No pin is inferred here.
    from .native_capability_projection import _encode

    value = _encode(line)
    assert isinstance(value, str)
    return base64.b64encode(zlib.compress(value.encode("utf-8"))).decode("ascii")


def requirements_components(text: str, source: str) -> list[SbomComponent]:
    return _parse_components("requirements", _requirements_wire(text, source))


def _uv_fields(entry: Mapping[str, object]) -> dict[str, object]:
    source = entry.get("source")
    public_source = (
        {
            **{key: True for key in ("editable", "virtual", "directory", "path") if key in source},
            **({"git": source["git"]} if isinstance(source.get("git"), str) else {}),
        }
        if isinstance(source, Mapping)
        else None
    )
    return {
        "name": entry.get("name") if isinstance(entry.get("name"), str) else None,
        "version": entry.get("version") if isinstance(entry.get("version"), str) else None,
        "source": public_source,
    }


def uv_components(text: str) -> list[SbomComponent]:
    try:
        lock = tomllib.loads(text)
    except (ValueError, TypeError):
        return []
    packages = lock.get("package")
    return (
        _parse_components(
            "uv",
            (_uv_fields(entry) for entry in packages if isinstance(entry, Mapping)),
        )
        if isinstance(packages, list)
        else []
    )


def launcher_components(servers: Sequence[object]) -> list[SbomComponent]:
    return _parse_components(
        "launcher",
        (
            {"package": package, "command": command}
            for server in servers
            if isinstance(package := getattr(server, "package", None), str)
            and isinstance(command := getattr(server, "command", None), str)
        ),
    )


def _is_dev_requirements(filename: str) -> bool:
    """requirements-dev.txt, requirements_test.txt and the like are not shipped."""

    words = re.split(r"[-_.]", filename.lower().removeprefix("requirements").removesuffix(".txt"))
    return any(word in _DEV_REQUIREMENTS for word in words)


def _locked_components(plugin_dir: Path) -> list[SbomComponent]:
    found: list[SbomComponent] = []
    if (text := _read(plugin_dir / "package-lock.json")) is not None:
        found.extend(npm_components(text))
    if (text := _read(plugin_dir / "uv.lock")) is not None:
        found.extend(uv_components(text))
    try:
        requirement_files = sorted(plugin_dir.glob("requirements*.txt"))
    except OSError:
        requirement_files = []
    for path in requirement_files:
        if _is_dev_requirements(path.name):
            continue
        if (text := _read(path)) is not None:
            found.extend(requirements_components(text, path.name))
    return found


def _select_components(plugin_dir: Path, servers: Sequence[object], *, cap: int | None) -> list[SbomComponent]:
    found, launchers = _locked_components(plugin_dir), launcher_components(servers)
    components = [*found, *launchers]
    if not components:
        return []
    locked = {(component.ecosystem, component.name) for component in found}
    facts = [(False, False) for _ in found] + [
        (component.version is None, (component.ecosystem, component.name) in locked) for component in launchers
    ]
    purls = [component.purl for component in components]
    if cap is not None:
        return [components[index] for index in select_component_ordinals(purls, facts, cap)]
    # Standalone collection is uncapped. Disjoint sorted rank ranges preserve
    # the original global order without putting actual PURLs on the native wire.
    ranks = {purl: rank for rank, purl in enumerate(sorted(set(purls)))}
    buckets: dict[int, list[int]] = {}
    for index, purl in enumerate(purls):
        buckets.setdefault(ranks[purl] // 50_000, []).append(index)
    result = []
    for bucket in sorted(buckets):
        indices = buckets[bucket]
        selected = select_component_ordinals([purls[i] for i in indices], [facts[i] for i in indices], 50_000)
        result.extend(components[indices[i]] for i in selected)
    return result


def collect_components(plugin_dir: Path, servers: Sequence[object]) -> list[SbomComponent]:
    """Collect the standalone component list without imposing the release document cap."""
    return _select_components(plugin_dir, servers, cap=None)


def _release_components(plugin_dir: Path, servers: Sequence[object]) -> list[SbomComponent]:
    return _select_components(plugin_dir, servers, cap=MAX_COMPONENTS)


def _sbom_fragments(
    components: Sequence[SbomComponent],
) -> Iterable[list[dict[str, object]]]:
    rows: list[dict[str, object]] = []
    size = 0
    for component in components:
        row: dict[str, object] = {
            "name": component.name,
            "purl": component.purl,
            "scope": component.scope,
            "source": component.source,
            "version": component.version,
            "sha512": component.sha512,
        }
        width = len(json.dumps(row, ensure_ascii=True)) + 128
        if rows and (size + width > 1024 * 1024 or len(rows) >= 2048):
            yield rows
            rows, size = [], 0
        rows.append(row)
        size += width
    if rows:
        yield rows


def build_plugin_release_sbom(
    *,
    plugin_dir: Path,
    servers: Sequence[object],
    repository: str,
    commit_sha: str,
    plugin_name: str | None,
    plugin_version: str | None,
    guard_version: str,
) -> PluginReleaseSbom | None:
    """The SBOM for one release, or None when it declares no packages or too many to list."""

    components = _release_components(plugin_dir, servers)
    if not components or len(components) > MAX_COMPONENTS:
        return None
    header = _sbom_project(
        {
            "op": "release_sbom_document",
            "phase": "header",
            "repository": repository,
            "commit_sha": commit_sha,
            "plugin_name": plugin_name,
            "plugin_version": plugin_version,
            "guard_version": guard_version,
        },
    )
    if (
        not isinstance(header, dict)
        or header.keys() != {"opening", "middle", "tail", "separator"}
        or not all(isinstance(v, str) for v in header.values())
    ):
        raise NativeReleaseSbomAdmissionError("invalid native SBOM header")
    rendered, references = [], []
    for batch in _sbom_fragments(components):
        answer = _sbom_project({"op": "release_sbom_document", "phase": "components", "components": batch})
        if (
            not isinstance(answer, dict)
            or answer.keys() != {"components", "references", "count"}
            or type(answer["count"]) is not int
            or answer["count"] != len(batch)
            or not isinstance(answer["components"], str)
            or not isinstance(answer["references"], str)
        ):
            raise NativeReleaseSbomAdmissionError("invalid native SBOM component fragment")
        rendered.append(answer["components"])
        references.append(answer["references"])
    separator = header["separator"]
    text = header["opening"] + separator.join(rendered) + header["middle"] + separator.join(references) + header["tail"]
    return PluginReleaseSbom(
        document=text,
        summary=SbomSummary(
            format="CycloneDX",
            spec_version=SPEC_VERSION,
            sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            components=len(components),
        ),
    )
