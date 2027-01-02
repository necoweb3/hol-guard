#!/usr/bin/env python3
"""Prepare Agent Clusters approval of one published alpha. Writes files; deploys nothing.

Accepts only alphas built from main. A pull request alpha is refused on purpose:
its build attestation names the dispatch commit on main, not the commit it ships.

Checks the published wheels and the signed Desktop Core archive, then writes the
next signer inventory and the next revocation allowlist. Apply the allowlist
before the inventory. Undo in the opposite order. Run on macOS, because the
Desktop Core check reads the Apple code signature.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

_SCRIPTS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(_SCRIPTS), str(_SCRIPTS / "release")]

from issue_agent_network_alpha_capability import verify_artifact  # noqa: E402
from verify_agent_network_release import eligible  # noqa: E402
from verify_desktop_core_attestation import sha256_file, verify_archive  # noqa: E402

_WHEELS = {
    "aarch64-apple-darwin": "macosx_11_0_arm64",
    "x86_64-apple-darwin": "macosx_13_0_x86_64",
    "aarch64-unknown-linux-musl": "manylinux_2_17_aarch64",
    "x86_64-unknown-linux-musl": "manylinux_2_17_x86_64",
    "x86_64-pc-windows-msvc": "win_amd64",
    "aarch64-pc-windows-msvc": "win_arm64",
}
_DESKTOP_TARGET = "aarch64-apple-darwin"
# The same shape the signer and the capability contract accept. It has no wildcard.
_REFERENCE = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_RECORD_FIELDS = {
    "package_version",
    "build_identity",
    "artifact_family",
    "artifact",
    "verified_sha256",
    "revocation_reference",
}
Record = dict[str, str]


def _gh(*arguments: str) -> str:
    result = subprocess.run(["gh", *arguments], check=False, capture_output=True, text=True, timeout=180)
    if result.returncode != 0:
        raise ValueError(f"gh {arguments[0]} {arguments[1]} failed: {result.stderr.strip()[:400]}")
    return result.stdout


def require_tag(repository: str, version: str, source_sha: str) -> None:
    target = json.loads(_gh("api", f"repos/{repository}/git/ref/tags/alpha/v{version}"))["object"]
    if target["type"] == "tag":
        target = json.loads(_gh("api", f"repos/{repository}/git/tags/{target['sha']}"))["object"]
    if target["type"] != "commit" or target["sha"] != source_sha:
        raise ValueError("the alpha tag does not point at the requested commit")


def published_digests(repository: str, version: str) -> dict[str, str]:
    """Return the live asset digests. A withdrawn or draft release cannot be approved."""
    release = json.loads(_gh("api", f"repos/{repository}/releases/tags/alpha/v{version}"))
    if release["draft"] is not False or release["prerelease"] is not True:
        raise ValueError("the alpha is not a published prerelease")
    return {asset["name"]: asset["digest"] for asset in release["assets"]}


def _attested(asset: Path, repository: str, workflow: str, *extra: str) -> None:
    _gh(
        "attestation",
        "verify",
        str(asset),
        "--repo",
        repository,
        "--signer-workflow",
        f"{repository}/.github/workflows/{workflow}",
        "--source-ref",
        "refs/heads/main",
        "--deny-self-hosted-runners",
        *extra,
    )


def verified_records(args: argparse.Namespace) -> list[Record]:
    """Return one record for each shipped artifact, or raise if any is missing or unproven."""
    records = []
    published = published_digests(args.repository, args.version)

    def add(artifact: Path, family: str, target: str, reference: str) -> None:
        digest = sha256_file(artifact)
        if published.get(artifact.name) != f"sha256:{digest}":
            raise ValueError(f"{artifact.name} differs from the published release")
        verify_artifact(
            argparse.Namespace(
                version=args.version, build_sha=args.source_sha, artifact=artifact, verified_sha256=digest
            ),
            artifact_family=family,
            release_target=target,
        )
        records.append(
            {
                "package_version": args.version,
                "build_identity": args.source_sha,
                "artifact_family": family,
                "release_target": target,
                "artifact": str(args.artifact_root / artifact.name),
                "verified_sha256": digest,
                "revocation_reference": reference,
            }
        )

    bundle = args.assets / f"hol-guard-v{args.version}.intoto.jsonl"
    for target, platform in _WHEELS.items():
        wheel = args.assets / f"hol_guard-{args.version}-py3-none-{platform}.whl"
        try:
            _attested(
                wheel,
                args.repository,
                "publish.yml",
                "--bundle",
                str(bundle),
                "--source-digest",
                args.source_sha,
                "--signer-digest",
                args.source_sha,
            )
        except ValueError as error:
            raise ValueError(
                f"attestation check failed for {wheel.name}; "
                f"publish.yml must have attested it from this commit on main ({error})"
            ) from error
        add(wheel, "native-wheel", target, args.native_reference)

    base = args.assets / f"hol-guard-core-{args.version}-{_DESKTOP_TARGET}.onedir"
    archive, manifest, marker = (Path(f"{base}{suffix}") for suffix in (".zip", ".json", ".attested.json"))
    for asset in (archive, manifest, marker):
        _attested(asset, args.repository, "desktop-core-alpha-feed.yml")
    verify_archive(
        archive,
        manifest,
        marker,
        version=args.version,
        source_commit=args.source_sha,
        source_tag=f"alpha/v{args.version}",
        target=_DESKTOP_TARGET,
        expected_team_id=args.team_id,
        channel="alpha",
    )
    add(archive, "desktop-core", _DESKTOP_TARGET, args.desktop_reference)
    return records


def load_inventory(raw: bytes) -> list[Record]:
    records = json.loads(raw)
    if not isinstance(records, list):
        raise ValueError("the current inventory must be a list")
    seen = set()
    for record in records:
        if (
            not isinstance(record, dict)
            or record.keys() - {"release_target"} != _RECORD_FIELDS
            or not all(isinstance(value, str) for value in record.values())
            or not eligible(record["package_version"], record["build_identity"])
            or not _REFERENCE.fullmatch(record["revocation_reference"])
        ):
            raise ValueError("the current inventory has an invalid record")
        key = tuple(
            record.get(name) for name in ("package_version", "build_identity", "artifact_family", "release_target")
        )
        if key in seen:
            raise ValueError("the current inventory has a duplicate record")
        seen.add(key)
    return records


def load_allowlist(raw: bytes) -> list[str]:
    references = json.loads(raw)
    if (
        not isinstance(references, list)
        or not all(isinstance(value, str) and _REFERENCE.fullmatch(value) for value in references)
        or len(set(references)) != len(references)
    ):
        raise ValueError("the current allowlist must be a JSON list of unique references without wildcards")
    return references


def promote(
    inventory: list[Record], allowlist: list[str], records: list[Record]
) -> tuple[list[Record], list[str], bool]:
    """Append one alpha. Existing records and references are never edited, reordered or removed."""

    def identity(items: list[Record]) -> list[list[tuple[str, str]]]:
        # The storage path may differ between hosts; the verified digest may not.
        return sorted(sorted((key, value) for key, value in item.items() if key != "artifact") for item in items)

    version = records[0]["package_version"]
    references = list(dict.fromkeys(record["revocation_reference"] for record in records))
    current = [record for record in inventory if record["package_version"] == version]
    if current:
        if identity(current) != identity(records):
            raise ValueError("this version is already in the inventory with different contents")
        if not set(references) <= set(allowlist):
            raise ValueError("this version was approved before and has since been revoked")
        return inventory, allowlist, False
    if any(record["revocation_reference"] in references for record in inventory):
        raise ValueError("a new reference already belongs to another version")
    # A reference that is already allowed means an earlier attempt stopped halfway.
    missing = [reference for reference in references if reference not in allowlist]
    return inventory + records, allowlist + missing, True


def _rendered(value: object) -> bytes:
    return (json.dumps(value, indent=2) + "\n").encode()


def prepare(args: argparse.Namespace) -> dict[str, object]:
    if not eligible(args.version, args.source_sha):
        raise ValueError("a canonical alpha version and a full commit SHA are required")
    for reference in (args.native_reference, args.desktop_reference):
        if not _REFERENCE.fullmatch(reference):
            raise ValueError("references must have 1 to 128 identifier characters")
    if args.native_reference == args.desktop_reference:
        raise ValueError("wheels and Desktop Core need separate references")
    if not args.artifact_root.is_absolute():
        raise ValueError("the artifact root must be an absolute path on the signing host")
    if args.output.exists():
        raise ValueError("the output directory already exists")
    inventory_raw, allowlist_raw = args.inventory.read_bytes(), args.allowlist.read_bytes()
    inventory, allowlist = load_inventory(inventory_raw), load_allowlist(allowlist_raw)
    require_tag(args.repository, args.version, args.source_sha)
    records = verified_records(args)
    next_inventory, next_allowlist, changed = promote(inventory, allowlist, records)
    outputs = {"inventory.json": _rendered(next_inventory), "allowlist.json": _rendered(next_allowlist)}
    evidence = {
        "schema": "hol-guard-agent-network-promotion.v1",
        "version": args.version,
        "source_sha": args.source_sha,
        "changed": changed,
        "apply_order": ["allowlist.json", "inventory.json"],
        "records_before": len(inventory),
        "records_after": len(next_inventory),
        "references_added": next_allowlist[len(allowlist) :],
        # Before applying, confirm the live inputs still have these digests.
        "input_sha256": {
            "inventory": hashlib.sha256(inventory_raw).hexdigest(),
            "allowlist": hashlib.sha256(allowlist_raw).hexdigest(),
        },
        "output_sha256": {name: hashlib.sha256(content).hexdigest() for name, content in outputs.items()},
        "artifacts": {Path(record["artifact"]).name: record["verified_sha256"] for record in records},
    }
    # Write beside the destination and rename, so a failed run leaves no partial output.
    with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".promotion-") as directory:
        staged = Path(directory) / "output"
        staged.mkdir(mode=0o700)
        for name, content in (outputs | {"evidence.json": _rendered(evidence)}).items():
            (staged / name).write_bytes(content)
        staged.rename(args.output)
    return evidence


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", default="hashgraph-online/hol-guard")
    parser.add_argument("--version", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--assets", required=True, type=Path, help="directory with the published release assets")
    parser.add_argument("--inventory", required=True, type=Path, help="current signer inventory")
    parser.add_argument("--allowlist", required=True, type=Path, help="current allowlist as a JSON list")
    parser.add_argument("--artifact-root", required=True, type=PurePosixPath, help="artifact directory on the signer")
    parser.add_argument("--native-reference", required=True)
    parser.add_argument("--desktop-reference", required=True)
    parser.add_argument("--team-id", required=True)
    parser.add_argument("--output", required=True, type=Path, help="directory to create; it must not exist")
    args = parser.parse_args()
    try:
        evidence = prepare(args)
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(f"promotion refused: {error}", file=sys.stderr)
        return 1
    print(json.dumps(evidence, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
