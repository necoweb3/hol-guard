"""Historical dependency projection, kept only as an independent test oracle."""

from __future__ import annotations

from codex_plugin_scanner.dependency_declarations import _MAX_DECLARATIONS, DependencyDeclaration, _ManifestEntry


def _compatibility_projection(
    facts: tuple[tuple[set[_ManifestEntry], bool], ...],
) -> tuple[tuple[DependencyDeclaration, ...], bool]:
    scopes_by_dependency: dict[tuple[str, str], set[str]] = {}
    for entries, _incomplete in facts:
        for ecosystem, identity, scope in entries:
            scopes_by_dependency.setdefault((ecosystem, identity), set()).add(scope)
    declarations = [
        DependencyDeclaration(ecosystem, tuple(sorted(scopes)))
        for (ecosystem, _), scopes in scopes_by_dependency.items()
    ]
    return (
        tuple(sorted(declarations)[:_MAX_DECLARATIONS]),
        any(incomplete for _, incomplete in facts) or len(declarations) > _MAX_DECLARATIONS,
    )
