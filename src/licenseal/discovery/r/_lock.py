"""Shared edge-attribution helpers for R lockfiles (renv.lock, packrat.lock).

Both R lockfiles enumerate the pinned package set with per-package requirement
edges but carry no prod/dev marker — group attribution comes from the
``DESCRIPTION`` (``Imports``/``Depends``/``LinkingTo`` = prod roots,
``Suggests``/``Enhances`` = dev roots) via the same reverse-BFS the Hex /
Bundler paths use. A package a lockfile does not source from CRAN (GitHub,
GitLab, Bitbucket, Bioconductor, a URL, a local path) is emitted with an
``origin`` and is never looked up in the CRAN index. A local path inside the
scanned directory is the project's own code: it gets no row, and what it
requires is required by the project itself.
"""

from __future__ import annotations

from collections.abc import Iterable

from licenseal._graph import compute_direct_ancestors
from licenseal.discovery._origin import UNRECORDED, hosted_git_origin
from licenseal.models import Dependency, DependencyGroup, Ecosystem, strip_url_credentials

# (name, version, origin) of a lockfile entry. The origin is empty for a CRAN
# package and None for a local package of this project.
LockSpec = tuple[str, str, "str | None"]

_key = Ecosystem.R.identity

# The git hosting sites a lockfile names as a package source, and their hosts.
_GIT_HOSTS = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}


def hosted_origin(source: str, username: str, repository: str, revision: str, host: str) -> str:
    """Origin of a package a lockfile sources from a git hosting site, or ``""``.

    ``source`` is the lockfile's source label (``GitHub``, ``gitlab``, ...).
    ``host`` is the API host the lockfile records, when it records one
    (``api.github.com``, ``github.example.com/api/v3``); the site's public
    host is used otherwise. Empty when ``source`` is not such a site or the
    repository is not recorded.
    """
    default_host = _GIT_HOSTS.get(source.lower())
    if default_host is None or not (username and repository):
        return ""
    site = host.split("/", 1)[0].removeprefix("api.") or default_host
    return hosted_git_origin(site, f"{username}/{repository}", revision)


def source_label_origin(source: str) -> str:
    """Origin of a package whose lockfile entry records a source label and no locator."""
    return strip_url_credentials(source) or UNRECORDED


def _reachable(edges: dict[str, set[str]], roots: set[str]) -> set[str]:
    """Return every node reachable from any node in ``roots`` (BFS)."""
    if not roots:
        return set()
    reachable: set[str] = set(roots)
    front: set[str] = set(roots)
    while front:
        new_front: set[str] = set()
        for node in front:
            for child in edges.get(node, ()):
                if child in reachable:
                    continue
                reachable.add(child)
                new_front.add(child)
        front = new_front
    return reachable


def build_lock_dependencies(
    specs: Iterable[LockSpec],
    edges: dict[str, set[str]],
    *,
    direct_names: set[str],
    dev_direct_names: set[str],
    include_dev: bool,
) -> list[Dependency]:
    """Turn parsed lock specs + edges into Dependencies with group attribution.

    ``direct_names`` is the lowercased set of dep names declared in any
    DESCRIPTION; ``dev_direct_names`` is the subset declared only in
    ``Suggests`` / ``Enhances``. A package reachable from any PROD root is
    PROD; otherwise from a DEV root is DEV; an orphan (no path from any root)
    is PROD by conservative default. With ``include_dev=False`` the
    DEV-attributed entries are filtered out.

    A package that ``specs`` holds at two versions or from two sources has a
    row for each.
    """
    specs = dict.fromkeys(specs)
    name_case = {_key(name): name for name, _version, _origin in specs}

    # renv.lock / packrat.lock carry no explicit "direct dependency" marker.
    # When the project also declares no direct deps (a lock-only layout with no
    # DESCRIPTION — common for analysis projects and web apps), fall back to the
    # lockfile's own graph roots — packages not required by any other package in
    # the lock — as the direct set, so depth / group / ancestor attribution
    # stays meaningful instead of collapsing every package to an orphan.
    if not direct_names:
        required = {child for children in edges.values() for child in children}
        direct_names = {name for name in name_case if name not in required}
    else:
        # The lockfile lists what the project's own packages require, also
        # where their DESCRIPTION could not be read.
        own = [_key(name) for name, _version, origin in specs if origin is None]
        own_requirements = {child for name in own for child in edges[name]}
        direct_names = direct_names | own_requirements
        dev_direct_names = dev_direct_names - own_requirements

    prod_root_names = direct_names - dev_direct_names
    dev_root_names = dev_direct_names & direct_names
    prod_reachable = _reachable(edges, prod_root_names)
    dev_reachable = _reachable(edges, dev_root_names) - prod_reachable

    # Every root with a row in the report: without the dev dependencies, none
    # that only they need.
    reported_roots = direct_names if include_dev else direct_names - dev_reachable
    roots_for_attribution = {n: name_case[n] for n in reported_roots if n in name_case}
    ancestors = compute_direct_ancestors(edges, roots_for_attribution)

    out: list[Dependency] = []
    for orig_name, version, origin in specs:
        if origin is None:
            continue
        normalized = _key(orig_name)
        is_direct = normalized in direct_names
        if normalized in dev_reachable:
            group = DependencyGroup.DEV
        elif normalized in prod_reachable:
            group = DependencyGroup.PROD
        elif is_direct:  # pragma: no cover - direct deps are always reachable from their own root
            group = DependencyGroup.DEV if normalized in dev_root_names else DependencyGroup.PROD
        else:
            # Orphan transitive (no path from any root) — conservative PROD,
            # matching the Hex / Bundler / Go orphan posture.
            group = DependencyGroup.PROD

        if group == DependencyGroup.DEV and not include_dev:
            continue

        out.append(
            Dependency(
                name=orig_name,
                version_constraint=f"=={version}" if version else "",
                ecosystem=Ecosystem.R,
                group=group,
                depth=0 if is_direct else 1,
                direct_ancestors=() if is_direct else ancestors.get(normalized, ()),
                origin=origin,
            )
        )
    return out
