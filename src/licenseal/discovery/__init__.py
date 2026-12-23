"""Dependency discovery across ecosystems."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath

from licenseal.analysis.compatibility import is_recognised_project_license
from licenseal.analysis.spdx import normalize_license, normalize_r_license
from licenseal.discovery._read import MANIFESTS_WITHOUT_LOCKFILE_FORMAT
from licenseal.discovery._walk import (
    scan_scope,
    shared_walk_cache,
    walk_project_files_matching,
    with_scan_scope,
)
from licenseal.discovery.dotnet import (
    detect_project_license_csproj,
    discover_msbuild_dependencies,
    discover_packages_config_dependencies,
    discover_paket_dependencies,
)
from licenseal.discovery.dotnet.csproj import _PROJECT_EXTENSIONS
from licenseal.discovery.go.go_mod import discover_go_mod_dependencies
from licenseal.discovery.hex import (
    detect_project_license_mix_exs,
    discover_erlang_mk_dependencies,
    discover_mix_exs_dependencies,
    discover_rebar_config_dependencies,
    workspace_hex_names,
)
from licenseal.discovery.java import (
    detect_project_license_pom_xml,
    discover_build_gradle_dependencies,
    discover_pom_xml_dependencies,
)
from licenseal.discovery.npm.package_json import (
    detect_project_license_package_json,
    discover_npm_dependencies,
)
from licenseal.discovery.php import (
    detect_project_license_composer_json,
    discover_composer_dependencies,
)
from licenseal.discovery.python.dynamic import record_dynamic_lists
from licenseal.discovery.python.pipfile import discover_pipfile_dependencies
from licenseal.discovery.python.pyproject import (
    detect_project_license_pyproject,
    discover_pyproject_dependencies,
)
from licenseal.discovery.python.requirements import (
    RequirementsFiles,
    discover_requirements_dependencies,
)
from licenseal.discovery.python.setup_cfg import (
    detect_project_license_setup_cfg,
    discover_setup_cfg_dependencies,
)
from licenseal.discovery.python.setup_py import (
    detect_project_license_setup_py,
    discover_setup_py_dependencies,
)
from licenseal.discovery.r import (
    detect_project_license_description,
    discover_description_dependencies,
    workspace_r_names,
)
from licenseal.discovery.ruby import (
    detect_project_license_gemspec,
    discover_gemfile_dependencies,
    discover_gemspec_dependencies,
    off_registry_gems,
    workspace_gemspec_names,
)
from licenseal.discovery.rust.cargo_toml import (
    detect_project_license_cargo_toml,
    discover_cargo_toml_dependencies,
)
from licenseal.models import Dependency, DependencyGroup, strip_url_credentials


@dataclass(frozen=True)
class ProjectLicense:
    """The license the scanned project's dependencies are judged against.

    ``license`` is the SPDX form of what a manifest in the scanned directory
    declares, and ``source`` that manifest's file name. When no such manifest
    declares a license the compatibility check recognises, ``license`` is
    ``"Proprietary"`` and ``source`` is empty.

    ``declared`` holds ``(manifest, value as declared)`` for the manifest that
    decides, followed by every other manifest in the scanned directory whose
    license differs from it. It is empty when nothing is declared, has more
    than one entry when manifests disagree, and has entries beside an empty
    ``source`` when the deciding value is not a recognised license.
    """

    license: str = "Proprietary"
    source: str = ""
    declared: tuple[tuple[str, str], ...] = ()


def _named(filename: str) -> Callable[[str], bool]:
    """Name test for a manifest that has one fixed file name."""
    return lambda name: name == filename


# The manifests that can declare the project's own license, in the order they
# are consulted: a test for the file name, the probe that reads the declared
# value from one such file, and what turns that value into SPDX. pyproject.toml
# comes first as the modern canonical source, and setup.py ahead of the other
# ecosystems so legacy Python projects still surface their license. Only R's
# license grammar needs a normalizer of its own.
#
# A .NET solution usually has no project file in its root: its projects live
# in subdirectories and take shared package properties, the license among
# them, from the root ``Directory.Build.props``, which MSBuild imports into
# each of them. That file is the same XML as a project file and is read by
# the same probe: the properties of its own ``<PropertyGroup>`` elements,
# whatever their ``Condition``, and nothing it imports. A project file in the
# scanned directory is consulted first, as its own property overrides the
# imported one.
_PROJECT_LICENSE_MANIFESTS: tuple[
    tuple[Callable[[str], bool], Callable[[Path], str], Callable[[str], str]], ...
] = (
    (_named("pyproject.toml"), detect_project_license_pyproject, normalize_license),
    (_named("setup.cfg"), detect_project_license_setup_cfg, normalize_license),
    (_named("setup.py"), detect_project_license_setup_py, normalize_license),
    (_named("package.json"), detect_project_license_package_json, normalize_license),
    (_named("Cargo.toml"), detect_project_license_cargo_toml, normalize_license),
    (_named("pom.xml"), detect_project_license_pom_xml, normalize_license),
    (
        lambda name: name.lower().endswith(_PROJECT_EXTENSIONS),
        detect_project_license_csproj,
        normalize_license,
    ),
    (_named("Directory.Build.props"), detect_project_license_csproj, normalize_license),
    (_named("composer.json"), detect_project_license_composer_json, normalize_license),
    (lambda name: name.endswith(".gemspec"), detect_project_license_gemspec, normalize_license),
    (_named("mix.exs"), detect_project_license_mix_exs, normalize_license),
    (_named("DESCRIPTION"), detect_project_license_description, normalize_r_license),
)


@with_scan_scope
def detect_project_license(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> ProjectLicense:
    """Detect the project's own license from the manifests in ``project_path`` itself.

    Only files directly in the scanned directory are read. A manifest further
    down belongs to a sub-package and its license is that package's: letting
    it decide would judge every dependency of the project against whichever
    nested package the walk reached first.

    The first manifest in ``_PROJECT_LICENSE_MANIFESTS`` order that declares a
    license decides. A value the compatibility check does not recognise is
    not used: the project is then judged as ``Proprietary``, the strictest
    row, like a project that declares nothing.
    """
    # The walk is the one dependency discovery shares, which is what
    # ``exclude_paths`` is for here: an excluded directory holds no file of
    # the scanned directory itself.
    with shared_walk_cache():
        root_files = [
            path
            for path in walk_project_files_matching(
                project_path, lambda _name: True, exclude_paths=exclude_paths
            )
            if path.parent == project_path
        ]
    declarations: list[tuple[str, str, str]] = []
    for is_manifest, probe, normalize in _PROJECT_LICENSE_MANIFESTS:
        for path in root_files:
            if is_manifest(path.name):
                declared = probe(path)
                if declared:
                    shown = strip_url_credentials(declared)
                    declarations.append((path.name, shown, normalize(declared)))
    if not declarations:
        return ProjectLicense()
    manifest, declared, spdx = declarations[0]
    reported = (
        (manifest, declared),
        *((name, value) for name, value, other in declarations[1:] if other != spdx),
    )
    if is_recognised_project_license(spdx):
        return ProjectLicense(license=spdx, source=manifest, declared=reported)
    return ProjectLicense(declared=reported)


def discover_all_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    lockfiles_read: bool = True,
) -> tuple[list[Dependency], dict[str, int]]:
    """Discover all dependencies in a project across ecosystems.

    Returns ``(deduped_deps, local_filter_counts)``. A package that several
    manifests declare with different version constraints is in
    ``deduped_deps`` once per constraint; two declarations with the same
    constraint are one entry that carries the extras of both and is PROD
    when either is, unless only one of their manifests can have a lockfile.
    ``local_filter_counts``
    is keyed by ecosystem name (``"python"``, ``"npm"``, ``"rust"``, ``"go"``,
    ``"java"``) and holds the number of deps removed from each ecosystem
    because their name matched a workspace-local package. Ecosystems that
    filtered zero deps are still present with value ``0``. The Go filter
    covers both implicit monorepos (any in-tree ``go.mod``'s declared
    module) and explicit Go workspaces (``go.work`` ``use`` directives).
    The Java filter covers multi-module Maven projects (``<modules>`` +
    per-submodule ``pom.xml`` artifact coordinates); the Gradle side has
    no workspace-local filter (see :mod:`.java.build_gradle` docstring).

    ``lockfiles_read`` is false for a scan that will not read lockfiles (a
    direct-only scan). A manifest that needs its lockfile to say where a
    package comes from is then a gap even when that lockfile exists.

    Every per-ecosystem discover/workspace probe below walks the project tree;
    wrapping them in :func:`shared_walk_cache` collapses the ~25 walks into a
    single one, so scan time no longer grows linearly with ecosystem count.
    """
    with shared_walk_cache(), scan_scope(project_path, exclude_paths):
        return _discover_all_dependencies(
            project_path, exclude_paths=exclude_paths, lockfiles_read=lockfiles_read
        )


def _discover_all_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    lockfiles_read: bool = True,
) -> tuple[list[Dependency], dict[str, int]]:
    deps: list[Dependency] = []

    # Python sources
    files = RequirementsFiles(project_path)
    py_deps, py_filtered = discover_pyproject_dependencies(
        project_path, exclude_paths=exclude_paths, files=files
    )
    deps.extend(py_deps)
    deps.extend(
        discover_requirements_dependencies(project_path, exclude_paths=exclude_paths, files=files)
    )
    deps.extend(
        discover_setup_cfg_dependencies(project_path, exclude_paths=exclude_paths, files=files)
    )
    deps.extend(discover_setup_py_dependencies(project_path, exclude_paths=exclude_paths))
    deps.extend(discover_pipfile_dependencies(project_path, exclude_paths=exclude_paths))
    record_dynamic_lists(project_path, exclude_paths=exclude_paths, lockfiles_read=lockfiles_read)

    # npm sources
    npm_deps, npm_filtered = discover_npm_dependencies(project_path, exclude_paths=exclude_paths)
    deps.extend(npm_deps)

    # Rust sources
    rust_deps, rust_filtered = discover_cargo_toml_dependencies(
        project_path, exclude_paths=exclude_paths
    )
    deps.extend(rust_deps)

    # Go sources
    go_deps, go_filtered = discover_go_mod_dependencies(project_path, exclude_paths=exclude_paths)
    deps.extend(go_deps)

    # Java / JVM sources (Maven + Gradle). Gradle side has no workspace-local
    # filter, so ``java_filtered`` is just the Maven multi-module filter count.
    maven_deps, maven_filtered = discover_pom_xml_dependencies(
        project_path, exclude_paths=exclude_paths
    )
    deps.extend(maven_deps)
    gradle_deps, _ = discover_build_gradle_dependencies(
        project_path, exclude_paths=exclude_paths, lockfiles_read=lockfiles_read
    )
    deps.extend(gradle_deps)

    # .NET sources (NuGet + Paket).
    msbuild_deps, dotnet_filtered = discover_msbuild_dependencies(
        project_path, exclude_paths=exclude_paths
    )
    deps.extend(msbuild_deps)
    packages_config_deps, _ = discover_packages_config_dependencies(
        project_path, exclude_paths=exclude_paths
    )
    deps.extend(packages_config_deps)
    paket_deps, _ = discover_paket_dependencies(project_path, exclude_paths=exclude_paths)
    deps.extend(paket_deps)

    # PHP / Composer sources
    php_deps, php_filtered = discover_composer_dependencies(
        project_path, exclude_paths=exclude_paths, lockfiles_read=lockfiles_read
    )
    deps.extend(php_deps)

    # Ruby / RubyGems sources. The gemspec layer publishes the workspace-
    # internal gem-name set (monorepo gemspecs reference each other); pass
    # it to the Gemfile parser so sibling references are filtered before
    # any registry lookup.
    ruby_workspace_names = workspace_gemspec_names(project_path, exclude_paths=exclude_paths)
    gemspec_deps, gemspec_filtered = discover_gemspec_dependencies(
        project_path,
        exclude_paths=exclude_paths,
        workspace_names=ruby_workspace_names,
        lockfiles_read=lockfiles_read,
    )
    gemfile_deps, gemfile_filtered = discover_gemfile_dependencies(
        project_path,
        exclude_paths=exclude_paths,
        workspace_names=ruby_workspace_names,
    )
    # Which gems do not come from the registry is known of a Gemfile and its
    # gemspecs together.
    off_registry = off_registry_gems(project_path, exclude_paths=exclude_paths)
    deps.extend(
        replace(dep, off_registry_names=off_registry.get(dep.source, frozenset()))
        for dep in (*gemspec_deps, *gemfile_deps)
    )
    ruby_filtered = gemspec_filtered + gemfile_filtered

    # Hex sources (Elixir Mix + Erlang rebar3 + erlang.mk; one hex.pm registry).
    # Monorepo apps reference each other (Mix umbrella in_umbrella:/path:, or
    # erlang.mk monorepo sub-apps), so collect the in-tree app-name set —
    # mix.exs `app:` ∪ erlang.mk `PROJECT` — and filter sibling references
    # before any hex.pm lookup.
    hex_workspace_names = workspace_hex_names(project_path, exclude_paths=exclude_paths)
    mix_deps, mix_filtered = discover_mix_exs_dependencies(
        project_path,
        exclude_paths=exclude_paths,
        workspace_names=hex_workspace_names,
    )
    deps.extend(mix_deps)
    rebar_deps, rebar_filtered = discover_rebar_config_dependencies(
        project_path,
        exclude_paths=exclude_paths,
        workspace_names=hex_workspace_names,
        lockfiles_read=lockfiles_read,
    )
    deps.extend(rebar_deps)
    erlang_mk_deps, erlang_mk_filtered = discover_erlang_mk_dependencies(
        project_path,
        exclude_paths=exclude_paths,
        workspace_names=hex_workspace_names,
    )
    deps.extend(erlang_mk_deps)
    hex_filtered = mix_filtered + rebar_filtered + erlang_mk_filtered

    # R / CRAN sources (DESCRIPTION manifest; renv.lock / packrat.lock are
    # resolved in the transitive stage). Multi-package R repos reference sibling
    # packages by name, so collect the in-tree DESCRIPTION ``Package:`` set and
    # filter those before any CRAN lookup.
    r_workspace_names = workspace_r_names(project_path, exclude_paths=exclude_paths)
    r_deps, r_filtered = discover_description_dependencies(
        project_path,
        exclude_paths=exclude_paths,
        workspace_names=r_workspace_names,
        lockfiles_read=lockfiles_read,
    )
    deps.extend(r_deps)

    # Deduplicate, preserving discovery order. Two declarations are one
    # dependency when they name the same package (``registry_identity``, the
    # ecosystem's own rule) with the same version constraint. Manifests that
    # ask for different versions of a package each keep their declaration, so
    # each version is resolved and reported under the manifest that asks for
    # it. A dependency declared from a git repository, a URL, or a path is
    # not the registry package of the same name and takes no version from a
    # registry: its origin is part of the key, and its constraint is not.
    # A version that a pom.xml leaves to its parents is not known before the
    # next stage reads them, and can be another one for each module. A manifest
    # that no lockfile can be asked of does not stand for one that lacks its
    # lockfile: that is reported of each manifest, and the rows are merged then.
    index_by_key: dict[tuple[str, str, str, str, str, bool], int] = {}
    unique: list[Dependency] = []
    for dep in deps:
        constraint = "" if dep.origin else dep.version_constraint.strip()
        left_open = dep.source.endswith("pom.xml") and (not constraint or "${" in constraint)
        module = dep.source if left_open and not dep.origin else ""
        no_lockfile = PurePosixPath(dep.source).name in MANIFESTS_WITHOUT_LOCKFILE_FORMAT
        key = (
            dep.ecosystem.value,
            dep.registry_identity,
            constraint,
            dep.origin,
            module,
            no_lockfile,
        )
        existing_index = index_by_key.get(key)
        if existing_index is None:
            index_by_key[key] = len(unique)
            unique.append(dep)
            continue

        # The same requirement, declared twice. Every extra either
        # declaration asks for is needed. It ships when either declaration
        # does, and a production declaration is then the one reported. A name
        # is taken from the registry when one of their projects does so.
        existing = unique[existing_index]
        kept = existing
        if existing.group == DependencyGroup.DEV and dep.group == DependencyGroup.PROD:
            kept = dep
        extras = existing.extras | dep.extras
        off_registry_names = existing.off_registry_names & dep.off_registry_names
        if (extras, off_registry_names) != (kept.extras, kept.off_registry_names):
            kept = replace(kept, extras=extras, off_registry_names=off_registry_names)
        unique[existing_index] = kept

    local_filter_counts = {
        "python": py_filtered,
        "npm": npm_filtered,
        "rust": rust_filtered,
        "go": go_filtered,
        "java": maven_filtered,
        "dotnet": dotnet_filtered,
        "php": php_filtered,
        "ruby": ruby_filtered,
        "hex": hex_filtered,
        "r": r_filtered,
    }
    return unique, local_filter_counts
