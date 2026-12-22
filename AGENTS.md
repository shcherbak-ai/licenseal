# Agents

Instructions for AI coding agents working on this codebase.

## Project

licenseal — CLI tool that scans dependency manifests for Python (PyPI), JavaScript / TypeScript (npm), Rust (crates.io), Go (deps.dev), Java / JVM (Maven Central + deps.dev), .NET (NuGet.org + deps.dev), PHP (Packagist), Ruby (RubyGems + deps.dev), Elixir / Erlang (Hex / hex.pm), and R / CRAN (cran.r-project.org), resolves licenses from those registries, and checks compatibility against the project's license.

## Philosophy

- Keep `licenseal` narrow: it is a license checker, not a policy exception manager. Transitive scanning is the default; `--no-transitive` opts out.
- Prefer strict, fail-closed behavior over permissive guesses.
- Manual review can override flagged findings when a maintainer has better license information than the resolver.
- Do not expand the tool into legal workflow or approval tracking unless the user explicitly asks for that tradeoff.

## Architecture

```text
src/licenseal/
  cli.py                      Click CLI entry point
  models.py                   Dataclasses and enums (Dependency, LicenseInfo, RiskLevel, Ecosystem)
  report.py                   Output renderers (table, JSON, Markdown) with hierarchical layout
  review.py                   licenseal.review.toml loading, validation, templating
  transitive.py               Transitive resolution: lockfile first, registry walk for what no lockfile covers
  _graph.py                   Reverse BFS for group and direct-ancestor attribution (`compute_direct_ancestors`)
  _concurrency.py             `map_with_context`: thread-pool fan-out that carries the caller's context into each worker
  analysis/
    spdx.py                   License string → SPDX expression (`normalize_license`, `normalize_r_license`)
    risk.py                   SPDX ID → RiskLevel classification
    compatibility.py          Project-versus-dependency compatibility matrix
  data/                       Package data: the bundled review skill (`claude_skill.md`) and the vendored SPDX ID list
  discovery/
    __init__.py               `discover_all_dependencies`; `detect_project_license` for the manifests of the scanned directory
    _origin.py                Origin strings for git, URL, and path dependencies (`git_origin`, `url_origin`, `path_origin`); `is_own_by_name`
    _paths.py                 `static_path`: a path that a Gemfile or a mix.exs computes from the place of its own file
    _read.py                  Every manifest and lockfile read and parse; records analysis gaps; `rejected_path_reference`
    _tokens.py                Tokens and paired brackets of the manifests that are program code (`Code`), and what their scanners share (`Scanner`)
    _walk.py                  `walk_project_files`, the shared directory walk and its skip rules; `is_walked_directory`
    python/
      pyproject.py            pyproject.toml (PEP 621, Poetry, PEP 735, `[tool.uv.sources]`)
      requirements.py         requirements*.txt; follows `-r` includes inside the scanned directory, never reads `-c` constraints
      setup_cfg.py            setup.cfg (dependencies from every file in the tree, project license from the scanned directory's file only)
      setup_py.py             setup.py, read with `ast.parse` and never executed
      pipfile.py              Pipfile
      dynamic.py              The gap for a `[project] dynamic` list that no file read holds
      lockfiles.py            uv.lock and poetry.lock (edge-aware), Pipfile.lock (section-based)
    npm/
      package_json.py         package.json (recursive, skips node_modules, filters workspace-internal names)
      _specs.py               Classifies an npm spec or a lockfile `resolved` value: registry, git, tarball URL, or path (`path_spec`)
      lockfiles.py            package-lock.json (v1, v2/v3), pnpm-lock.yaml (v6, v9), yarn.lock (v1, Berry), bun.lock; `find_npm_lockfiles`
    rust/
      cargo_toml.py           Cargo.toml (`[workspace.dependencies]` is a version catalog); `cargo_sources` feeds the Cargo.lock pass and the registry walk
      lockfiles.py            Cargo.lock (edge-aware)
    go/
      go_mod.py               go.mod (`require`, `replace`, `// indirect`, the Go 1.24+ `tool` directive) and go.work (`use`, `replace`)
      lockfile.py             go.sum; the edge graph and group attribution live in transitive.py
    java/
      pom_xml.py              pom.xml (multi-module reactor, parent chain, `<dependencyManagement>`, BOM imports, `${…}` properties)
      _code.py                Tokens of a Groovy or Kotlin build file, and its names with one static value
      build_gradle.py         build.gradle[.kts], a static parser for the declarations written out; docs/ecosystems/java.md lists what it skips
      gradle_lockfile.py      gradle.lockfile (PROD/DEV split by classpath)
    dotnet/
      _msbuild.py             Evaluates MSBuild files in the order a build imports them: properties first, then items; conditions and `<Import>`
      csproj.py               The dependencies of .csproj / .fsproj / .vbproj (SDK-style and legacy), Directory.Build.props / .targets, and Directory.Packages.props (Central Package Management)
      packages_config.py      packages.config (legacy NuGet 2.x)
      paket.py                paket.dependencies and paket.lock; the more-indented lines under a lock package are edges, never packages
      lockfiles.py            packages.lock.json and project.assets.json (edge-aware, unioned across target frameworks)
    php/
      _repositories.py        What a composer.json's `repositories` and a package's `source` / `dist` say of where it comes from, shared by the two parsers
      composer_json.py        composer.json (`require`, `require-dev`, `repositories`)
      lockfiles.py            composer.lock, with the embedded license map the resolver reads before any request
    ruby/
      _code.py                Ruby text → tokens, and the calls in them; no Ruby is ever executed
      gemfile.py              Gemfile and gems.rb
      gemspec.py              *.gemspec
      lockfiles.py            Gemfile.lock and gems.locked
    hex/
      _elixir.py              Elixir text → tokens, and the lists a module builds (`Module`); no Elixir is ever executed
      mix_exs.py              mix.exs
      mix_lock.py             mix.lock (edge-aware)
      _erlang.py              Erlang terms → tokens, and the source tuples shared by the two rebar files (`source_origin`)
      rebar_config.py         rebar.config; the gap for a rebar.config.script
      rebar_lock.py           rebar.lock (depth levels, no edges, like Pipfile.lock)
      erlang_mk.py            erlang.mk Makefile, gated on `include erlang.mk`; erlang.mk itself is never parsed
    r/
      _dcf.py                 Debian-control-file (DCF) parser shared by DESCRIPTION and packrat.lock
      description.py          DESCRIPTION
      _remotes.py             The `Remotes` field of a DESCRIPTION, matched to its dependencies and the packages of the lockfiles
      renv_lock.py            renv.lock (edge-aware)
      packrat.py              packrat/packrat.lock (edge-aware)
      _lock.py                Edge attribution and hosted-repository origins shared by the two R lockfiles
  resolvers/
    pypi.py                   PyPI JSON API, PEP 658 wheel-metadata fallback, dependency fetcher
    npm_registry.py           npm registry API, dependency fetcher
    crates_io.py              crates.io API, dependency fetcher; `_resolve_version` resolves a range against the non-yanked versions
    deps_dev.py               deps.dev license batch (`bulk_resolve_licenses`), single lookup, Maven `:dependencies` (documented for npm, Cargo, Maven, PyPI only)
    maven_central.py          Maven Central POMs with parent chain, the hard-coded fallback registries, deps.dev fallback; `estimate_gradle_version`
    nuget.py                  NuGet flatcontainer `.nuspec` (license, recursive dependency walk); `_resolve_version` turns a declared range into a version
    packagist.py              Packagist v2 metadata; composer.lock's license map is consulted before any request
    rubygems.py               RubyGems v2 per-version endpoint, v1 latest-version endpoint for an unpinned gem, the version list when a version must be chosen
    hex.py                    hex.pm package endpoint (licenses, releases) and release endpoint (requirements); no deps.dev batch
    cran.py                   CRAN `PACKAGES` index, fetched once per scan; license and transitive closure from the local map
    http.py                   Retries, per-host rate limits, the per-scan `RegistryCache` (URL dedup, response trimming), PEP 658 sidecar fetch
    version_selection.py      Version grammar of every ecosystem: `satisfies`, `select_version`, `is_prerelease`, `concrete_maven_version`
```

The ecosystem pages (`docs/ecosystems/<ecosystem>.md`) are the specification for which dependencies are dev and which are off-registry. Change the page in the same change as the parser.

**Licenses.**

- `LicenseInfo.license_id` is the detected license and `reviewed_license_id` a reviewed override. The `effective_license_id` property returns the override when set, otherwise the detected one. Compatibility analysis and reports use the effective license, and reports show both.
- When a source lists several licenses without defining the list (a RubyGems / Hex `licenses` array, several PyPI license classifiers, a comma-, semicolon-, or slash-separated list in one license string), the resolver also sets `all_apply_license_id` (`analysis.spdx.read_license_array` for an array, `all_apply_reading` for a list inside one string). `compatibility._check_compat` judges both readings and reports UNKNOWN when the verdicts differ.
- A source that defines its separator says so in the call (a Cargo license passes `slash_is_choice=True`).
- A declared value that states a license licenseal does not know is never replaced by a second source (a classifier, a license URL, a scan): a resolver asks `analysis.spdx.declares_unlisted_license` before it reads one, and hands that source on as `LicenseInfo.second_readings`, with which `compatibility._check_compat` can only make the verdict stricter.
- A license family whose version nothing states is its abbreviation (`GPL`), never its newest version; only a bare `Apache License` is `Apache-2.0`. `analysis.spdx.versions_stated_beside` is the one rule that completes it, from a second structured source, and `compatibility._judge` judges it at every version of the family.

**Rows.**

- `Dependency.depth` is 0 for a direct dep and ≥1 for a transitive; `direct_ancestors: tuple[str, ...]` holds the depth-0 deps that pull the entry in. Reports nest a transitive under its alphabetically-first direct ancestor, with an `(also: X, Y)` annotation when it has others; JSON carries the full list.
- Each result is exactly one row, and no two results of a scan agree on ecosystem, registry identity, resolved version, and origin (`cli._merge_duplicate_rows`). The license of a merged row never depends on the order of the declarations (`cli._license_preference`).

**Off-registry dependencies.** An off-registry dependency is one declared from a git repository, a direct URL, or a path the scan does not read. Its `Dependency.origin` holds the source as one normalized string built by `discovery/_origin.py` (`git_origin`, `url_origin`, `path_origin`), which also strips URL credentials (`models.strip_url_credentials`); `origin` is empty for a registry package. `path_origin` returns `None` for a path the scan reads (`_walk.is_walked_directory`): that is the project's own code, and the parser emits no dependency for it.

- An off-registry dependency is never turned into a registry request: `cli._resolve` answers UNKNOWN for it before any resolver runs, the deps.dev batch is built from the dependencies without an origin, and the registry walk neither resolves nor expands it. Any new code path that builds a request from a `Dependency` must skip `dep.origin` the same way.
- The origin is part of a row's identity. A package that one manifest declares off-registry and another declares as a registry requirement is two rows; a path that resolves rows by package name alone must keep the two apart.
- An alternate index or registry is not an origin: those names resolve against the public registry.

**Direct deps and lock coverage.**

- `discover_all_dependencies` keeps one direct dep per `(ecosystem, registry identity, version constraint)`, and per `(ecosystem, registry identity, origin)` for an off-registry dependency, so a package can have several direct deps. One that a `pom.xml` leaves the version of to its parents is kept per module, and one of a manifest that has no lockfile format stands for no other. Code that needs the direct deps of a package groups them with `transitive._declarations`, never with a name-keyed map.
- A lockfile covers a declaration only at a version that satisfies it, from the source the declaration names, and for its group: a row for development only covers no production declaration, and a `pom.xml` declaration is covered at the version it names only. `transitive._covers` is the one comparison (`_serves` for groups, `_meets` for versions, `_origin.same_source` for origins), and `False` is its only answer that means not covered (`None`, for a pair that cannot be compared, counts as covered). A row keeps the source its lockfile records, whatever the manifests declare; one that names no place covers a single declared source. A source the manifest could not read (`_origin.UNRECORDED`) is none.
- The uncovered declarations go through the registry walk, with a missing-lockfile diagnostic on their manifests.

**Estimates.** Neither flag is a diagnostic, and neither plays a part in `cli._should_fail`.

- `Dependency.version_estimated` is True when licenseal picked the reported version from a registry instead of taking it from a lockfile entry or an exact pin in a manifest (`transitive.flag_version_estimate`).
- `LicenseInfo.license_estimated` is True when `license_id` was read from metadata that describes a release other than `resolved_version`; the R, Hex, and Python resolvers set it. A resolver that reads a package-level or latest-release field for a pinned version must set it.

**Versions.** The version grammar of every ecosystem lives in `resolvers/version_selection.py`: `satisfies(ecosystem, version, constraint)` and `select_version(ecosystem, constraint, published)`.

- A range or an empty constraint never selects a yanked PyPI or crates.io release, nor a PyPI release without files. An exact pin to one is still that release.
- When selection returns nothing the dependency is UNKNOWN with no version. A resolver must not fall back to the latest release or to the first entry of a response, whose license belongs to another version.
- A version that a lockfile or an exact pin names is always reported, UNKNOWN when the registry does not have it: a row without a version cannot be reviewed, and two of them become one row.
- Whether a Maven or Gradle version string names one version is decided in one place, `concrete_maven_version`. A second reading of Maven versions must not be added beside it.
- A resolver that puts a manifest's version text into a URL must check which spellings its registry answers for (a NuGet version is normalized first; a RubyGems pin is looked up under the published spelling when the spelling as written misses).

**Package identity.**

- Never compare package names with a bare `.lower()`. `Ecosystem.identity(name)` (`models.py`) is the one rule for which names are the same package, and every key that tells packages apart is built with it: review keys, dedupe, the direct-dep name sets and edge graphs of the lockfile parsers, lock coverage, workspace-name filters, and report nesting.
- Any path that renders review entries must pass them through `review.writable_entries` first: a blank name, version, or source, or a lone surrogate in one, makes the whole review file unloadable.
- Two rows or declarations are of one package when their `Dependency.registry_identity` agrees: that rule on the published name, which differs from `Dependency.identity` for a Hex dep that `mix.exs` renames. `identity` is for the names a project uses: lockfile edges, direct-dep name sets, its own packages.
- The identity is the name as written for Go, Java, npm, and Ruby, case-folded for .NET, PHP, Rust, Hex, and R, and PEP 503 for Python (`-_.` collapsed and lowercased).
- Review keys are `<ecosystem>:<identity>@<version>`, built from `effective_registry_name`: a Hex dep that `mix.exs` renames is keyed on the hex.pm package, and the JSON report carries that name as `registry_name`. An off-registry dependency is keyed `off-registry <ecosystem>:<canonical-name>@<version> from <origin>` instead, and by the same key without `@<version>`, which an entry for every version from that origin has (`review.info_review_keys`).

## Architecture: manifest + registry only

licenseal reads two kinds of input and nothing else:

1. **Manifests and lockfiles on disk** (listed in `docs/ecosystems/index.md`), and the project's own license declaration where a manifest carries one.
2. **Registry APIs over HTTPS**: the read-only endpoints listed in `docs/security/network.md`, the Maven fallback registries in `resolvers/maven_central.py:_FALLBACK_POM_REGISTRIES`, and PEP 658 `.metadata` files on `files.pythonhosted.org`, which hold a wheel's metadata without the wheel.

licenseal does **not**:

- **Download or inspect artifact bodies**: `.jar`, `.whl`, `.tar.gz`, `.crate`, `.tgz`, `.aar`, `.war`, `.gem`, `.egg`, `.zip`, or any other built or source archive, even for a structured field no registry exposes (the `Bundle-License` header of a JAR's `MANIFEST.MF`, a wheel's `METADATA` when it is not served as a PEP 658 sidecar).
- **Install, build, or execute** the scanned project's code or its dependencies: no `pip install`, `npm install`, `cargo build`, `mvn`, `gradle`, `setup.py`, `npm` lifecycle scripts, or any other package-author code.
- **Extract license identifiers from free-form prose** (LICENSE file contents, copyright headers, README mentions). This is the no-prose-extraction rule: such text is spoofable, and a soft textual signal can only route a dep toward manual review, never to a permissive verdict. Two reads of structured registry fields are not prose extraction: PEP 658 `License:` / `License-Expression:` headers, and deps.dev's `licensecheck` result, which the server computes and returns as SPDX identifiers.
- **Trust a scanned POM's `<repositories>` block.** A POM could redirect license-resolution fetches to a host its author controls (server-side request forgery, and wrong licenses for other artifacts). A registry beyond Maven Central must be in the hard-coded `_FALLBACK_POM_REGISTRIES` list (criterion in SECURITY.md), reviewed at code level.

Every license-resolution path must terminate at a structured field in a manifest or a registry-served response.

## Pipeline

`cli.check()` runs:

1. Detect the project license.
2. Discover direct deps, prod and dev (`--dev` only filters at the end).
3. Expand the dep list with `transitive.resolve_transitive`: lockfile-first when a supported lockfile is present, a recursive registry walk otherwise. `--no-transitive` skips this step; in its place `transitive.resolve_declared_versions` reads the POMs. The `pom.xml` rows of both modes come from `transitive._pom_dependencies`, which merges each POM with all of its parents (`pom_xml._PomModel`); discovery sees only the parents in the tree. A reference is to a POM of the tree at that POM's version only (`_Reactor.find`).
4. Resolve licenses through registry lookups.
5. Analyze.
6. Apply `licenseal.review.toml` entries to flagged deps and re-classify only the reviewed ones.
7. Render the report.

A direct dependency must resolve to one version in both modes: the registry walk and the ecosystem's license resolver resolve a declaration through one shared function. Put a lookup that fixes a declared version where both paths call it, never inside the graph walk.

**Group attribution.** Dev dependencies are excluded unless `--dev` is set. Lockfile parsers extract per-package dependency edges, and `_graph.compute_direct_ancestors` runs a reverse BFS from the prod and the dev direct deps to attribute group and direct ancestors: a transitive reachable from a `prod` direct dep is `prod`; otherwise `dev` if reachable from a `dev` direct dep; otherwise dropped as an orphan (npm, Python, Rust) or `prod`, with all it requires (`_graph.production_nodes`). With `--no-dev`, dev-only chains never reach the report.

- Production takes precedence on every path: a `dev` direct dep that a `prod` direct dep reaches is `prod`.
- `--dev` only adds rows: each row that `--no-dev` reports is in the `--dev` report as `prod`, with the same version, origin, license, and source (`tests/test_dev_adds_rows.py`). A choice among declarations takes a production one first.
- `direct_ancestors` holds every direct dep in the report that reaches the row, the dev ones of a `prod` row included. A declared name that the lockfile holds at another version or source is none (`_with_direct_ancestors`).
- In the registry walks attribution is per resolved version, not per name.
- A direct dependency that could not be read from its manifest is PROD, never DEV: `DEPENDENCIES` of a `Gemfile.lock` names it, and while a gap on a `mix.exs` can hide one (`_read.partly_read_files`), nothing in its `mix.lock` is DEV. While production uses a git or path dependency, whose requirements `mix.lock` does not list, only what the `mix.exs` beside it restricts to dev is.
- `Pipfile.lock` carries no per-package edges, so group is attributed by section (`default` → PROD, `develop` → DEV, a package category by its name) and `direct_ancestors` stays empty.

**Lockfiles.**

- A lockfile is parsed whenever it exists, with the two exceptions `find_npm_lockfiles` makes and the one of `find_python_lockfiles` (one lockfile per directory). `resolve_transitive` gates each lockfile branch on the lockfile being found, never on discovery having produced a direct dep for that ecosystem.
- When none of a lockfile's packages is a discovered direct dep, the parser keeps every package as `prod` with no ancestors instead of dropping the whole file as orphans (a format with its own dev/prod split keeps it).
- In an npm lockfile a name is a package only for the dependent that finds it there: an alias can have the name of another package in the same file. Never resolve aliases through one map for the whole file, and never report or look up an alias by its own name.
- A lockfile's entry for one of the project's own packages is never a row. In the Hex, Ruby, R, and Rust branches, and in their manifest parsers, a dependency that names a registry, a repository, or a URL is not one, whatever packages the project holds: never drop it for its name (`_origin.is_own_by_name`). The Java and .NET lockfiles list no project as a package, so none of their packages is dropped either. A name alone decides only where nothing else is stated: in a gemspec, a `DESCRIPTION` without a remote for the package, an erlang.mk dependency without a `dep_` line, and a Cargo `workspace = true` whose workspace root does not declare it or is not scanned. A Ruby, Hex, or R registry walk leaves out only the names that the project declaring the walked dependency has from elsewhere (`Dependency.off_registry_names`).

**`init-review-file`.** `cli.init_review_file()` runs the same scan as `check` (both call `cli._scan_licenses`), or reads flagged entries from a `--from-report` JSON file, then scaffolds or merges `licenseal.review.toml` entries for the flagged dependencies. Keep the live scaffold on that shared function, never on a resolution path of its own, so that it holds the rows `check` flags under the keys `check` matches reviews on. With `--merge`, existing entries are preserved verbatim and only missing flagged entries are appended.

**Project license.**

- It is read only from manifests in the scanned directory itself (`discovery.detect_project_license`, in the order of `_PROJECT_LICENSE_MANIFESTS`); a manifest in a subdirectory never supplies it.
- `cli._detect_project_license` prints the value and the file, and warns when the value is not a license the compatibility check recognises or when manifests in the scanned directory disagree.
- When none is detected it defaults to `Proprietary` (permissive risk level: a proprietary project can use permissive dependencies but not copyleft), and the reports say that it is assumed (`AnalysisReport.project_license_assumption`).
- An `OR` in the project license, at any level, is judged against the strictest of its arms, and an arm that does not classify counts as a `Proprietary` arm.
- A `Proprietary` license on a *dependency* is always flagged for manual review, whatever the project license: `compatibility._check_compat` short-circuits before the matrix, because custom commercial terms cannot be auto-classified.

**PyPI license fallback.** When the per-version endpoint (`/pypi/{name}/{version}/json`) carries no license, or only a family without a version, in `License-Expression`, the legacy `license` field, or the classifiers, `resolve_python_license` reads the release's PEP 658 `.metadata` sidecar (`fetch_pep658_metadata` in `resolvers/http.py`).

- The sidecar is the selected release's own metadata, so it is read before the project-level endpoint (`/pypi/{name}/json`, which describes the latest release).
- A license borrowed from the project-level endpoint is marked `license_estimated`.
- The fallback reads `License-Expression:` first, then the legacy `License:` value, unless `_is_license_text` says that it is a license text, then the classifiers. The first line of such a text must never become the identifier: callers of `_parse_pep658_headers` must judge the whole folded value, never its first line.
- `_trim_pypi` must keep the wheel URL (it flattens it into a `wheel_url` key), or the fallback fails on the cached path.
- A release that PyPI answers 404 for (`RegistryCache.not_found`: a build from another index, a `+local` version), pinned or selected by a range, is reported at that version with the license of a stand-in release, marked `license_estimated`. Any other failed lookup borrows nothing from another release, and `resolved_version` is never a stand-in's version.

**What fails `check`.**

- Violations always fail, with or without `--no-strict`.
- Warnings, unknowns, and analysis gaps fail in strict mode, the default; `--no-strict` stops them failing.
- A reviewed dep (a `licenseal.review.toml` entry applied) never fails, whatever its verdict. It is re-classified by its reviewed license and counted under that verdict.
- When no registry request gets an answer and not one dependency resolves, `check` aborts with a `ClickException` in either mode (`_registries_unreachable` in `cli.py`, fed by `RegistryCache`'s per-scan fetch tallies). A usable body is an answer, and so is a 404, which a private package gets; a refusal (403), a server error, and a failed connection are none. A partial failure (at least one dep resolved, or any request answered) stays on the per-dep UNKNOWN path.

**Analysis gaps.** An analysis gap is something the scan could not read: a manifest or lockfile that could not be read, decoded, or parsed, a directory that could not be traversed, a reference to another file that was not followed, a value of a type its format does not allow, a requirement or a computed dependency list that could not be read, or a lockfile that cannot be used.

- Every read and parse goes through `discovery/_read.py`, which records the gap on a context-scoped sink that the CLI drains to stderr after the scan.
- A manifest that is program code (a `Gemfile`, a gemspec, a `mix.exs`, a `rebar.config`, an erlang.mk `Makefile`, a `build.gradle`), and a `mix.lock` or a `rebar.lock`, must be read through the scanner of its language, never with a pattern over its text or lines: a comment, a string, and a line break are told apart nowhere else. A declaration, or code that produces some, that the parser recognises and cannot read in full is recorded with `record_unread_declaration`, and what can be read of it is still reported.
- Not gaps: a non-UTF-8 text, JSON, or YAML file recovered through the latin-1 fallback, which warns (a TOML file gets no such fallback), and a lockfile in a version its parser was not written for that is read on a best-effort basis.
- A manifest whose direct deps were resolved through a registry walk because no lockfile covers them is a gap (`record_missing_lockfile`). So is one that declares an off-registry dependency no lockfile holds a row for: nothing is fetched for it, so only a lockfile lists what it requires. This is the one gap a flag accepts: `check --no-require-lockfile` reports it with severity `"estimate"`, outside `summary.gaps` and the strict failure.
- A gap that a lockfile beside the manifest settles for production is recorded by `resolve_transitive`, with `--dev` only, as a missing lockfile for a dev dependency is (`record_locked_scripts`, `record_locked_gemspecs`). Do so only where the lockfile shows which packages are production: a `mix.lock` does not, and a `rebar.lock` leaves out those of a release profile, so a script that mentions `profiles` keeps its gap.
- A package whose dependency list a registry walk could not read is a gap whatever `--require-lockfile` says (`record_unread_dependencies`). Every edge fetcher returns completeness beside the children it found, and an empty list must never stand for "could not be determined". An npm, PyPI, Hex, or RubyGems document that names another version, or none, is not complete.

**Batch-first license resolution.** Before the per-dep resolution, `cli.check` sends the pinned deps of every ecosystem deps.dev indexes (Python, npm, Rust, Go, NuGet, Java, Ruby) to `POST /v3alpha/versionbatch` on `api.deps.dev` in one combined pre-pass (`resolvers/deps_dev.bulk_resolve_licenses`), which fills per-ecosystem `(name, version) → LicenseInfo | None` caches.

- `_BATCH_CHUNK_SIZE` stays 100. Do not raise it: the endpoint returns at most 100 entries per request and silently drops the rest.
- `_BATCH_MAX_WORKERS = 8` caps the batch POSTs in flight across all ecosystems, which share one pool of width `min(chunks, max_workers, _BATCH_MAX_WORKERS)`; a lower `--max-workers` still applies. Do not remove it: each POST is a server-side license scan of up to 100 packages.
- Per-dep dispatch reads the cache first. For Go a `None` entry is authoritative, UNKNOWN with no further fetch, because deps.dev is Go's only license source. For the other six `None` is advisory: when the entry is absent, has no licenses, or is `UNKNOWN`, they fall back to their own resolver (`resolve_python_license`, `resolve_npm_license`, `resolve_rust_license`, `resolve_maven_central_license`, `resolve_nuget_license`, `resolve_ruby_license`).
- A `licenses` array that holds deps.dev's `non-standard` marker, alone, within an expression, or beside classified entries, has no usable entries and resolves to UNKNOWN, in the batch and in every single-version lookup (`deps_dev._license_entries`).
- `analysis/spdx.normalize_license` orders operands, so `MIT OR Apache-2.0` from one source and `Apache-2.0 OR MIT` from another compare equal.

**Go.** Edges and dev/prod attribution:

- The module universe is every `go.sum` row plus every direct requirement discovery read from `go.mod` (after `replace`), at the required version. No version is selected among `go.sum` rows.
- `go.sum` carries no edge data, so `transitive._resolve_go_transitive` fetches each module's own `go.mod` from `proxy.golang.org/<encoded-module>/@v/<encoded-version>.mod` (module path and version encoded by `encode_module_proxy_path`), parses its `require` block, and runs `_graph.compute_direct_ancestors` from the prod and the dev direct deps. When the universe holds a module at several versions, edges come from the version the scanned `go.mod` requires.
- A fetched `go.mod`'s own `replace` directives are never applied to its edges: Go honours `replace` only in the main module.
- A module that no direct dep reaches is PROD, not dropped. While the `go.mod` of a PROD module is unread, every module is PROD, the tools included; it is a gap only when `go.sum` has no row for that module.
- A `go.mod` below `go 1.17`, or with no `go` directive, lists direct requirements only: `_record_unlisted_go_requirements` records an analysis gap on it when one of its scanned requirements has no `go.sum` row.
- The Go 1.24+ `tool` directive is the only dev marker (`discovery/go/go_mod.py`). Each tool import path is matched by longest prefix to a required module or one of the project's own, before `replace` is applied, and a required one is `DependencyGroup.DEV` whatever replaces it; transitives reachable only from a DEV direct dep are DEV, and a tool module that a PROD direct dep also requires is PROD. Without the directive, `--dev` and `--no-dev` produce identical reports.
- `// indirect` is not a dev signal: the module is PROD.
- Test-only deps (imported only by `*_test.go` files) share the `require` block with production deps; telling them apart needs source-code analysis, which is out of scope.
- `go.mod` and `go.work` are read as tokens of Go's grammar (`_directives`), never with a pattern over a line. A module path that `is_module_path` refuses is a gap, never a row or a request.
- **`replace`.** A directive that names a version applies only to a requirement on that version. A module replacement is emitted under the replacement's path and version. A local-path replacement drops the requirement when the scan reads that path, and otherwise emits it under the module's own name with the path as `origin`. A dependency's own `go.mod` is never read for `replace`.
- **`go.work` `replace`.** `read_go_workspace` returns the directives of the scanned directory's `go.work`, keyed by the `go.mod` of each relative `use` directory. `_replacement` consults them first: one that names the module, at the required version or at every version, overrides that `go.mod`'s own directives. A local path in `go.work` is resolved from the directory of `go.work`. A `go.mod` that `go.work` does not `use` is unaffected.
- **Workspace-local modules** are not published, so a lookup for one fails. `read_go_workspace` (`discovery/go/go_mod.py`) collects them from every in-tree `go.mod`'s `module <path>` declaration and from the relative `use <dir>` directives of the scanned directory's `go.work`, targets outside the project tree included. The set is applied twice: discovery drops the direct deps without an origin whose name matches, and `_resolve_go_transitive` drops matching `go.sum` rows, which a sibling once imported as a versioned requirement can leave behind.

**Paths taken from manifest content.** Four parsers follow a path written inside a manifest: `<Import Project="…">` in the shared MSBuild files, `go.work` `use`, `-r` / `--requirement` in a requirements file, and a setuptools `file:` directive (`setup.cfg` `install_requires` / `extras_require` / `tests_require`, `[tool.setuptools.dynamic]` in `pyproject.toml`).

- Each passes the raw value to `discovery/_read.py:rejected_path_reference` before joining or resolving it. A rooted, drive-qualified, UNC, or device value is rejected and recorded as a gap on the manifest that contains it.
- The check is lexical and must stay ahead of every filesystem call: `Path.resolve()` is itself I/O, and on Windows a UNC path reaching it can open an SMB connection.
- For `<Import>` and `go.work` `use`, relative values are followed, `..` included.
- A requirements include and a `file:` directive (`requirements.RequirementsFiles`) are followed only when they resolve to a file inside the scanned directory, and a URL is refused on its text. Follow a relative path with `_read.followed_inside`, never `Path.resolve()`: it follows links without looking at anything outside.
- Any new parser that follows a content-derived path must use the same guard.

**Directory walk.** Discovery uses `discovery._walk.walk_project_files`, which skips the directory names and the package managers' install directories listed in `docs/concepts/discovery.md`, any directory with a `pyvenv.cfg` or its own `.git`, symlinked directories (on Windows, directory junctions as well), and `--exclude-dirs` paths. It looks at a link itself and never at what the link points at, which can be a network share. `_read.read_bytes` reads a linked file only from inside the scanned directory, which it knows from the active `_walk.scan_scope`: a function that reads project files on its own (not under one that does) needs `with_scan_scope`.

## Adding a new ecosystem

A new ecosystem (e.g. Swift PM) touches every list below. Partial wiring silently drops deps on whichever path is missed, so go through all of it.

### Codebase

1. **Enum + label.**
   - Add the new value to `models.Ecosystem` and its display label to `_ECOSYSTEM_LABELS` (same module). The CLI workspace-filter echo iterates the enum and reads `.label`, so a missing label fails `test_every_ecosystem_has_a_label`.
   - Decide its identity rule: add it to `_CASE_FOLDING_ECOSYSTEMS` only when its registry treats names that differ in case as one package (`test_every_ecosystem_has_a_rule` fails until the choice is made).
2. **Discovery package.** Create `discovery/<eco>/` with one module per manifest format.
   - Each exports `discover_<format>_dependencies(project_path, *, exclude_paths) -> (list[Dependency], int)` (the int is the workspace-internal filter count) and, when the manifest can carry the project's own license, `detect_project_license_<format>(manifest_path) -> str`, which reads the declared value from that one file and never walks the tree.
   - Use `discovery._walk.walk_project_files` so the shared skip-dir set applies.
   - Read every manifest through `discovery._read` — `decode_text` (text), `read_xml_bytes` + `record_parse_failure` (XML), or `load_json` / `load_toml` / `load_yaml` (structured) — never raw `read_text` / `json.loads`. The loaders are BOM/encoding-aware and record an unreadable, undecodable, or unparseable file as an analysis gap.
   - On a parse failure the structured loaders return `None`; XML callers must call `record_parse_failure(path, "XML")` themselves since their parse step is separate from the read.
   - File content must never raise out of a parser, and a parsed document is untrusted in its types too: take the top level of a JSON / YAML document through `root_table`, read every section and field that leads to a dependency row, a pinned version, or a graph edge with `typed_field`, and record an entry of the wrong type with `record_unexpected_type`.
   - Never call `.get()` / `.items()` on, or iterate, a value whose type has not been checked.
   - If the format can name another file to read (an import, an include, a workspace directory), pass the raw value to `rejected_path_reference` before joining or resolving it.
3. **Lockfile parsers.** Add `discovery/<eco>/lockfiles.py` with `find_<eco>_lockfiles(...)` and one parser per format.
   - Parsers must extract per-package dependency edges so `_graph.compute_direct_ancestors` can attribute group + ancestors by reachability. Only fall back to section-based attribution when the format genuinely has no edge data (Pipfile.lock style); set `direct_ancestors=()` there.
   - A lockfile the parser cannot use must be a gap, never an empty result:
     - when the format declares a version, call `check_lockfile_version` before parsing (pass `unreadable_below` only with positive evidence that older versions are laid out differently; "not on the list" is never a reason to skip);
     - pass the number of entries the file holds and the number the parser read to `record_unread_entries` before any dev, workspace, or orphan filtering;
     - decode a line-oriented lockfile with `decode_lockfile_text`, which rejects merge-conflict markers.
   - A lockfile with no entries, and one that filters down to nothing, must stay clean.
4. **Discovery aggregator.**
   - Wire the new discover function into `discovery.__init__.discover_all_dependencies` (extend `local_filter_counts` under the new key).
   - Wire the detect function into `_PROJECT_LICENSE_MANIFESTS` (with the file-name test of its manifest and the normalizer for its license grammar), which `detect_project_license` applies to the files of the scanned directory only.
5. **Resolver.** Add `resolvers/<eco>.py` with `resolve_<eco>_license(dep, client, *, fetcher)`, `_extract_pinned_version`, and `fetch_<eco>_dependencies(name, version, client, *, parent_depth, parent_group, fetcher)` for the registry walk.
   - The fetcher returns `(children, complete)`: `complete` is False when the dependency list could not be determined, and the entries that could be read are returned all the same.
   - Identifier extraction is structured-fields-only — see the no-prose-extraction rule.
   - A registry response is untrusted input and must never raise out of a resolver or the registry walk: the fetch helpers in `resolvers/http.py` return a JSON object (`dict`) or `None`, and below the top level every field is type-checked before use (`object_field` for a nested object, `isinstance(value, str)` before a value reaches `normalize_license` or `LicenseInfo`).
   - Dependency names and versions go into URLs as declared, percent-encoded with `quote_coordinate` (`resolvers/http.py`); never strip or rewrite them to make a request succeed.
   - Don't wrap resolution in a broad `except`: a refused request (`cli._UnlistedHostError`, or the `tethered.EgressBlocked` of an application's own policy) must propagate and abort the scan.
6. **Registry cache.**
   - Add `_<ECO>_*_KEEP` frozensets in `resolvers/http.py` listing every field the resolver and the registry walk read, write a `_trim_<eco>(...)` helper, and dispatch on the URL host in `_trim_for_cache`.
   - Resolver unit tests bypass `_trim_for_cache`; also add a test that exercises the resolver through `RegistryCache.fetch` so the keep-set is verified end-to-end.
   - A trim reduces well-formed values only: a dependency field of the wrong type is cached as it is, never as an empty list or map, or the registry walk reads a response it could not use as a package without dependencies.
7. **Transitive resolution.** In `transitive.resolve_transitive`, add a lockfile-first branch mirroring existing ecosystems (parse lock → `_settle` → `_walk_uncovered` for the direct deps the lockfile does not cover).
   - Register the ecosystem's grammar in `version_selection._GRAMMARS`, which lock coverage reads.
   - Gate the branch on the lockfile being found, not on `ecosystems_present`, and make the parser keep its packages as PROD when none of them is a discovered direct dep (never drop the whole file).
   - Add ecosystem branches in `_resolve_version` and `_walk_one_inner`.
   - State the ecosystem's name rule in `Ecosystem.identity` (step 1) and key every name set and graph on it.
   - Register the ecosystem's exact-pin check in `_EXACT_VERSION_CHECKS` so a range-declared direct dep is marked `version_estimated`. An ecosystem with its own fallback function (not `_walk_registry`) sets the flag on the rows it adds and calls `_record_missing_lockfiles` with every direct dep no lockfile covers, off-registry dependencies included (it records the two kinds under their own reasons).
8. **CLI.**
   - Add the registry host to `_REGISTRY_HOSTS`, which the client's host check reads.
   - Update `_REGISTRY_HOSTS_HINT`.
   - Add a dispatch case in the `_resolve` closure.
9. **Report.** Add a branch in `report._package_url` for the registry's web URL.
10. **Review.** Nothing to wire: `review.canonical_name` applies `Ecosystem.identity`. If the registry publishes a package under another name than the manifest's, set `Dependency.registry_name` so the review key and the report URL use it.

### Tests

Every code path above needs a test (100% coverage is required). At minimum:

- `tests/test_discovery_<eco>.py` per manifest format, including the workspace-internal filter path.
- `tests/test_lockfiles_<eco>.py` covering edge-aware group attribution (prod-reachable, dev-only, orphan-drop, no direct dep in the lockfile) and any format quirks (patched / git / path sources, alias renames, etc.).
- `tests/test_lockfile_gaps.py` and `tests/test_manifest_type_gaps.py` additions for the new formats: a newer and an unlisted version (read, non-gap diagnostic), a newer version with no readable entry (gap), a version known not to be readable where there is one (gap), no readable entry, merge-conflict markers (line-oriented formats), a value of the wrong type in each section and entry, and the cases that must stay clean (an empty lockfile, one filtered down to nothing).
- `tests/test_resolvers.py` additions for the new resolver, including at least one test routed through `RegistryCache.fetch` (not only `fetch_registry_json`) so the cache keep-set is exercised.
- `tests/test_transitive.py` additions for the new lockfile-first path and registry-walk fallback.
- `tests/fixtures/registry-responses/` — captured real-world response snippets matching the trimmed-cache shape.
- Update any test that enumerates ecosystems explicitly (e.g. `test_registry_response_fixtures.py`).

### Stress-test repos

Add at least one `<eco>`-only repo plus one polyglot repo that includes the new ecosystem to the local stress corpus (`licenseal-scans/corpus.json`, gitignored). Pick repos with non-trivial lockfile graphs so the edge-attribution paths fire. Then run the four stages under *Stress-testing on real repos* in both modes, checking the per-ecosystem count of the new ecosystem.

## Rules

- Python 3.11+. `from __future__ import annotations` in every file.
- ruff (line length 100), ty (default rules; `[tool.ty.src]` scopes it to `src/`).
- Network egress is restricted by the registry client itself: its request hook (`cli._refuse_unlisted_host`) refuses any URL that is not HTTPS to a `host:port` of `_REGISTRY_HOSTS`, before a connection opens, and raises `_UnlistedHostError`, which the CLI turns into an error. It runs for every request the client sends, through a proxy and on a redirect alike.
- licenseal ships no egress guard of the process. `tethered` is a development dependency (the `egress` group, which `dev` includes), never imported in `src/`: `tests/conftest.py` activates it with nothing allowed, so a request that escapes respx fails the test, and the stress harness runs every scan under `tethered.activate(allow=_REGISTRY_HOSTS)` (`scripts/stress/licenseal_egress.py`), so a request to any other host fails the scan.
- `cli._REGISTRY_HOSTS_HINT` names the hosts in the error of a refused request and of an unreachable registry. It must link to the *Network egress* heading of SECURITY.md: a test checks that the link's fragment is a heading of that file and that the section lists every host, and another that the table of `docs/security/network.md` does.
- Every thread pool that fetches must carry the caller's context into its workers: route a new pool through `licenseal._concurrency.map_with_context`. A `tethered.scope()` that an application embedding licenseal enters lives in a `ContextVar`, which does not cross thread boundaries, so a raw `pool.map` worker runs outside the application's policy, and the unit tests do not catch that.
- Requests carry only dependency coordinates `(system, name, version)` plus a static `User-Agent`, never manifest or lockfile contents, file paths, the project name, or credentials. Don't add an `Authorization` header or read `.netrc` / `.npmrc` / `.pypirc` / keyring (no `httpx.NetRCAuth`). The resolution client's transports keep httpx's `trust_env` default, so `SSL_CERT_FILE` is honored, and `.netrc` is never read implicitly (httpx ≥ 0.28). See SECURITY.md *What leaves the process*.
- The resolution client comes from `cli._registry_client`, which picks the proxy (`HTTPS_PROXY`, else `ALL_PROXY`, else the system proxy on Windows and macOS; `NO_PROXY` exempts hosts) and gives the client explicit transports, so it reads no proxy of its own. Never build a registry client anywhere else: the host check is on that client.
- License identifiers come only from structured fields; see *Architecture: manifest + registry only*.
- Dependency names, versions, license strings, reasons, manifest paths, and review-file strings are untrusted text. Escape them only where they are rendered, with the helpers of `report.py`: `_printable` (control characters, bidirectional marks and controls, line separators, and lone surrogates) under every table, Markdown, and stderr string, the message of a `ClickException` included; `_escape_md` for Markdown; a `Text` for the console, in a cell and in a line (in a plain string Rich reads markup and emoji codes); `_url_quote` for anything placed in a URL. Never sanitise them in discovery, the data model, or JSON: removing a character can turn one package coordinate into another. The credentials of a URL are the exception, and are removed where the value is built, with `models.strip_url_credentials`: `Dependency` does it for its name and version, `_read.record_unfollowed_reference` for a reference a gap quotes.
- The table report (`report.render_table`) must show every column at any width. Give a free-text column `overflow="fold"` and a fixed-vocabulary column `no_wrap=True` as well, and pass each table through `_fit_table` before printing it: off a terminal it widens the console to the table's natural width, with a cell folded at a fixed width, on a narrow terminal it lets the columns shrink below their minimum widths. Any non-ASCII glyph the report draws itself needs an entry in `_ASCII_GLYPHS`, because a stdout under a legacy code page cannot encode it; `-o` files are always UTF-8.
- Changes to risk classifications (`analysis/risk.py`), the compat matrix, or reason strings (`analysis/compatibility.py`) ripple into committed docs that embed matrix semantics by hand. Review and update each in the same change; none is generated:
  - `README.md` — the compatibility matrix table and the sentence under it that names examples of each risk level.
  - `docs/concepts/verdicts.md` (the matrix, the pair-level overrides, the risk levels table) and `docs/concepts/license-expressions.md` (the exception list and the worked verdicts).
  - `src/licenseal/data/claude_skill.md` — per-verdict walkthrough (the WARNING / INCOMPATIBLE / UNKNOWN bullets in step 4) and the concrete-examples table. Each matrix cell that can flag a dep must be reachable through a per-dep question pattern in this file.
  - `docs/reference/json-dependency-fields.md` — the `risk` and `verdict` enum lines and their descriptions; `docs/reference/json-report.md` — the sample `reason` string.
  - `LICENSES.md` — the sample `reason` string in the Details section.
- 100% test coverage is required; the command is under *Verification*.
- Tests use `respx` to mock HTTP calls. Never make real network requests in tests.
- hex.pm 429s are handled by `_HostRateLimitWindow` (`resolvers/http.py`), not by the retry budget. `resolvers/http.py` never imports the CLI: it reports a pause through `RegistryCache.on_rate_limit_pause`, which the CLI prints through `_STDERR_CONSOLE` so the line is not written into a live progress display. A test that makes `hex.pm` answer 429 must take the `fake_registry_clock` fixture (`tests/conftest.py`) so the pause advances a fake clock instead of sleeping.
- Keep it simple. No unnecessary abstractions, helpers, or error handling for impossible cases.
- When two ecosystems share an identical type or helper, give the shared definition a domain-neutral name both reference (e.g. `_TransitiveDepsFetcher`), rather than aliasing one ecosystem's name to another's (`_DotnetDepsFetcher = _MavenDepsFetcher`).
- No specific stress-test repository or package names in source or test comments. Describe the pattern (`large Python projects`, `Cargo workspaces`, `packages with extras-heavy transitives`) instead of the project where you happened to observe it.
- No hardcoded benchmark numbers in comments (MB, timings, `~3.3x` style speedups). They go stale.
- External repositories used for stress-testing are untrusted code. Clone and scan them only through the Docker harness in `scripts/stress/`; never clone one onto the host filesystem. Read their manifest and lockfile contents only; never install their dependencies, run their setup or build scripts, execute their code, or import their packages.
- A release enters `uv.lock` and `package-lock.json` only a week after its upload, when a compromised one has been found and removed: `[tool.uv] exclude-newer = "7 days"` in `pyproject.toml` (a fixed date while `uv.lock` holds a younger version) and `min-release-age=7` in `.npmrc`. Never shorten the cooldown or bypass it to take a release early. A security fix needed sooner, or a release of the maintainer's own whose wheel matches its tag, goes into `[tool.uv.exclude-newer-package]`, dated at its upload, by decision of the maintainer.
  - The `advisories` pre-commit hook (`scripts/check_advisories.py`) fails when either setting is missing or is another span. It warns of a fixed `exclude-newer` date and of each `exclude-newer-package` entry with the day it is to change, and fails from that day.
  - It asks osv.dev for the advisories of every version in `uv.lock`, `package-lock.json`, and `.github/docs-constraints.txt`, of the uv that the workflows (`UV_VERSION`) and the stress image (`scripts/stress/Dockerfile`) pin, and of its `uv_build`, which builds the wheel as long as `[build-system] requires` admits that version. It fails on each one that `ACCEPTED_ADVISORIES` does not list with its reason. Upgrade past a vulnerability; accept one only where no version the ranges admit fixes it. A report of a malicious package (`MAL-`) is never accepted: tell the maintainer at once, as each machine that installed it is compromised.
  - It asks osv.dev at each commit, and CI skips it. When it fails on a change that touches no dependency, say so, and commit with `SKIP=advisories`.
  - `ignore-scripts=true` in `.npmrc` keeps every npm package from running a script when it is installed. A development tool that needs one goes in only by decision of the maintainer.
  - The release's wheel check (`publish.yml`) installs the versions of `uv.lock` by their hashes and the wheel without dependencies, after the release files are uploaded: nothing is resolved afresh, and nothing it runs can change what is published.
- The workflows pin each Action by its commit, with the version in a comment, and start from `permissions: contents: read`: a job that needs more names its own. Every `actions/checkout` sets `persist-credentials: false`, since no job fetches or pushes after it, and the token would otherwise stay in the workspace's git configuration for every later step to read. A value of the event reaches a `run:` script through `env:`, never as `${{ }}` in the script, where the shell would read it as code.
  - `publish.yml` runs after the CI workflow (`ci.yml`) and waits for no other: a check that a release must pass is a job of `ci.yml`, never a workflow of its own. Never filter its `workflow_run` trigger by `branches`: the CI run of a tag has the tag's name for its branch.
  - `UV_VERSION` names the uv of every workflow, the same in each. `publish.yml` also names the SHA-256 of its Linux archive (`UV_SHA256`, from `uv-x86_64-unknown-linux-gnu.tar.gz.sha256` on uv's release page), which the build job passes to setup-uv as `checksum`: setup-uv holds the checksums of the uv releases before its own only. Change it with the version.
  - The `zizmor` pre-commit hook checks the workflows offline, and CI's run over all files at every push. The one finding it ignores is the `workflow_run` trigger of `publish.yml`, on its line (`# zizmor: ignore[dangerous-triggers]`), with the reason above it: the gate and the `pypi` environment. Ignore another finding the same way, with its reason, or not at all.
- Branch from `dev`, PR to `dev`. `main` is releases only.

## Documentation and package description

- `README.md` is the overview. The user documentation is the site built from `docs/` (`zensical.toml`; the generator is a tool pinned in `.github/docs-constraints.txt`, not a dependency of the package; published to <https://licenseal.shcherbak.ai/> from `main`); `USAGE.md` and `JSON_OUTPUT.md` only say where their sections went, and `SECURITY.md` keeps the reporting policy, a summary, and the host list.
- A behaviour change updates the page that states the behaviour, in the same change. One fact is stated on one page; other pages link to it.
- Pages are GitHub-flavoured Markdown with relative links to each other (`../concepts/verdicts.md#the-matrix`), and call-outs in GitHub's alert syntax (`> [!NOTE]`, `> [!WARNING]`). A warning is for something that can make a report wrong or incomplete. A caveat that concerns only some readers is a note that names them.
- A heading has the anchor GitHub gives it on the site as well (`toc.slugify` in `zensical.toml`), so a link with an anchor works in both places. A repeated heading is the exception: the two number it differently, so link to none.
- On a page, and in `CHANGELOG.md`, which the site includes, indent what belongs to a list item (a nested item, a further paragraph, a code block) by four spaces, and leave a blank line before the item that follows such a paragraph or code block. GitHub reads two spaces the same way; the site's Markdown reader does not. markdownlint checks the nested items (`docs/.markdownlint-cli2.yaml`, and the comment at the end of `CHANGELOG.md`); for the rest, look at the built page.
- The site sets no cookie and asks no third party for anything. Keep it so: no web font, no analytics, no `repo_url` in `zensical.toml`, no Mermaid or MathJax fence, no image or script from another host.
- `uv run inv docs` must pass: it is the strict build that CI runs, and it fails on a link or an anchor that does not resolve. `uv run inv docs-live` serves a preview. Both are tasks in `tasks.py`.
- The build writes `llms.txt`, the site's index for language models and coding agents, and a Markdown copy of each page it lists, from `[project.plugins.llmstxt]` in `zensical.toml`. A new page goes into a section there as well as into `nav`, in the same order and with the `description` of its front matter; `tests/test_llms_index.py` checks both. There is deliberately no `llms-full.txt`.
- `docs/robots.txt` points search engines to the `sitemap.xml` the build writes. shcherbak.ai's own `robots.txt` does not cover this host.
- In `README.md`, link to the site for documentation, use relative links for repository files, and take images from `docs/assets/` (shared with the site) or `assets/` (the README's own).
- `assets/licenseal-separator.svg` divides the README's main parts: dashes in the wordmark's violet either side of the seal that dots its i, shaded as the wordmark is. It is pixel art of 223 by 11 pixels, one path of rectangles per colour, shown at twice that size with an empty `alt`. Section headings stay text, so that their anchors, GitHub's outline, and page search keep working.
- `social/` holds what is shown of licenseal on other sites and no page uses. `social/github-social-preview.png` (1280 by 640) is the picture a link to the repository is shown with. GitHub reads no file for it: it is uploaded by hand in the repository's settings (General, Social preview), and the file is the record of what was uploaded.
  - It is drawn in `social/github-social-preview.svg` as the game's share card on shcherbak.ai, five pixels to a pixel of the art, drawn from the game's parts: the meadow in the wooden frame, with the duck at work on the path, a crate sealed and one flagged beside it, and the gate shut before the release flag; and the duck's thought on paper with the wordmark at rest, the README's heading, two claims of its tagline, and the company's name. When the wordmark, the heading, or the tagline changes, change the SVG with it, render the PNG with `uv run inv social-preview`, and upload it.
  - The task has a headless Chrome, Edge, or Chromium take the picture (`--browser PATH` names one it does not find). The type is that of the machine it runs on: the SVG names the site's IBM Plex Serif and Geist Mono first, and the committed PNG was rendered on Windows with Georgia and Consolas in their place.
  - The picture shows no version and no badge, so a release does not change it.
  - In the SVG a rule in `<style>` outranks an attribute: set type sizes by class, and write no rule for `path`, which would override the art's fills.
  - A link to a page of the site shows the same picture. `inv social-preview` writes a copy to `docs/assets/social-preview.png`, which `overrides/main.html` (the theme's `custom_dir`) names in each page's Open Graph tags beside the page's title and description; `tests/test_social_preview.py` fails when the two differ. The template also titles the home page with its front-matter title alone, which says what licenseal is, where the theme would add " - licenseal". It extends the theme's `base.html`: look at the head of the built pages after a Zensical upgrade.
- `PYPI.md` is the short package description selected by `project.readme` in `pyproject.toml`. Keep its summary, supported ecosystems, and commands aligned with the CLI, and use absolute HTTPS links to public documentation. Builds use it directly; do not introduce README link rewriting during release.
- `CHANGELOG.md` follows Keep a Changelog. Breaking changes stand under one heading, first in their version, and a major version points to its migration guide. Each version has a compare link at the end of the file, newest first like the sections; `tests/test_changelog.py` checks the links.
- Neither the release date nor the version is written by hand. `cz bump <version>` rewrites the version fields, and `scripts/date_release.py`, one of its `pre_bump_hooks` (`pyproject.toml`), renames `## [Unreleased]` to `## [X.Y.Z] - <the day of the bump>`, points its compare link at the new tag, and writes the day into `date-released` of `CITATION.cff`; the bump's commit (`git commit -a`) takes both files along. The script stops the bump, writing nothing, when no section stands above the last release, when that section holds headings only, or when it has no compare link. The last hook runs `tests/test_changelog.py`, which stops the bump while the two dates differ. A stopped bump has made no commit or tag, but leaves the version fields rewritten and `uv.lock` staged: restore those files before running it again, or commitizen finds nothing to bump. `CHANGELOG.md` can stay as the stopped bump left it: the script names and dates its newest section again.
- A version's section of `CHANGELOG.md` is also the notes of its GitHub release. Once PyPI has the release, the last job of `publish.yml` creates the tag's GitHub release, named after the tag, with the notes that `scripts/release_notes.py` printed in the build job, before anything was published: a version without a dated section with entries stops the release before PyPI, and `tests/test_changelog.py` stops the bump before that. The job holds the workflow's only `contents: write` token, so it runs no code of the project or of its dependencies, only the runner's `gh`, with `--verify-tag`, and leaves a release that exists.
- Follow [CONTRIBUTING.md](CONTRIBUTING.md#readme-links-and-images) when updating documentation or visuals, including example accuracy and preview checks.

## Checking the README in a browser

- **A change to `README.md`, or to an image it shows, isn't done until the README was looked at as GitHub renders it**: at 1280 pixels wide (`browser_resize` to 1280x900) and at 390 (390x844), in light and in dark (the preview's two pages), with the figure played to its end. Say what you looked at, and what you couldn't check.
- **`uv run inv readme-preview` serves it in light at `http://127.0.0.1:9100/` and in dark at `http://127.0.0.1:9101/`**, each page in its theme whatever the browser's colour scheme. Ask the first address and use both if its title is `README.md · licenseal · light`, else start the task in the background (`--port N`, which serves them at N and N+1, where another program holds a port: tethered's preview uses 9110 and 9111, omerta's 9130 and 9131). What the page shows, and how often it asks GitHub, is in [CONTRIBUTING.md](CONTRIBUTING.md#readme-links-and-images).
- **Use the `playwright` browser** ([Playwright MCP](https://github.com/microsoft/playwright-mcp)). `.mcp.json` starts it, in the version that `package-lock.json` holds (`npm ci` installs it), once the developer has approved it: the installed Chrome, without a window, with a fresh profile for each session. Drive it a step at a time with its tools (`browser_navigate`, `browser_resize`, `browser_emulate_media`, `browser_take_screenshot`, `browser_evaluate`), and don't write Playwright scripts of your own.
  - It refuses addresses other than `localhost`, `127.0.0.1`, and `camo.githubusercontent.com`, GitHub's image proxy, which serves the badges (`--allowed-origins`). That catches a mistake and isn't a security boundary.
- **The figure plays for a few seconds after the page loads**, so a screenshot taken at once catches it part-way: wait, then take it. Emulated reduced motion doesn't reach an image inside `<img>`. To check that the figure stops, open the SVG itself (`http://127.0.0.1:9100/docs/assets/licenseal-report.svg`) with `reducedMotion: "reduce"`: it shows the whole figure at once.
- **Everything the browser saves goes in `.playwright-mcp/`**, which git ignores, and nothing in the project's root. It puts the files it names itself there; a file that you name is taken from the root, so name it with the folder: `.playwright-mcp/readme-390.png`. In Claude Code a hook refuses any other name (`.claude/hooks/playwright-files.mjs`, which `.claude/settings.json` starts before each of the browser's tools; pre-commit runs its tests).
- **Clear out your own files when the work is done.** Delete what your session put in `.playwright-mcp/`, never the folder as a whole: another session may be using it. A screenshot that your last message asks the developer to look at stays, named in that message.

## Verification

Run the full pre-commit suite and the tests before submitting changes:

```bash
uv run pre-commit run --all-files
uv run pytest -n 8 --cov=licenseal --cov-report=term-missing
```

`pre-commit` is the authoritative static gate and mirrors CI — it runs ruff (check + format), ty, bandit, omerta (no value of `.env` in a tracked file), markdownlint, deptry, zizmor (the workflows, offline), the lockfile check (`uv lock --check`), interrogate, vulture, the SPDX-ID validator, and the tests of the Claude Code hook, of the script that runs markdownlint, and of the Markdown report as rendered (with Node), and, outside CI, the cooldown and advisory check (`advisories`). Every hook takes its tool from a lockfile: the Python ones through `uv run` (`uv.lock`), markdownlint from `node_modules` (`package-lock.json`, installed by `npm ci`). A hook that is given file names ends its `args` with `--`, or a file named `-h` makes it print its help and pass; markdownlint, which reads names as globs all the same, is given them by `scripts/markdownlint.mjs`. Add a tool to the dev group or to `package.json` and run it as a local hook, never from a hook repository, whose dependencies pre-commit resolves at install time, outside the cooldown and the advisory check. Running only `ruff check` / `ty check` skips bandit, markdownlint, and the SPDX validator, so a green local run can still fail CI. `pytest` is not a pre-commit hook; run it separately.

### Stress-testing on real repos

For changes that touch discovery, resolvers, analysis, report rendering, or the review flow, also stress-test against third-party repos — at minimum one Python-only, one npm-only, one Rust-only, and one polyglot project. The untrusted-code rule under *Rules* applies.

The harness in `scripts/stress/` keeps clones in the `licenseal-corpus` Docker volume and scans them in a Linux container that mounts the working tree's `src/` read-only, so scans always exercise the current code; only licenseal's own output is written to `licenseal-scans/` (gitignored).

```bash
uv run python scripts/stress/stress.py build      # runner image; rebuild when pyproject.toml or uv.lock changes
uv run python scripts/stress/stress.py clone      # shallow-clone the corpus into the volume
uv run python scripts/stress/stress.py inventory  # manifests + lockfiles per clone
```

The corpus list is local: `licenseal-scans/corpus.json`, in the format of `scripts/stress/corpus.example.json`. If it is missing or doesn't cover the ecosystems the change touches, ask the user which repos to add before proceeding. Do not pick repos unilaterally and do not skip the stress-test stages silently. Every action accepts `--only repo1,repo2`.

Skip repos whose primary purpose is distributing offensive payloads, malware samples, exploit binaries, or operational pentest tradecraft. Filter by repo description and topic tags before cloning; this applies to one-off clones and to corpus entries alike.

**Conventions for stress-test runs:**

- All scratch artifacts (fresh scans, comparison scripts, filled review files, probes) live under `licenseal-scans/`. Never write them to the repo root.
- Report licenseal-side issues only (parser bugs, dropped deps, classification regressions, format-path failures). The scanned repo's actual license findings are not part of the stress-test output.
- Every scan runs under tethered with only the registry hosts allowed. A scan listed as `EGRESS` sent a request to another host: a licenseal bug to report.
- Baseline and post-change runs both go through the harness. A scan run on the host is not comparable with one run in the container.
- Save a pre-change baseline per repo before starting: `stress.py baseline` writes `licenseal-scans/<repo>.scan_baseline.json` for `--no-dev` and `<repo>.scan_baseline_dev.json` for `--dev`, and keeps an existing baseline unless `--force` is passed. Repos without a lockfile resolve against live registry state, so retake their baselines immediately before the change.

Run all four stages per repo touched by the change:

**1. JSON parity in both modes.** `--no-dev` is the default; `--dev` exercises dev-discovery, dev-reachability attribution, and the dev→warning downgrade paths — run both.

```bash
uv run python scripts/stress/stress.py fresh   # _fresh_<repo>.json and _fresh_<repo>_dev.json
uv run python scripts/stress/stress.py diff    # fresh vs baseline, written to _diff_summary.md
```

`diff` compares (a) `summary` totals and the project license with its source, (b) the set of `(ecosystem, name, version, origin)` keys, (c) per-dep `(license, detected_license, risk, verdict, group, depth, estimated)` tuples, and (d) the diagnostics as `(path, severity, reason)`. Zero diff confirms no regression. Any diff has to be explained by the change.

**2. Per-ecosystem verification (polyglot repos).** Total-count parity hides per-ecosystem bugs — verify each present ecosystem actually fired its expected pipeline path by comparing the per-ecosystem counts from `stress.py report --label fresh` with `stress.py report --label baseline`. The report also notes any ecosystem whose manifests are present in a clone but contribute zero dependencies.

**3. Markdown report path.**

```bash
uv run python scripts/stress/stress.py markdown   # _fresh_<repo>.md
```

Confirm each file is non-empty, starts with a heading, and contains the expected number of table rows (≈ `summary.total` + header rows).

**4. Review loop.** Validates `init-review-file` end-to-end.

```bash
uv run python scripts/stress/stress.py gapfill
```

Per repo, this scaffolds a review file from `_fresh_<repo>.json`, replaces every `license = ""` with `license = "MIT"`, places the filled file in the clone, re-runs `check --no-dev -f json`, and removes the file again, so clones don't accumulate state between runs. N is the sum of the counts from the `Note: N flagged dependencies could not be scaffolded ...` lines, one line per reason — those deps have no resolved version and can't be keyed by the review file, or have a name, version, or source a TOML file cannot hold. Expected:

- `summary.reviewed` equals the number of filled entries
- `summary.warnings + violations + unknown` drops by the same number
- residual flagged count equals N (the unscaffoldable ones)
