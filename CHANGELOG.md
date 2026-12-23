# Changelog

All notable changes to this project will be documented in this file. Each version listed corresponds to a release published on [PyPI](https://pypi.org/project/licenseal/).

The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-23

This release closes cases where a scan passed although it had missed a dependency, misread a license, counted a production dependency as a development one, or skipped a file without saying so. A check that passes on 1.0.4 can therefore fail with no change to the project, and an entry of `licenseal.review.toml` can stop matching, which is an error. Every change of that kind is listed under **Changed**. No command, flag, exit code, JSON field, or review-file field is removed.

### Upgrading from 1.0.x

Follow the [upgrade guide](https://licenseal.shcherbak.ai/guides/upgrade-to-v1-1/). It says what to look for in the first report, what to change in a `licenseal.review.toml`, in a GPL-family project, in a checked-in `LICENSES.md`, and in a script that reads the JSON report, and how to stay on 1.0.4 until that is done.

### Changed

#### License verdicts

- **Copyleft of another license family is a warning, and a license that the FSF lists as GPL-incompatible is a violation in a GPL-family project.** Most of these pairs used to be compatible. The full list is under [Pair-level overrides](https://licenseal.shcherbak.ai/concepts/verdicts/#pair-level-overrides).
    - In a project under `GPL-2.0-*`, `GPL-3.0-*`, or `AGPL-3.0-*`, the violations now include `AFL-*`, `Apache-1.*`, `Artistic-1.0`, `BSD-4-Clause`, `LPPL-*`, `MPL-1.0`, `MS-PL`, `MS-RL`, `ODbL-1.0`, `OpenSSL`, `OSL-*`, `PHP-3.01`, `Python-2.0`, `RPL-*`, and `ZPL-1.1`; `EPL-1.0`, `CDDL-*`, and `MPL-1.1` were violations already. `GPL-1.0-only` is one too, and in a `GPL-2.0-only` project so are `ECL-2.0` and `FTL`. On a dev dependency each of them is a warning.
    - **`Python-2.0` is on that list.** A package that declares `Python-2.0` but ships the later Python license text needs a review entry with the license it ships, such as `Python-2.0.1` or `PSF-2.0`, which are compatible.
    - A strong or network copyleft dependency of another family is a warning: `EUPL-1.2` or `GFDL-1.3-only` in a `GPL-3.0-only` project, or `GPL-3.0-only` in an `OSL-3.0` or `CC-BY-SA-4.0` project. GPL and `AGPL-3.0-*` are one family.
- **A license family named without a version is no longer given one.** `GPL`, `LGPL`, and `MPL` used to be read as the newest version (`GPL` as `GPL-3.0-only`), and `Artistic` was unknown. `license` and `detected_license` now hold the abbreviation, which is not an SPDX identifier.
    - The verdict is the one that every version of the family gets in the project, and unknown where they differ. In an MIT project `GPL` is a violation, `LGPL` and `MPL` are warnings, and `Artistic` is compatible. In a `GPL-3.0-only` project `GPL`, `MPL`, and `Artistic` are unknown.
    - A second source in the same metadata can supply the version. A Maven license named `GNU General Public License` with the URL of GPL 2.0, and a PyPI `GPL` with a GPLv2 classifier, are `GPL-2.0-only`; both were `GPL-3.0-only`. A license URL that states no version, such as `gnu.org/licenses/gpl.html`, names the family only.
    - `Apache` and `BSD` are still read as `Apache-2.0` and `BSD-3-Clause`.
- **A declared license that licenseal cannot read is no longer replaced by another source.** `MIT (non-commercial use only)`, `Apache 2.0 with Commons Clause`, a vendor's own license name, the URL of a license licenseal does not know, `All rights reserved` with no license beside it, and a NuGet license expression that cannot be read are UNKNOWN; a classifier, a license URL, or a deps.dev scan used to answer in their place. That other source can still make the verdict stricter: with a GPL classifier beside it, such a package is a violation in an MIT project. A placeholder (`N/A`, `Dual License`) or a full license text leaves the answer to the next source, as before. See [License sources](https://licenseal.shcherbak.ai/security/license-sources/).
- **A PyPI release's own metadata is read in full before another release's license is borrowed.** A license that the wheel metadata states only in its classifiers, or below a long list of requirements, was missed, and the license of the latest release was reported. Two `License` headers with different values in a wheel's metadata are UNKNOWN; the first was taken. A release whose license field holds a placeholder such as `UNKNOWN` now takes the latest release's license, marked as an estimate; it was UNKNOWN.
- **More spellings of license names are read.** A dependency that was UNKNOWN under one of them is now judged by its license, which can be a violation.
    - `GPL-3`, `GPL-v3`, `LGPL-3`, `EPL-1`, and similar short forms are the SPDX identifiers they stand for, and the rules for license pairs apply to them. A `GPL-2.0-only` dependency used to pass in a project that declares `GPL-3`.
    - Common full names and wordings are read, such as `GPLv3 or later`, `Mozilla Public License, v. 2.0`, `SIL Open Font License 1.1`, and `MIT License, see LICENSE file`, and so are more license URLs of gnu.org, opensource.org, and mozilla.org. `GPL, version 2` is `GPL-2.0-only`.
    - A name is read beside an upper-case operator too: `GPLv3 AND MIT` was UNKNOWN.
- **[License lists](https://licenseal.shcherbak.ai/concepts/license-expressions/#license-lists) and expressions.**
    - A string that mixes commas with slashes, such as `MIT/GPL-3.0-only,ISC`, is UNKNOWN; it used to pass as a choice. A semicolon separates a list as a comma does.
    - `AGPL-3.0-only, Proprietary` is a violation in an MIT project, and `MIT or commercial` is a choice that passes; both were unknown.
    - An entry that cannot be read in the `licenses` array of a gem, a Hex package, or an npm package counts as unknown; it used to be left out. An array of more than 200 different entries is UNKNOWN.
    - A deps.dev entry that is itself an expression keeps its operators: `GPL-2.0-only AND LGPL-2.1-only` beside `MIT` was a warning in an MIT project and is a violation. An entry that deps.dev could classify only in part (`non-standard OR MIT`) is no answer; it used to pass as MIT.
- **License exceptions.** An exception on the project's own license no longer lifts a conflict: a project under `GPL-2.0-only WITH Linux-syscall-note` is judged as `GPL-2.0-only`, so an `Apache-2.0` dependency is a violation. The Classpath exception relaxes a GPL license only: `OSL-3.0 WITH Classpath-exception-2.0` is a violation in an MIT project. The names of exceptions are matched in any letter case.
- **R license fields keep their version bounds.** `GPL (> 2)` is `GPL-3.0-or-later` (was `GPL-2.0-or-later`), `GPL (< 3)` is a choice of versions 1 and 2 (was UNKNOWN), `GPL (>= 4)`, which no version meets, is UNKNOWN, and `MIT + GPL-3` is both licenses (was `MIT`).
- **The [project's own license](https://licenseal.shcherbak.ai/concepts/project-license/).** Several license classifiers in a Python project are a choice, judged by its strictest arm; only the first was read. An `OR` inside a longer expression is judged the same way: a project under `(GPL-3.0-only OR Commercial) AND MIT` used to accept GPL dependencies. A project license of `GPL`, with nothing beside it that states the version, is checked as `Proprietary`, with a warning. A commented-out `spec.license` in a gemspec no longer counts.
- `Sendmail` is weak copyleft, a warning in a permissive project; it was permissive.

#### Dependencies that were missed

These are now read and reported. New rows can carry new findings.

- **Python.**
    - `setup.py`: lists written as tuples or strings, joined with `+`, extended with `+=`, `append`, or `extend`, or set in a function or a branch of an `if`, and a `setup` imported under another name. Such a file used to give no dependencies and no warning.
    - `setup.cfg`: requirements separated by `;`, several files after one `file:`, and options written with a dash (`install-requires`).
    - Pipenv package categories, as production unless the category has a development name; and `tests_require`, `[tool.poetry.dev-dependencies]`, `[tool.uv] dev-dependencies`, and `[tool.pdm.dev-dependencies]`, as development.
    - `uv.lock` and `poetry.lock`: a package locked from two sources at one version is one row for each, with what each requires. What `uv.lock` records as the project's own requirements is followed, so a project with `dynamic = ["dependencies"]` is reported in full.
    - Without a lockfile, a requested extra of a published package matches in any spelling (`a[Foo_Bar]` for `foo-bar`), so what it requires is reported.
- **npm.**
    - An alias that has the name of a real package no longer hides that package and what it requires (`package-lock.json`, `yarn.lock`). An alias that a dependency declares is followed in `bun.lock` and in version 1 of `package-lock.json`.
    - A dependency without quotes in a Yarn Classic `yarn.lock` (`x latest`) no longer hides itself and those listed after it.
    - What a git, URL, or directory dependency requires is reported even when its lockfile entry has no version.
    - A `workspace:` dependency on a package that the scan does not read is an [off-registry](https://licenseal.shcherbak.ai/concepts/off-registry/) UNKNOWN row; it used to be skipped.
- **Maven.** The `<dependencies>` of a published parent POM. A version that one module's dependency brings in, although another module declares the artifact at a different version. A dependency without a version in two modules whose parents manage different ones: a row for each.
- **Gradle.** Several coordinates in one call, a coordinate on the next line, a map over several lines, Kotlin's positional arguments and quoted configuration names, `add("implementation", …)`, and a coordinate that uses a name the file sets once. A `/*` inside a string no longer hides the rest of the file.
- **.NET.** An `Include` that names several packages, and Paket `clitool` lines. A version that depends on the target framework or another condition gives one row for each version it can be.
- **Go.** Requirements with a quoted path, a tab after the keyword, or more text after `// indirect`, and a block opened as `require(`.
- **Rust.** `[build_dependencies]` and `[dev_dependencies]`, the older spellings, also under `[target.…]`. A crate declared by version is the published one, even when the project holds a crate of that name.
- **Ruby.** `gem(…)` with parentheses, each version of an either/or declaration, gemspecs in the form RubyGems generates (`%q<name>.freeze`), and Bundler's `plugin`, as development. `gems.rb` and `gems.locked` are read as `Gemfile` and `Gemfile.lock` are.
- **Elixir and Erlang.** In `mix.exs`, dependencies in a function of any name, in a module attribute, added with `++`, or in a branch of an `if` or a `case`. In `mix.lock`, an entry that does not have a line to itself. In `rebar.config`, quoted names. In an erlang.mk `Makefile`, indented assignments and the values of `$(VAR)`.
- **R.** Both values of a `DESCRIPTION` field that is written twice.
- **A dependency that shares its name with a package of the project** is no longer dropped for that. This concerns requirements in a `Gemfile`, a `mix.exs`, or a `rebar.config`, packages in Gradle, NuGet, Paket, Ruby, Hex, and R lockfiles, and .NET and Go dependencies at a path outside the scan.
- **A registry package beside a git dependency of the same name** is a row of its own, with its own license. The git source used to stand for both.

#### Dependencies reported differently or not at all

- **Install directories are not project source.** `_build`, `.bundle`, a `deps` directory beside a `mix.exs`, `rebar.config`, or erlang.mk `Makefile`, the package folders of `renv`, `packrat`, `revdep`, and `.cargo`, and Go's `pkg/mod` are skipped. The manifests of installed packages used to add rows, and to hide the project's own dependencies as if they were its source. See [Directories that are skipped](https://licenseal.shcherbak.ai/concepts/discovery/#directories-that-are-skipped).
- **More packages from another source are kept off the registry.** Each of these is an off-registry UNKNOWN row; the name used to be looked up on the public registry, which can hold another package under it: a gem from a `git_source` that the `Gemfile` defines, an erlang.mk dependency with an indented `dep_` line, a Poetry `git` entry for a dependency that `[project]` declares, a `Remotes` repository not named exactly as its package (`user/r-pkg`), and a git, URL, or path requirement of a published PyPI or npm package.
- **Composer's `replace` and `provide` are followed**, with and without a `composer.lock`. A requirement on a replaced name, or on a provided name that has no package of its own (`psr/log-implementation`), leads to the package that stands in for it; it used to be looked up on Packagist and reported as a package that Composer does not install. The license that one `composer.lock` records for a fork no longer goes to the registry package of that name and version in another.
- **`package-lock.json` entries whose `version` is a git or URL spec** are off-registry rows with that source as their `origin` and no version.
- **Without a lockfile**, an optional peer dependency of a published npm package is not reported, a Python package that requires its own extras no longer brings in a second release of itself, and the project's own Ruby, Hex, or R package is not a row when a dependency requires it back. `--max-depth` bounds the walk for R as well.
- **A requirement on the project's own extras** (`app[test]`) stands for what those extras require. It used to be an UNKNOWN row for the project itself.
- **A `renv.lock` that lists `Depends`, `Imports`, and `LinkingTo` for each package** gives the dependency graph: transitives name their direct dependencies, and those that only `Suggests` packages need are development.
- A Hex package that `mix.exs` renames with `hex:` and the package that has its local name are two rows; one used to stand for both.
- A Go module path whose first element has no dot, and a .NET package item whose name is not written out, are analysis gaps instead of UNKNOWN rows.

#### Production and development

The rules are under [Production or dev](https://licenseal.shcherbak.ai/concepts/dependency-resolution/#production-or-dev).

- **`--dev` only adds rows.** Every row of a scan without `--dev` is in the scan with it, as `prod`, with the same version, origin, and license. These cases broke that:
    - A package that another project of the tree locks for development only (`Pipfile.lock`, `gradle.lockfile`, `paket.lock`) counted as covering a production declaration. That declaration is now a production row, and its manifest counts as one without a lockfile, an analysis gap.
    - An R package in both `Imports` and `Suggests` counted as development.
    - A production requirement on a branch, a tag, or a repository gave way to a development row of the same name.
- **Production dependencies that counted as development.** Without `--dev` they were missing from the report.
    - Python: what a project's `dependencies` require of another workspace member's extra (`lib[test]`).
    - .NET: a reference whose `PrivateAssets="all"` holds only under a condition, and a package that is reached through a referenced project in `packages.lock.json` or `project.assets.json`.
    - PHP: a package under `packages-dev` that the `require` of a scanned `composer.json` reaches.
    - Ruby: gems after a one-line `if` or an `end unless …`, what the project's own gem requires, and a gem that `Gemfile.lock` lists as a direct dependency although the `Gemfile` declares it in a form that is not read.
    - Elixir and Erlang: while production uses a dependency from git or from a path outside the scan, whose requirements `mix.lock` does not list, everything in that lockfile except what `mix.exs` restricts to development; while part of the `mix.exs` cannot be read, everything; and every package of a `rebar.lock`.
    - Go: a module that shares a path prefix with the replacement of a tool, a tool that is replaced by a path and that production requires as well, and, while the `go.mod` of a production module cannot be fetched or read, every module.
    - R: every package of a lockfile that does not say what any package requires.
    - In Ruby, Hex, R, and NuGet lockfiles and in `go.sum`: a package that is required by one that no manifest declares.
- **Development dependencies that counted as production.** A Maven dependency whose `test` scope comes from a property, from `<dependencyManagement>`, or from an imported BOM. In a `gradle.lockfile`, packages on the `developmentOnly`, test-fixture, and debug classpaths only.

#### Versions and private packages

- **A project whose only registry packages are private gets a report.** A registry that says it has no such package has answered, so each of them is an UNKNOWN row, which fails strict mode and which a review entry settles. `check` and `init-review-file` used to stop with `Could not resolve any of the … dependencies`. No network, a registry outage, and a proxy that refuses the requests still stop the scan.
- **A package that its registry does not have keeps the version the project pins or locks**, for Go, Ruby, PHP, Hex, and R as for the others. It had no version, so it could not be reviewed, and two versions of a Go module were one row.
- **Constraints are read as the package manager reads them.** The forms below could not be read or were read wrongly, and most counted as covered by whatever version a lockfile holds. A lockfile that is behind its manifest can therefore be a new analysis gap.
    - Python: Poetry's `^1.5`, `~1.5`, and `=2.0`, `===1.0-custom`, and a pin such as `1.2.post3` on a line that continues with a hash.
    - npm: `^v1.2.3`, `~>1.2.3`, `^*`, and `<=*`.
    - .NET: Paket requirements with an operator (`~> 1.2`, `>= 1.2 < 2`), floating prereleases such as `1.0.0-beta.*`, and an interval with a floating bound (`[2.*,3.0)`). A range that admits prereleases takes the lowest version it admits, and a floating one the highest, a prerelease or not.
    - PHP: `1.*.*`, an inline alias (`1.0 as 2.0`), and a stability at the end of a range (`1.0 - 2.0-beta2`, `<=2.0@beta`).
    - Gradle: `1+` and `1.2+` match by prefix. They were read as a minimum, so a lockfile at another major version covered them.
    - Ruby: a requirement of the project that names a prerelease (`>= 1.0.pre`) takes the newest version.
    - Alternatives are judged one by one. `^2.0 || dev-main` is not covered by a locked `1.0.0`; one alternative that could not be read, such as a branch, used to make the whole constraint unreadable.
- **A locked prerelease covers a declaration only inside its bounds.** A lockfile at `1.0.0-rc1` used to cover any declaration of that package, `^2.0` and the pin `2.5.0` included. Such a declaration is now resolved from the registry, and its manifest is an analysis gap.
- **Yanked releases are not selected.** A range or a bare name never resolves to a yanked PyPI or crates.io release, or to a PyPI release without files. An exact pin to one is still reported.
- **.NET versions are evaluated in the order of a build.** `VersionOverride`, properties set in `Directory.Packages.props`, `<PackageReference Update>`, and imports that start at `$(MSBuildThisFileDirectory)` apply. Properties come from the nearest `Directory.Build.props` only, unless it imports the outer one.
- **Maven versions are those of the module's own build.** A property that the project sets replaces its parent's in `<dependencyManagement>`. A parent, a BOM, or a module that is referenced at another version than the one in the tree is the published one. A `gradle.lockfile` no longer hides the version that a `pom.xml` declares.
- **An answer for another version is not taken for the one asked for.** When PyPI, npm, or RubyGems answers with the document of another version, the row stays at the project's version, with its license marked as an estimate; it used to take the other version. A package for which the registry names no version is UNKNOWN; it used to have a license and no version.

#### New analysis gaps

Each of these is an [analysis gap](https://licenseal.shcherbak.ai/concepts/check-failures/#analysis-gaps), which fails strict mode. The scan used to pass over it, or to guess.

- **Dependencies known only when code runs.** What can be read beside them is reported.
    - `setup.py`: a computed list, a file it opens, a loop, a list that a function may change.
    - `Gemfile` and gemspecs: `eval_gemfile`, gems in a loop, a computed version, `s.dependencies.concat`.
    - `mix.exs`: a filtered list, or a project that another module defines (`use Shared.MixProject`). A `rebar.config.script`.
    - erlang.mk: a variable that the `Makefile` does not set.
    - Gradle: a version-catalog accessor, a variable set elsewhere, or a ternary, unless the project's `gradle.lockfile` lists what it resolved to.
- **Python:** a `dynamic` list of dependencies that no file licenseal reads holds, such as one a build plugin fills; an `include-group` that names no group; and a requirement that is not valid (`a=>1`), which was an UNKNOWN row.
- **References that lead nowhere:** a Cargo `workspace = true` whose workspace root is not scanned, an MSBuild import that is not followed or whose file is missing, a Maven parent or BOM that is neither scanned nor published, and a `Remotes` entry that matches no dependency.
- **Entries that cannot be read:** a Maven coordinate without an `artifactId` or with an unknown property, an unknown directive in `go.mod`, a malformed row of `go.sum`, a line of `yarn.lock`, an entry of `mix.lock`, `rebar.lock`, or `paket.lock`, merge-conflict markers in a `paket.lock`, a `Cargo.lock` without one readable entry, and a value of the wrong type in more manifests and lockfiles.
- **Published dependency lists:** an R package that CRAN does not list, or that is pinned to another release than CRAN's current one; an answer that is not the document of the release asked for; and an entry whose requirement is not text (npm, crates.io, Packagist, RubyGems, hex.pm), for which the latest release used to be reported.
- **A Gradle build without a `gradle.lockfile`** is reported as such even when a `pom.xml` declares the same dependency.
- **A manifest or lockfile that is a symbolic link out of the scanned directory**, or that is not a regular file, is not read.

#### Review files

- **A `license` that is a family without a version is rejected.** `GPL`, `LGPL`, `MPL`, and full names such as `GNU Lesser General Public License` used to be accepted as the newest version. `check` now stops with an error that names the entry; write the version you confirmed, such as `GPL-3.0-only`.
- **A `license` that is only the beginning of an identifier** (`BUSL-`, `PolyForm-`, `LicenseRef-`) is rejected as well. The row used to count as reviewed, with an unknown verdict.
- **An entry for a git or URL dependency of a `package-lock.json` can stop matching.** Where the lockfile has the git or URL spec in the place of the version, the row now has no version, and its `origin` is the source that the lockfile records. Scaffold the entry again with `init-review-file --merge`.
- **A package name is compared as written.** An entry whose `package` has a space before or after the name no longer matches. An entry for `edge` at `3.0.0` no longer applies to a package named `edge@3.0.0` that has no version.
- **`init-review-file --merge` refuses a file that holds its entries in an inline array** (`review = [ … ]`). Adding to one used to leave a file that did not load.
- An entry also stops matching when its dependency is now reported at another version, from another source, or not at all, and is refused when its dependency is now compatible. See [Review file](https://licenseal.shcherbak.ai/reference/review-file/).

#### Report and JSON output

- In JSON, `direct_ancestors` of a production row also lists the development dependencies that pull it in, in a scan with `--dev`.
- A row that merges several declarations names the manifest of a production one as its `source`.
- In a table that is piped or saved with `-o`, a cell of more than 120 characters folds. One long license text used to widen every row.

### Added

- **An off-registry dependency can be reviewed version by version.** An entry with a `source` and a `version` applies to that version only, and `init-review-file` writes one for each flagged version; two versions from one source used to share one entry. An entry without a `version` applies to every version from its source that has no entry of its own.
- The bundled [Claude Code review skill](https://licenseal.shcherbak.ai/guides/claude-code-skill/) covers copyleft of another family, the GPL-incompatible licenses, and licenses without a version. `check` prints a reminder where an older copy is installed.

### Fixed

- **Inputs that ended a scan without a report** are now an analysis gap, an UNKNOWN row, or an error that names the file: an impossible date in a YAML file, a number of thousands of digits in a TOML file, a lockfile, or a version, `reqs = list(reqs)` in a `setup.py`, a long license list with one unreadable entry, a value of the wrong type in the `repositories` of a `composer.json`, a repository URL in registry metadata that is not a URL, and, on Python 3.11 to 3.13, a directory that the user may not look into.
- **Proxies and certificates.** On Windows and macOS, `NO_PROXY` or `HTTP_PROXY` alone in the environment no longer hides the system's proxy. A proxy that cannot be used (SOCKS, another scheme, a malformed URL, a host name that is not valid) is an error that names where it is set and never shows its password, and an `SSL_CERT_FILE` that cannot be loaded is an error too; these were tracebacks. `NO_PROXY` entries that are separated by spaces, name a port (`hex.pm:443`), or start with `*.` are honoured. See [Proxies](https://licenseal.shcherbak.ai/security/network/#proxies).
- **The result no longer depends on the order of the manifests.** When two declarations of one version are answered with different licenses, the row has the license found for an exact pin, or else the one with the strictest verdict. A version that any manifest pins is not marked as an estimate.
- `install-skill` and `init-review-file` report a file-system error as a message instead of a traceback, and `install-skill` works on a terminal with a legacy code page such as cp1252. `init-review-file --merge` keeps the Windows line endings of a review file.
- `init-review-file --from-report` writes an entry for each of two Hex packages that share a local name, names each flagged row of the report that it cannot read, and refuses a JSON file without a `dependencies` list.
- Directory junctions on Windows are not entered, as symbolic links are not.
- The lines under the table show a text such as `:warning:` as written, not as an emoji, and the metadata of a published Python package no longer prints a `SyntaxWarning`.

### Security

- `pyyaml` 6.0.5 or newer is required (was 6.0.3). licenseal parses the `pnpm-lock.yaml` and the Yarn Berry `yarn.lock` of the scanned project with it, and installing licenseal with pip kept an older pyyaml already in the environment. Under 6.0.3, a lockfile of under a kilobyte whose merge keys expand exponentially stalled the scan, and an integer in base 60 of many places slowed it ([GHSA-q489-h3j7-j39m](https://github.com/advisories/GHSA-q489-h3j7-j39m)). 6.0.5 reads the first at once and refuses the second, which licenseal reports as a lockfile it could not parse.
- **A crafted manifest, lockfile, or registry answer no longer stalls a scan.** The time or the memory that some inputs took grew far faster than their size: a `Gemfile` with a long run of spaces, a POM property that refers to itself several times, BOMs that import one another, or a long version constraint in a published package.
- **Files outside the scanned directory are not read through a link.** A manifest or lockfile that is a symbolic link was opened wherever it led, a device or a network share included, and a `go.work` `use` directory could leave the scan the same way.
- **Credentials in a URL are kept out of every output.** The user name, the password, and the query string of a URL could appear in a message about a requirements include, in the version of a `package-lock.json` entry, and in the project license on stderr. They are removed, as they already were from the source of an off-registry dependency. A password is also removed from a location written without `://` (`git+https:\\user:secret@host\x.git`, `//user:secret@host/x.tgz`), and credentials and query strings from the repository and homepage links that a registry supplies.
- **A Markdown report shows text from a registry as it is written.** A character reference in a license or a name (`&#x202E;`) was rendered as the character, which can turn the text around, and a URL, a `www.` host, or an e-mail address became a link.
- **`install-skill` does not write through a link.** A `.claude` directory, or one below it, that is a link or a junction to a place outside the project is refused.
- **The heading of a license text in a wheel's metadata is not taken for the license.** A `License:` value with a line separator other than a newline (U+2028, a form feed) was read up to it, so `MIT License` followed by a restriction was MIT.

## [1.0.4] - 2026-11-28

### Fixed

- **Test, linter, and notebook caches are no longer scanned.** Discovery skips directories named `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.hypothesis`, `.pytype`, and `.ipynb_checkpoints`, which never hold a manifest. One that could not be read, such as a cache Windows refuses to open while its deletion waits on another process, was reported as an analysis gap and failed the check. Any other directory that cannot be read remains a gap, as it may hold manifests the scan would miss. See [Directories that are skipped](https://licenseal.shcherbak.ai/concepts/discovery/#directories-that-are-skipped).

## [1.0.3] - 2026-10-28

### Changed

- **licenseal no longer depends on `tethered`.** Its HTTP client refuses a request to a host outside the fourteen registry hosts itself, before it connects, so outbound access is restricted as before ([Network egress](https://licenseal.shcherbak.ai/security/network/)). licenseal therefore installs without a C compiler where tethered has no prebuilt wheel, such as on Intel macOS and Windows on Arm, and adds no audit hook to the process that runs it. An application that runs licenseal under a tethered policy of its own, one that leaves out a registry host, now gets tethered's error rather than licenseal's.

## [1.0.2] - 2026-10-27

### Security

- `certifi` 2026.10.19 or newer is required. licenseal checks the registries' certificates against certifi's bundle, and installing licenseal with pip kept an older certifi already in the environment. Older bundles trust root CAs whose intermediate keys were compromised ([GHSA-6q48-6c7w-9gw2](https://github.com/advisories/GHSA-6q48-6c7w-9gw2)), so someone on the network path could have answered registry requests with licenses of their choosing. A bundle named by `SSL_CERT_FILE` or `SSL_CERT_DIR` is still used in certifi's place.

## [1.0.1] - 2026-10-15

### Changed

- `tethered` 1.0.0 or newer is required (was 0.5.1).

### Fixed

- **A scan runs behind a proxy on another host.** With `HTTPS_PROXY` or `ALL_PROXY` set, or on Windows and macOS a proxy in the system's settings, every scan stopped with `Blocked by tethered: <proxy> is not in the allow list`: licenseal's egress allowlist held the registry hosts but not the proxy that carried the requests to them, and no setting could add it. licenseal now chooses the proxy itself, sends the registry requests through it, and allows its host and port; see [Proxies](https://licenseal.shcherbak.ai/security/network/#proxies). A proxy on `127.0.0.1` or `::1` was not affected.

## [1.0.0] - 2026-10-14

Most of the changes since 0.4.2 close cases where a scan passed although it had missed dependencies, misread a license, or skipped a file without saying so. A check that passes on 0.4.2 can therefore fail on 1.0.0 with no change to the project. A `licenseal.review.toml` entry can also stop matching, which is an error, when its dependency is now reported at another version or is no longer reported. Every change of that kind is listed under **Breaking changes**, together with changes to defaults, report values, the review file, and install requirements.

### Upgrading from 0.4.x

Follow the [1.0.0 migration guide](https://licenseal.shcherbak.ai/guides/migrate-to-v1/). It says what to change in a project, in its `licenseal.review.toml`, in a checked-in `LICENSES.md`, and in a script that reads the JSON report, and how to stay on 0.4.2 until that is done.

### Breaking changes

#### Install requirements

- Python 3.11 or newer is required (was 3.10). Python 3.10 reached end of life in October 2026.
- `httpx` 0.28 or newer is required (was 0.27). The guarantee that credentials in `~/.netrc` are never read holds from that version on.

#### Projects without a lockfile

- **A missing lockfile fails strict mode.** When a manifest's dependencies are resolved from the registry because no lockfile covers them, that manifest is an [analysis gap](https://licenseal.shcherbak.ai/concepts/check-failures/#analysis-gaps): it counts in `summary.gaps`, and `check` exits 1 under `--strict`, the default.
    - Commit a lockfile, or pass the new `--no-require-lockfile` to accept the estimate; the manifest is then listed with severity `estimate` and does not fail the check.
    - A direct dependency that an existing lockfile does not cover counts the same way; see [Package names and versions](#package-names-and-versions) for what covering means.
    - Not affected: `pom.xml`, `packages.config`, and an erlang.mk `Makefile`, which have no lockfile format licenseal reads; Go; and `--no-transitive` scans, which read no lockfile.
- **Estimated versions are marked.** A version licenseal chose from a registry (for a declared range, for no constraint, or for a transitive found by walking the registry) is shown as `~1.2.3` in the table and Markdown reports, with a legend line, and has `"version"` in the JSON `estimated` array.
- **A declared range resolves to a version inside it** for Rust, Ruby, Hex, PHP, and .NET; the registry's latest release used to be taken whatever the range said. Rust, Ruby, Hex, and PHP take the highest matching release. NuGet takes the lowest, as NuGet itself does, and the highest for a floating version (`1.*`). A constraint that cannot be read, a range no published version satisfies, a Composer branch constraint (`dev-main`), and a Composer exact version that Packagist does not list resolve to UNKNOWN with no version; they used to take the latest release or the first entry. A bare version in a `Gemfile`, `mix.exs`, `rebar.config`, or `composer.json` is an exact pin.
- **npm and Cargo ranges hold every bound.** A range with a prerelease bound used to lose its other bounds: `>=2.0.0-rc.1 <2.0.0` resolved to `2.0.0`, and `<2.0.0` could select a prerelease of `2.0.0`. Both now resolve as npm and Cargo read them, which also decides whether a lockfile covers such a range. A Cargo requirement `=1.2` or `=1` is the range Cargo reads it as, marked as an estimate; crates.io used to be asked for the literal version `1.2`. A malformed npm hyphen range is UNKNOWN; it used to end the scan with a traceback.
- **An exact pin resolves under the spelling the registry lists.** A RubyGems or NuGet pin written with other segments than the published version (`1.2` for `1.2.0`, or `1.2.0.0`) names that release. Such a row was UNKNOWN or lacked its dependencies. It is reported under the published spelling, and NuGet versions are requested and reported in NuGet's normalized form, so a review entry keyed on another spelling must be keyed again.
- **A dependency list the registry did not return is a gap.** When a package's own dependencies cannot be read (a failed request, a malformed response, an unreadable `.nuspec`), the manifest that leads to the package is an analysis gap. Such a package used to look like one with no dependencies. `--no-require-lockfile` does not waive this gap.
- **Gradle without a `gradle.lockfile`.** A coordinate declared with no version is reported at the artifact's latest release, marked as an estimate, and its dependencies are scanned. A dynamic version (`1.+`, `latest.release`) is UNKNOWN with no version; its literal text used to be sent to the registries.

#### Package names and versions

- **Names are compared the way each registry compares them.** In Go, Java, npm, and Ruby, two names that differ only in case are two packages: each is reported with its own license; one used to stand for both. A `licenseal.review.toml` entry for those ecosystems must spell `package` exactly as the report does; an entry in another case stops matching, which is an error. .NET, PHP, Rust, Hex, and R names are compared without regard to case and Python names by PyPI's normalisation rule, as before.
- **Names and versions are percent-encoded in every registry URL.** A dependency name or version containing `/../`, `?`, `#`, or `%xx` could make a lookup return another package's metadata, and the row passed with that package's license. One that would still address another resource is not sent: the dependency is UNKNOWN under its declared name. The URL of a well-formed name is unchanged.
- **Every declared version is scanned.** When manifests in one tree declare a package with different version constraints, each one is resolved, walked, and reported under its own manifest. Only the first used to be scanned, so the other version and everything below it were missing.
- **A lockfile covers a dependency only at a version its manifest admits.** A lockfile used to cover a declared dependency whenever it held a package of that name. A manifest that is ahead of its lockfile, or that pins another version than a lockfile elsewhere in the tree, is now resolved from the registry for that dependency and counts as a manifest without a lockfile, an analysis gap under the default `--require-lockfile`. A locked prerelease is accepted for any range, since whether a range admits one depends on settings licenseal does not read.
- **A locked row is a direct dependency only at a declared version.** Another locked version of a directly declared package, such as a nested copy in an npm lockfile or a second major in `Cargo.lock`, is a transitive: in JSON its `depth` is 1 and its `source` is empty. A requirement that did not resolve is reported even when a row of the same name resolved at a version that does not satisfy it.
- **.NET reports every distinct version.** A package pinned at different versions in two `paket.lock` groups is one row per version; the first entry used to win. The `.nuspec` walk reports another version of a directly referenced package as its own row. The production rows of a `--dev` scan now equal the rows of a `--no-dev` scan.
- **Hex.** A review entry for a dependency that `mix.exs` renames is keyed on its hex.pm package name, not on the local name; an entry written under the local name must be scaffolded again.

#### The project's own license

- **Only manifests in the scanned directory decide it.** The project license, which every dependency is judged against, is read from the manifests in the scanned directory itself and never from a nested package. With none declaring one the project is checked as `Proprietary`, as before. A monorepo whose license came from a sub-package gets different verdicts; scan the sub-package with `--path` to use its license.
- **An unrecognised declared value is judged as `Proprietary`**, with a warning that names the file and the value. It used to make every dependency UNKNOWN.
- **An unrecognised arm of a dual license is a `Proprietary` arm.** Project `AGPL-3.0-only OR Commercial` used to drop the unrecognised arm, so copyleft dependencies passed. They are violations now, as under `AGPL-3.0-only OR Proprietary`.
- **A `Directory.Build.props` in the scanned directory can declare it.** Its `PackageLicenseExpression`, or `PackageLicenseUrl`, is read after the project files in that directory. A .NET solution that declares its license only there was checked as `Proprietary`.
- `check`, and `init-review-file` when it scans, print the file the project license came from, and warn when manifests in the scanned directory declare different licenses. JSON has a new top-level `project_license_source`, and the table and Markdown reports show the file beside the project license, or say that `Proprietary` is assumed and why, so the header of a checked-in `LICENSES.md` changes once.

#### Dependencies that do not come from a registry

- **One rule for every ecosystem.** An off-registry dependency (one installed from a git repository, a direct URL, or a local path) is reported as one UNKNOWN row that carries its `origin`, and no registry is asked about it. Before, such a dependency was dropped, reported UNKNOWN with no way to review it, or looked up on the public registry under the same name, depending on the ecosystem and the file; the lookup could report a private fork with the public package's license. The forms recognised in each ecosystem are listed on each [ecosystem page](https://licenseal.shcherbak.ai/ecosystems/). A name that one manifest takes from such a source and another from the registry, or that two manifests take from two different repositories, is one row per source.
- **A local path is the project's own code only when the scan reads it.** A path dependency on a directory the scan walks gets no row; that directory's own manifest is scanned. Any other path is a row: one outside the scanned directory, an archive (a wheel, an npm tarball, a JAR), a directory under a skipped name such as `vendor/`, a nested repository, an `--exclude-dirs` directory, and a path that does not exist.
- **Alternate registries are unchanged.** A package from a private index or mirror (a Poetry `source`, a uv index, a `Gemfile` `source` block, a Cargo alternate registry) is still resolved from the public registry by name. Crates that `Cargo.lock` records from an alternate registry are now reported; they were dropped.
- **An off-registry dependency that no lockfile records is a gap.** Nothing is fetched for a git, URL, or path dependency, so only a lockfile lists what it requires. A manifest that declares one with no lockfile entry for it is an analysis gap, which `--no-require-lockfile` accepts like any other. A Mix `path:` dependency and a .NET project reference are exempt when the project's `mix.lock` or NuGet lockfile is present.
- `GIST` sections of `paket.lock` are no longer read as NuGet packages.

#### The review file

- **Off-registry dependencies are reviewed by source.** A `licenseal.review.toml` entry for an off-registry dependency carries a `source` key holding the row's `origin`, and `version` is optional beside it. Only an entry with `source` matches such a row, and an entry with `source` never matches a registry package. `init-review-file` writes the `source` line. A review keyed on a branch or a tag keeps applying when the branch moves; a commit pin or a lockfile gives a key that does not.
- **`init-review-file` scans as `check` does.** Without `--from-report` it used to resolve direct dependencies only and to ignore lockfiles, so it missed flagged transitives and could write a version that `check` does not report; the next `check` then failed with "did not match any resolved package versions". It now reads lockfiles and the transitive graph with `check`'s defaults, and takes correspondingly longer.
- A review entry whose license has unpaired parentheses is rejected. It used to be accepted as an override that could not be classified.
- **A review entry's license must name a license.** An entry whose `license` holds something that is no license, such as the typo `MTI`, is rejected with an error that names the entry and the operand. Accepted: an SPDX identifier, current or deprecated; a source-available license licenseal recognises (`BUSL-`, `FSL-`, `PolyForm-`, …); `Proprietary`; a `LicenseRef-` reference. An exception after `WITH` is not checked against a list. Such an entry used to be accepted, and the dependency passed strict mode as reviewed.
- A review entry whose `license` is a comma- or slash-separated list is rejected; write the expression with `OR` or `AND`. It used to be read as a choice.

#### Dependencies that were missed are now reported

New rows can carry new findings.

- **Lockfiles without a matching manifest.** A lockfile is read wherever it is found, including when no manifest yields a direct dependency for its ecosystem: a directory that holds only lockfiles, or a Gradle build that declares everything through a version catalog. Such scans were empty and passed. When none of a lockfile's packages is a discovered direct dependency, all of them are reported, as `prod` unless the format records its own dev/prod split. A sample or test-data lockfile outside the auto-skipped directories now adds its packages to the report; exclude its directory with `--exclude-dirs`.
- **Python.** `setup.cfg` is read at any depth, not only in the scanned directory. `-r` / `--requirement` includes in requirements files are followed when they stay inside the scanned directory, and so is a setuptools `file:` directive (`install_requires = file: reqs.in` in `setup.cfg`, `[tool.setuptools.dynamic]` in `pyproject.toml`). A requirement followed by a comment that contains a URL is no longer dropped.
- **npm.** In a Yarn Classic `yarn.lock`, a package reached only through `optionalDependencies` is kept, with everything below it. In `pnpm-lock.yaml`, a package installed under an npm alias is reported under its real name; it used to be dropped.
- **Java.** Dependencies declared inside Maven `<profiles>` are included from every profile; activation conditions are not evaluated. A Gradle coordinate declared without a version (`'group:artifact'`) is reported; such a build file used to produce no dependencies at all. Gradle's `compileOnlyApi`, `shadow`, `releaseApi`, `releaseImplementation`, and `releaseRuntimeOnly` configurations are read as production, and `debugApi`, `debugImplementation`, `debugRuntimeOnly`, `developmentOnly`, `testFixturesApi`, and `testFixturesImplementation` as dev.
- **Maven and Gradle versions.** A version that names one release is resolved whatever it looks like: a release-train name, a version that starts with a letter, the hard requirement `[1.0]`, Gradle's strict `1.0!!`. Such rows were UNKNOWN, and their dependencies were not scanned. `RELEASE`, `LATEST`, and other text that is not a version are no longer sent to deps.dev. A Gradle coordinate written with an artifact type (`group:artifact:1.0@aar`) is reported at its version (previously the type stayed inside the version and the row was UNKNOWN); one with a type and no version was missing from the report.
- **.NET.** `<PackageReference>` items in `Directory.Build.props` / `.targets`, in the files those import, and inside `<Choose>` branches are read. A `paket.lock` package line that ends in options (`- restriction: …`) is read at its pinned version. A reference whose `Condition` names Debug among other configurations (`Debug Or Release`) is production; only a condition that is, as a whole, a Debug / Test comparison is dev. A dependency that a `.nuspec` declares with no usable version is reported as UNKNOWN; it used to be dropped.
- **Go.** `replace ( … )` blocks are applied, and a `replace` with a version on its left side applies to that version only. A `go.mod` requirement that a non-empty `go.sum` has no row for is reported.
- **Rust.** The crates.io crates that `Cargo.lock` reaches only through a `git` or `path` dependency are reported, under that dependency's own row.
- **PHP.** A package whose vendor name starts with `php-`, `ext-`, or `lib-` is no longer filtered out as a platform requirement. Without a `composer.lock`, a version other than the newest now resolves its license and its dependencies: Packagist's minified metadata was read without being expanded, so those versions came back with no license and no children.
- **Ruby.** A gem is dev only when every group it belongs to is `:development` or `:test`. Gems in any other group (`:production`, `:staging`, a custom group such as `:assets`) or in a mixed list were dropped as dev-only.
- **Hex.** `rebar.config` dependencies under a profile other than `test` and `dev` are production dependencies. Only top-level `deps` and `profiles` terms are read, not a `deps` list inside an `overrides` entry. `mix.exs` options are read in every spelling of their key (`only:`, `"only":`, `{:only, …}`), so a dev-only or renamed dependency written that way is no longer read as a plain production one.

#### Dependencies that are no longer reported, or are reported differently

- **Rust.** Without a `Cargo.lock`, the registry walk no longer follows optional (feature-gated) dependencies, which it used to expand for every crate it visited. A crate enabled only through a feature is not reported in that mode.
- **Ruby.** A development or test group written as a string (`group "test"`) or as a word list (`groups: %i[development test]`) is recognised, so its gems are dev and leave the default scan.
- **.NET.** With `packages.lock.json` or `project.assets.json`, group and `direct_ancestors` follow the lockfile's dependency edges: a package reached only through a `PrivateAssets="all"` reference is dev, and a `PrivateAssets="all"` reference that a production package depends on is production. In `paket.lock`, the dependency-constraint lines under a package are no longer reported as packages. A `<PackageReference>` inside an `<ItemGroup>` whose `Condition` is, as a whole, a Debug / Test comparison is dev, like one that carries the condition itself.
- **Python.** A local wheel, archive, or directory path in a requirements file is no longer read as a package named after its first path segment and looked up on PyPI.
- **Go.** With a `go.sum`, a row at a version other than the one `go.mod` requires is a transitive, not a direct dependency. `replace` directives in a dependency's own `go.mod` are no longer applied; Go honours them only in the main module. `replace` directives in a `go.work` in the scanned directory are applied to the modules it lists with `use`, and override those modules' own; they used to be ignored, so a module that `go.work` redirects to a local path was looked up on deps.dev and the Go module proxy. When `go.sum` lists several versions of a required module, `direct_ancestors` and the `prod` / `dev` group follow the required version's `go.mod`; they could follow another version's.
- **R.** A `DESCRIPTION` requirement written `(== x)` is reported at `x`, with its license marked as an estimate when CRAN's index lists another version. The default scan used to report the indexed version.
- **The project's own packages.** A project of the scanned tree that another manifest names in a different case has no row and is no longer looked up on the public registry: a .NET package reference to an in-tree project, and a Cargo dependency on a workspace crate. It used to be a row with the license of whatever registry package has that name (for .NET, in a `--no-transitive` scan).
- **Production wins.** A dependency that is declared as dev and is also pulled in by a production dependency is `prod` everywhere: in the registry walk, when several lockfiles are merged, for Go `tool` modules, in the Maven and NuGet walks, and in `paket.lock`. `--dev` adds rows and never turns a `prod` row into `dev`.

#### Stricter license reading

- **PyPI wheel metadata.** A folded `License-Expression` header is read whole; `MIT` continued by `AND GPL-3.0-only` on the next line used to resolve to MIT. A license text pasted into the legacy `License` field is UNKNOWN; its first line used to be taken as the license. For a pinned release whose JSON carries no license, that release's own wheel metadata is read before the license of the project's latest release is borrowed. A wheel-metadata lookup that fails borrows nothing: the release is UNKNOWN unless deps.dev has that version.
- **License URLs.** A license URL is matched on its parsed host and path. A lookalike domain, a canonical path on another site, and prose that mentions a license host no longer resolve to that license.
- **Use-restricted licenses.** `BSD-3-Clause-No-Military-License`, `BSD-3-Clause-No-Nuclear-License`, `BSD-3-Clause-No-Nuclear-License-2014`, `BSD-Protection`, and `Unicode-TOU` are UNKNOWN for a dependency; they were classified as permissive. As the project's own license they are not recognised, and the project is checked as `Proprietary`.
- **Compound expressions.**
    - License entries joined with `AND` keep their grouping: `Apache-2.0 OR GPL-2.0-only` joined with `AGPL-3.0-only` was read as `Apache-2.0 OR (GPL-2.0-only AND AGPL-3.0-only)` and came back compatible.
    - Lowercase `and` / `or` are read with SPDX precedence.
    - A custom `LicenseRef-*` is mapped per operand, so `LicenseRef-custom AND GPL-3.0-only` is a violation under a permissive project; the reference used to swallow the rest of the expression.
    - Each `OR` choice is judged as a whole: under `GPL-2.0-only`, `Apache-2.0 OR AGPL-1.0-only` is a warning; one choice used to supply the risk class and the other the clean conflict check.
    - Redundant parentheses around the project's license no longer change the result.
    - An `OR` gets exactly the verdict of the choice the project can take: `Apache-2.0 OR EPL-2.0` in a `GPL-2.0-only` project is the EPL-2.0 warning; it used to be a violation.
- **Deprecated GNU license IDs.** `GPL-2.0`, `GPL-3.0+`, `LGPL-3.0`, and the other deprecated GNU spellings are read as their current IDs wherever they appear: inside an expression, before a `WITH` exception, from a license URL, from a NuGet `<licenseUrl>`, and in the project's license. The version-conflict rules for GPL-family projects now apply to them. Reported license strings change accordingly (`GPL-2.0` → `GPL-2.0-only`, `GPL-3.0+` → `GPL-3.0-or-later`) in `license`, `detected_license`, `effective_license`, and `project_license`. A deprecated compound ID (`GPL-3.0-with-GCC-exception` and the six like it) is judged as its `WITH` spelling, so the version-conflict rules apply to it too; it is shown as declared.
- **Malformed license strings.** A license string with a dangling operator or unpaired parentheses (`MIT OR GPL-3.0-only AND`, `(MIT OR Apache-2.0`) is never compatible: it is a violation when a license it names is one, and UNKNOWN otherwise. Its well-formed part used to be accepted. A license string longer than 1,000 characters is UNKNOWN. A review entry with any of these is rejected. A violating license joined by `AND` to text that is no license (`AGPL-3.0-only AND Some Custom Terms`) is a violation, and so is one in a string of IDs with no operator between them (`MIT GPL-3.0-only`).
- **`WITH` exceptions.** Whatever followed `WITH` used to be ignored unless it was a Classpath exception, and any `WITH` suffix switched the pair-level conflict rules off. Now only exceptions licenseal recognises change how a license is judged: the two Classpath exceptions relax a GPL license to weak copyleft, fourteen permission-only SPDX exceptions are judged as the bare license, and `Apache-2.0 WITH LLVM-exception` is compatible in a `GPL-2.0-only` project. A license with any other exception is a violation when the bare license is one and UNKNOWN otherwise: `Apache-2.0 WITH Commons-Clause` no longer passes.
- **License lists with no stated meaning.** A RubyGems or Hex `licenses` array with several entries, and a comma- or slash-separated list inside one license string, were read as alternatives, so the most permissive entry decided. Such a list is now judged both as alternatives and with every entry applying: when the verdicts differ, the dependency is UNKNOWN until the reading is recorded in `licenseal.review.toml`. A list whose source defines it keeps that meaning (a Composer array and a Cargo `/` are alternatives; a deps.dev array is a conjunction), and the pair `Ruby` with `BSD-2-Clause` is read as alternatives. `license_raw` shows such an array comma-separated; it used to be joined with `OR`.
- **PyPI classifiers.** When PyPI metadata has no usable `license` field, every license classifier is read (previously only the first); several distinct ones follow the list rule above.
- **A declared proprietary license is kept.** A license field or name that says `Proprietary`, `Commercial License`, `Closed source`, or `Internal use only` is reported as `Proprietary`. A permissive PyPI classifier, a Maven `<url>`, or a NuGet `<licenseUrl>` no longer replaces it.
- **deps.dev answers.** `GPL-3.0-only AND LGPL-3.0-only` used to be collapsed to `LGPL-3.0-only`, and the CDDL / GPL-with-Classpath conjunction rewritten to `OR`, in every license string. Both rewrites now apply only to a multi-entry license array from deps.dev; a declared or reviewed expression keeps its operators. A deps.dev array that mixes a license with `non-standard` is no longer reported as that license: the dependency is resolved from its own registry, and a Go module, which has no other source, is UNKNOWN.
- **CRAN.** A license written `<license> + file LICENSE`, on a license other than MIT or BSD, is reported as `<license> AND UNKNOWN`: the file adds terms licenseal does not read.
- **A license taken from another release is marked.** Three registries can only answer with metadata for a release other than the one reported: CRAN's index describes the current version of a package, hex.pm serves the license of the release published last, and a PyPI release that declares no license takes the latest release's. Such a license has `~` before it in the table and Markdown reports and `"license"` in the JSON `estimated` array. The mark does not fail a scan.
- **A pinned PyPI release is never swapped for the latest one.** A pinned release that PyPI does not have (a build from another index, a `+local` version) is reported at its pinned version with its license marked as above; it used to be reported as the project's latest release, so a review entry keyed on that version must be keyed again. When the lookup of a pinned release fails for another reason (a server error, a timeout), the dependency is UNKNOWN at its pinned version unless deps.dev has that version.

#### Files that cannot be analyzed fail strict mode

Each of these is now an analysis gap on the file, reported on stderr and in the report. A manifest without a lockfile, and a dependency list the registry did not return, are analysis gaps too; see [Projects without a lockfile](#projects-without-a-lockfile).

- A TOML manifest or lockfile that is not valid UTF-8. It used to be read through the latin-1 fallback, which TOML does not allow. A file with a byte-order mark is read as before.
- A `go.mod` whose `go` directive is below 1.17, or missing, with a requirement that has no `go.sum` row: the modules that requirement depends on are not in the report. From Go 1.17 on, a `go.mod` lists every module the build needs and is not affected.
- A `composer.json` that declares a version-control, `artifact`, or unread `path` repository and has no `composer.lock`: the packages such a repository provides cannot be told from registry packages and may have been resolved from Packagist.
- A `setup.py` that is not valid Python 3, which was treated as declaring nothing. A malformed `setup.cfg` in a subdirectory is a gap as well, now that those files are read.
- A manifest or lockfile value of a type its format does not allow (`"dependencies": []` in `package.json`). It used to be skipped silently or to end the scan with a traceback.
- A lockfile the parser cannot use: a `pnpm-lock.yaml` with `lockfileVersion` below 6, a lockfile none of whose entries can be read, and a line-oriented lockfile with merge-conflict markers. The direct dependencies are then resolved through the registry, as before, but no longer silently.
- A requirements `-r` include, or a setuptools `file:` directive, that is a URL, is not a relative path, is not a file, or leaves the scanned directory.
- A manifest or lockfile read as text that holds NUL characters: a binary file, or UTF-16 without a byte-order mark. It used to be read as an empty file.
- An MSBuild `<Import>` in a `Directory.Build` file, or a `go.work` `use` directory, that is not a relative path. Such a path is no longer opened at all; on Windows a UNC value could reach a network share.

#### Report output

- **Markdown and table.** Every dependency is one row, so the table has as many rows as JSON's `summary.total`; transitives used to repeat under each direct row that shared a name. When a scan has analysis gaps, the summary line carries the gap count and an **Analysis gaps** section lists each file with its reason. Strings from registries and scanned files are escaped: control characters appear as `\xNN` (line breaks and tabs as a space), and Markdown syntax in a package name, license, or note is backslash-escaped. A checked-in `LICENSES.md` changes where any of this applies.
- **Table.** Off a terminal and in an `-o` file, the table is written at its full width, one line per dependency, with no column dropped and no cell cut short; lines can be longer than 80 columns. In a CI log the Status column used to be cropped.
- **JSON.** New fields: `estimated`, `origin`, and `registry_name` on every dependency, and a top-level `project_license_source`. The `dependencies` array has one row per ecosystem, name, resolved version, and origin, in every scan mode. `diagnostics[].severity` can be `"estimate"`. `package_url` percent-encodes the name and version (the URL of a well-formed name is unchanged) and is empty for an off-registry dependency. `source` names the declaring manifest for a direct dependency read from a Ruby, Hex, or R lockfile; it used to be empty.

### Added

- A documentation site, at <https://licenseal.shcherbak.ai/>, built from the Markdown pages under `docs/`. It replaces `USAGE.md` and `JSON_OUTPUT.md`, which now only say where each of their sections went, and holds the detail of the security model, which `SECURITY.md` summarises. Its pages are listed for language models and coding agents at <https://licenseal.shcherbak.ai/llms.txt>, each with a Markdown copy.
- hex.pm's limit of 100 unauthenticated requests per minute is waited out: a project with more than 100 Hex packages pauses until the registry's reported reset time and then continues; every package past the limit used to resolve to UNKNOWN. Each pause is announced on stderr with its length. The waiting is bounded, and lookups abandoned because the limit never lifted are counted in a closing warning.
- `check --no-require-lockfile` accepts dependencies resolved without a lockfile as estimates; see [Projects without a lockfile](#projects-without-a-lockfile).
- `check` reports dependencies from an off-registry source on their own stderr line. The `could not be resolved from registries` warning counts failed lookups only.
- TOML manifests and lockfiles written as UTF-16, UTF-32, or UTF-8 with a byte-order mark are read.
- A lockfile in a format version newer than licenseal was written for is read on a best-effort basis and reported with a warning that does not fail strict mode. Yarn Berry lockfiles up to metadata version 10 are read without one.
- Python 3.15 is supported, and the test matrix runs on it. PyYAML publishes no wheel for 3.15 yet, so installing licenseal there builds PyYAML from source. That needs no compiler, but fails where source builds are switched off (`pip --only-binary :all:`, `uv --no-build`).

### Fixed

- Inputs that ended the scan with a traceback and no report (a manifest in a broken encoding, a registry response of an unexpected shape, a name that cannot be put in a URL, and similar) now produce an analysis gap or an UNKNOWN row, and the scan continues. A `setup.cfg` license that holds a stray `%` (`license = 100% free`) is read as declaring no license.
- A `licenseal.review.toml`, a `--from-report` file, or an installed skill file that is not UTF-8 or cannot be parsed ends the command with an error that names the file.
- `init-review-file` writes every scaffold field so that it parses back unchanged. A multi-line license string from a registry used to be written partly as live TOML, which could leave a scaffold that did not parse, or plant a pre-filled review entry for another dependency. A dependency whose name, version, or source a TOML file cannot hold (a lone surrogate) gets no entry and is named in a note; it used to make the whole file unloadable.
- The table report no longer fails when a dependency name contains `[`, and terminal escape sequences in registry strings no longer reach the terminal, in the reports or in the messages on stderr. Bidirectional control characters and line separators are shown escaped as well, and Markdown escapes `*`.
- The table report prints a reason as written. On a terminal, the number inside a license ID (`GPL-3.0-only`), a quoted value, or a path in a details, analysis-gap, or estimate line used to be highlighted, in colours that mean a verdict elsewhere in the report.
- A range resolves to the same row with and without `--no-transitive` for PyPI, npm, and RubyGems. The two modes could report different versions or licenses when a version's own registry endpoint answered 404.
- With stdout redirected under a legacy code page such as cp1252, the table and Markdown formats print ASCII replacements for the glyphs the encoding lacks instead of failing with no output.
- `check` printed "No dependencies to resolve." before the lockfiles were read. It now says so only when the scan found nothing.
- `--no-transitive` reports a `pom.xml` dependency at the version its parent chain supplies (`<dependencyManagement>`, an imported BOM, a `${property}`), as the default scan does. Those rows were UNKNOWN with no version.
- A Go module version that contains an uppercase letter is requested from the module proxy at the correct URL.
- The hint printed when a request to a host is blocked links to the section of `SECURITY.md` that lists the hosts. Its link pointed at a heading that did not exist.
- The `--help` screens show each command's summary whole, show the default of `--path` and `--format`, and say which options a command rejects together (`--max-depth` with `--no-transitive`; `--dev` / `--no-dev`, `--max-workers`, and `--exclude-dirs` with `--from-report`). Help text only: no option, default, or exit code changed.

## [0.4.2] - 2026-09-26

Documentation and package metadata only; CLI behavior is unchanged.

### Changed

- Refreshed the README with a workflow header, an illustrative CLI report, and a transitive-dependency diagram. Repository documentation and image links now use relative paths for local and branch previews.
- The PyPI description now comes from a concise, standalone `PYPI.md` with absolute documentation links. Builds use it directly without rewriting README URLs.

## [0.4.1] - 2026-09-25

### Fixed

- `check --output` no longer fails without saying why. The report goes to the file, so CI logs and pre-commit hooks used to show only the exit code; a failing check now also prints to stderr the summary line, each unreviewed finding that failed the check (violations, plus warnings and unknowns under `--strict`), the number of manifests that couldn't be analyzed, and the report's path. Exit codes, the written report, and checks that pass or run without `--output` (which print the full report) are unchanged.

## [0.4.0] - 2026-09-25

### Changed

- The Markdown report no longer includes the scan's run time (`**Completed in:**`), so a checked-in `LICENSES.md` only changes when the scan results do. The table output still shows the run time, and the JSON report keeps `elapsed_seconds`.

### Fixed

- `uv.lock` scans now include packages installed through extras (`django[argon2]` → `argon2-cffi` and everything below it). uv records those edges in `[package.optional-dependencies]`, which the parser didn't read, so every package reachable only through a requested extra was dropped as an orphan — silently, with no analysis gap. Extras requested by the project (in its dependencies, its own extras, or its dependency groups) or by other packages, including extras nested inside extras, are followed; extras nobody requests stay out. This also works for non-package projects (e.g. `tool.uv.package = false`, or a root without a build system), whose lockfile entry is `source = { virtual = "<path>" }`: the parser only recognized `virtual = true` as the project, so the extras requested in such a project's own extras and dependency groups would have been missed.
- Files written by `check --output`, `init-review-file`, and `install-skill` now use LF line endings on every platform. On Windows they were written with CRLF, so a checked-in report, review file, or installed skill changed line endings depending on the platform that generated it.

## [0.3.0] - 2026-06-10

### Added

- End-of-scan phase timing summary on stderr (`Phase timings: discovery …s, transitive walk …s, batch pre-pass …s, license resolution …s`) — the companion to the per-host traffic summary: the host counts say where the requests went, the phase line says where the wall-clock went. Together they make a slow scan diagnosable at a glance (a long `transitive walk` means a no-lockfile registry walk; a long `license resolution` alongside a large `crates.io` request share means the policy-mandated 1 req/s fallback tail).

### Changed

- The deps.dev batch pre-pass now fans every ecosystem's `versionbatch` chunks through one shared threadpool instead of running up to seven sequential per-ecosystem rounds. Polyglot scans overlap their batch POSTs while the combined in-flight POST count keeps the same ceiling a single-ecosystem scan has, so the endpoint sees no more concurrent load than before. On polyglot stress repos the batch phase median dropped ~40% (npm + Python: 2.2s → 1.3s; Rust + npm + Python: 1.5s → 0.9s). Scan output is unchanged — verified per-dependency on one repo per supported ecosystem (all ten), each in both `--no-dev` and `--dev` modes.

## [0.2.1] - 2026-06-10

### Added

- End-of-scan registry traffic summary on stderr (`Per-package registry requests: N (host: n, …)`), so a slow scan explains itself — a large `crates.io` share means the policy-mandated 1 req/s fallback tail dominated; a large PyPI/npm share means a no-lockfile transitive walk.

### Fixed

- Cargo `[workspace.dependencies]` is now treated as the version catalog it is: an entry becomes a dependency only when a workspace member references it with `dep = { workspace = true }` (group attribution from the referencing table, version stitched from the catalog — the same model as .NET Central Package Management). Previously every catalog entry was emitted as a direct prod dependency, so entries no member referenced — absent from `Cargo.lock` by definition — sent the transitive resolver on a crates.io registry walk of dependency trees the project never builds. On a large real-world Rust workspace this fabricated 789 phantom packages (36% of the Rust rows), three spurious GPL violations, and a 47-minute scan that now completes in ~20 seconds. Member-side `workspace = true` references also now carry their declaring table's dev/prod group instead of being dropped.

## [0.2.0] - 2026-06-10

### Added

- Pair-level compatibility overrides for license pairs the coarse risk matrix cannot express. GPL-family version conflicts (a GPLv3-family dependency — `GPL-3.0-*`, `LGPL-3.0-*`, `AGPL-3.0-*` — in a `GPL-2.0-only` project, or a `GPL-2.0-only` dependency in a `GPL-3.0-*` / `AGPL-3.0-*` project), `Apache-2.0` in a `GPL-2.0-only` project, and FSF-documented GPL-incompatible weak copyleft (`EPL-1.0`, `CDDL-*`, `MPL-1.1`) in any GPL-family project now report violations instead of false-clean `compatible` verdicts. `EPL-2.0` in a GPL-family project reports a warning, because its GPL compatibility depends on a secondary-license designation that package metadata cannot reveal. `-or-later` forms are exempt where the upgrade clause resolves the conflict, and an `OR` expression escapes when a conflict-free arm is electable. The overrides only ever strengthen the matrix verdict, and they apply to every arm of a multi-licensed project.

### Changed

- `GPL-2.0-with-classpath-exception` and `GPL-* WITH Classpath-exception-*` now classify as weak copyleft instead of strong copyleft — the Classpath exception permits linking independent modules regardless of their license. OpenJDK-derived and `javax.*` / `jakarta.*` artifacts in permissive projects now report warnings instead of false violations (which failed CI even under `--no-strict`).
- A dual-licensed project (top-level `OR`, e.g. `AGPL-3.0-only OR Proprietary`) is now checked against the strictest of its arms: dependencies must be compatible with every license the project distributes under, so the commercial arm of an open-core project flags copyleft dependencies instead of silently passing them.

### Fixed

- The aopalliance license URL now resolves to the permissive `LicenseRef-Public-Domain` sentinel instead of a bare `Public-Domain` string that no risk rule recognized, which routed a known public-domain artifact to manual review. The hyphenated `public-domain` publisher spelling normalizes the same way.

[1.1.0]: https://github.com/shcherbak-ai/licenseal/compare/v1.0.4...v1.1.0
[1.0.4]: https://github.com/shcherbak-ai/licenseal/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/shcherbak-ai/licenseal/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/shcherbak-ai/licenseal/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/shcherbak-ai/licenseal/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/shcherbak-ai/licenseal/compare/v0.4.2...v1.0.0
[0.4.2]: https://github.com/shcherbak-ai/licenseal/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/shcherbak-ai/licenseal/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/shcherbak-ai/licenseal/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/shcherbak-ai/licenseal/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/shcherbak-ai/licenseal/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/shcherbak-ai/licenseal/compare/v0.1.2...v0.2.0

<!-- The documentation site includes this file, and nests a list item only at four spaces. -->
<!-- markdownlint-configure-file { "ul-indent": { "indent": 4 } } -->
