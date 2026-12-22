<!-- markdownlint-disable MD033 -->
<p align="center">
  <img src="docs/assets/licenseal-wordmark.svg" alt="licenseal" width="416">
</p>

<h1 align="center">Catch incompatible dependency licenses <br>before they block a release</h1>

<p align="center">
  A&nbsp;verdict,&nbsp;not&nbsp;a&nbsp;list · Transitive&nbsp;across&nbsp;10&nbsp;ecosystems · No&nbsp;dependency&nbsp;installs
</p>

<p align="center">
  <a href="https://pypi.org/project/licenseal/"><img src="https://img.shields.io/pypi/v/licenseal?style=flat-square&labelColor=18181b&color=a78bfa" alt="PyPI version"></a>
  <a href="https://pypi.org/project/licenseal/"><img src="https://img.shields.io/pypi/pyversions/licenseal?style=flat-square&labelColor=18181b&color=a78bfa" alt="Python versions"></a>
  <a href="https://pepy.tech/projects/licenseal"><img src="https://img.shields.io/pepy/dt/licenseal?style=flat-square&labelColor=18181b&color=a78bfa&label=downloads" alt="Total downloads"></a>
  <a href="https://github.com/shcherbak-ai/licenseal/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/shcherbak-ai/licenseal/ci.yml?branch=main&style=flat-square&labelColor=18181b&label=CI" alt="CI"></a>
  <a href="https://github.com/shcherbak-ai/licenseal/actions/workflows/ci.yml"><img src="https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/SergiiShcherbak/17230af3dfe294ebd8a8fd9c4cd775a8/raw/licenseal-coverage.json&style=flat-square&labelColor=18181b&color=a78bfa" alt="Coverage"></a>
</p>

<p align="center">
  <a href="https://www.producthunt.com/products/licenseal?embed=true&utm_source=badge-featured&utm_medium=badge&utm_campaign=badge-licenseal"><img src="https://api.producthunt.com/widgets/embed-image/v1/featured.svg?post_id=1295295&theme=dark&t=1793188385475" alt="licenseal on Product Hunt" width="200" height="43"></a>
</p>

<p align="center">
  <a href="https://licenseal.shcherbak.ai/get-started/quick-start/"><strong>Quick start</strong></a> ·
  <a href="https://licenseal.shcherbak.ai/guides/ci/"><strong>CI integration</strong></a> ·
  <a href="https://licenseal.shcherbak.ai/guides/claude-code-skill/"><strong>Claude Code skill</strong></a> ·
  <a href="https://licenseal.shcherbak.ai/concepts/verdicts/"><strong>How it decides</strong></a> ·
  <a href="https://licenseal.shcherbak.ai/security/"><strong>Security model</strong></a> ·
  <a href="https://licenseal.shcherbak.ai/"><strong>Documentation</strong></a>
</p>

<p align="center">
  <img src="docs/assets/licenseal-report.svg" alt="licenseal report for an illustrative MIT project: client, transport and parser are compatible; certs, brought in through client under GPL-3.0-only, is a violation. Summary: 1 violation, 3 ok." width="832"><br>
  <sup>Illustrative packages. The report is licenseal's own output.</sup>
</p>
<!-- markdownlint-enable MD033 -->

**licenseal is a fast license compatibility checker for dependency trees across language ecosystems.** It reads manifests, lockfiles, and public registry metadata and tells you whether your dependency licenses are compatible with the license you ship under, fast enough to run in CI. It does not install dependencies, run package-manager commands, execute build scripts, or download package archives.

```bash
uvx licenseal check
```

> **Not legal advice.** licenseal automates dependency-license discovery and compatibility classification. It is a CI/audit aid, not a substitute for legal review.

<!-- markdownlint-disable MD033 -->
<p align="center"><img src="assets/licenseal-separator.svg" alt="" width="446" height="22"></p>
<!-- markdownlint-enable MD033 -->

## Why it matters

License non-compliance is a quiet delivery risk: it usually does not break the build, but it can block a shipment, customer approval, funding round, or acquisition when discovered late.

<!-- markdownlint-disable MD033 -->
<table>
  <tr>
    <td width="33%" valign="top"><strong>Enterprise adoption</strong><br>Security and procurement teams ask for a license report before approval.</td>
    <td width="33%" valign="top"><strong>Due diligence</strong><br>Investors and acquirers flag copyleft, source-available, or unknown licenses late.</td>
    <td width="33%" valign="top"><strong>Release timing</strong><br>A problematic dependency forces a swap or redesign when you are trying to ship.</td>
  </tr>
  <tr>
    <td valign="top"><strong>Hidden transitives</strong><br>The risky license is several levels down, pulled in by a package that looked harmless.</td>
    <td valign="top"><strong>Product obligations</strong><br>GPL, AGPL, SSPL, BUSL, and similar terms may not fit how you distribute or host.</td>
    <td valign="top"><strong>Audit trail</strong><br>Review decisions must be explicit and checked in, not buried in a spreadsheet.</td>
  </tr>
</table>
<!-- markdownlint-enable MD033 -->

> [!NOTE]
> In a benchmark of 50 widely used open-source repositories across ten ecosystems, licenseal flagged 485 license-compatibility issues at default settings — 405 warnings and 80 outright violations, spanning 9 of the 10 ecosystems — each a dependency whose license needed compatibility review against the project's own declared license. Inventory-only license tools surface none of these.

<!-- markdownlint-disable MD033 -->
<details>
<summary>Why this is not hypothetical</summary>

Public engineering policies and case history show why dependency-license checks matter. [Google](https://opensource.google/documentation/reference/thirdparty/licenses) and [Power](https://tech.powerhrg.com/oss-guide/docs/using/agpl.html) publish restrictive guidance for licenses such as AGPL and SSPL, while [Salesforce](https://engineering.salesforce.com/building-a-secured-data-intelligence-platform-ba85411a0c1b/) and [Uber](https://www.uber.com/us/en/blog/oss-ip/) have written about license review in production software governance. GPL enforcement cases such as [*Artifex v. Hancom*](https://artifex.com/blog/artifex-and-hancom-reach-settlement-over-ghostscript-open-source-dispute) and [*Software Freedom Conservancy v. Vizio*](https://sfconservancy.org/copyleft-compliance/vizio.html) also show that dependency-license obligations can become real delivery and legal risk.

</details>
<!-- markdownlint-enable MD033 -->

## How it works

<!-- markdownlint-disable MD033 -->
<p align="center">
  <img src="docs/assets/licenseal-how-it-works.svg" alt="How licenseal works, in four steps. Read: manifests and lockfiles. Resolve: the whole dependency tree. Classify: each license against yours. Report: a verdict CI can gate on. No dependency installs, no builds, no package downloads." width="832">
</p>
<!-- markdownlint-enable MD033 -->

licenseal reads the manifests and lockfiles in your repository, resolves the transitive dependency tree, looks up each package's license in public registry metadata, and compares it with your project's license. You get a CI verdict, a Markdown or JSON report, and checked-in review overrides.

## Supported ecosystems

<p align="center">
  <img src="https://img.shields.io/badge/Python-111113?style=flat-square&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/JavaScript%20%2F%20TypeScript-111113?style=flat-square&logo=javascript&logoColor=white" alt="JavaScript / TypeScript">
  <img src="https://img.shields.io/badge/Rust-111113?style=flat-square&logo=rust&logoColor=white" alt="Rust">
  <img src="https://img.shields.io/badge/Go-111113?style=flat-square&logo=go&logoColor=white" alt="Go">
  <img src="https://img.shields.io/badge/Java%20%2F%20JVM-111113?style=flat-square&logo=openjdk&logoColor=white" alt="Java / JVM">
  <img src="https://img.shields.io/badge/.NET-111113?style=flat-square&logo=dotnet&logoColor=white" alt=".NET">
  <img src="https://img.shields.io/badge/PHP-111113?style=flat-square&logo=php&logoColor=white" alt="PHP">
  <img src="https://img.shields.io/badge/Ruby-111113?style=flat-square&logo=ruby&logoColor=white" alt="Ruby">
  <img src="https://img.shields.io/badge/Elixir%20%2F%20Erlang-111113?style=flat-square&logo=elixir&logoColor=white" alt="Elixir / Erlang">
  <img src="https://img.shields.io/badge/R-111113?style=flat-square&logo=r&logoColor=white" alt="R">
</p>

The manifests, lockfiles, and registries read for each are listed under [Supported ecosystems](https://licenseal.shcherbak.ai/ecosystems/).

<!-- markdownlint-disable MD033 -->
<p align="center"><img src="assets/licenseal-separator.svg" alt="" width="446" height="22"></p>
<!-- markdownlint-enable MD033 -->

## Quick start

```bash
# Run once, without installing licenseal
uvx licenseal check

# Install the CLI
uv tool install licenseal    # or: pipx install licenseal

# Or add it to a Python project
uv add --dev licenseal       # or: pip install licenseal
```

The exit code is non-zero when there are unreviewed violations, warnings, unknown licenses, or analysis gaps (something the scan could not read, such as a manifest without an up-to-date lockfile). Commit the lockfile, or pass `--no-require-lockfile` to accept versions estimated from the registry.

Defaults worth knowing:

- The whole dependency tree is scanned, without dev dependencies. `--no-transitive` scans direct dependencies only; `--dev` adds dev dependencies.
- Violations always fail. Warnings, unknown licenses, and analysis gaps fail too, unless you pass `--no-strict`.
- The project license is read from a manifest in the scanned directory, never from a nested package. If that does not give a recognised license, the project is checked as `Proprietary`: permissive dependencies pass, copyleft ones are flagged ([details](https://licenseal.shcherbak.ai/concepts/project-license/)).

Every flag is in the [CLI reference](https://licenseal.shcherbak.ai/reference/cli/).

> [!NOTE]
> **Upgrading from 0.4.x?** 1.0.0 finds dependencies that 0.4.x missed and reads licenses more strictly, so a check that passed can fail with no change to your project. Follow the [migration guide](https://licenseal.shcherbak.ai/guides/migrate-to-v1/), or point a coding agent at [llms.txt](https://licenseal.shcherbak.ai/llms.txt), the index of the documentation.

## CI integration

```yaml
# .github/workflows/licenseal.yml
name: License compatibility
on: [push, pull_request]
jobs:
  licenseal:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10.4.2
      - run: uvx licenseal check
```

For a PR comment or an audit trail, write a report with `-f markdown -o LICENSES.md` or `-f json -o report.json` ([schema](https://licenseal.shcherbak.ai/reference/json-report/)). The file is written even when findings or analysis gaps fail the check, so CI can publish it. This repository commits its own report as [LICENSES.md](LICENSES.md).

## Reviewing findings

When a dependency is flagged but you have better license information than the scan found, record the reviewed license in a checked-in `licenseal.review.toml`. `licenseal init-review-file` scaffolds an entry for each flagged dependency. A review can only override a flagged dependency, and a reviewed dependency stays in the report with both its detected and its reviewed license. The workflow, the file format, and its rules are in [Review flagged dependencies](https://licenseal.shcherbak.ai/guides/review-findings/).

### Claude Code review skill

CI can tell you which dependency licenses need attention; the bundled [Claude Code](https://claude.com/claude-code) skill helps turn those findings into documented decisions. Install it in the project being audited, then run `/licenseal-review` in Claude Code:

```bash
licenseal install-skill
```

The skill runs `licenseal check`, walks through warnings, violations, unknown licenses, and analysis gaps, and asks how your project is distributed, hosted, modified, or shipped. It fills `licenseal.review.toml` only when there is a concrete reviewable rationale, keeps genuine incompatibilities flagged, and re-runs the check so what is still flagged is explicit.

[![Claude Code licenseal review skill asking whether MPL dependencies were modified before marking them reviewed](docs/assets/claude-skill-question.png)](docs/assets/claude-skill-question.png)

<!-- markdownlint-disable MD033 -->
<p align="center"><img src="assets/licenseal-separator.svg" alt="" width="446" height="22"></p>
<!-- markdownlint-enable MD033 -->

## How licenseal decides

licenseal gives each dependency license a risk level and compares it with your project's license:

| Project \ Dependency | Permissive | Weak Copyleft | Strong Copyleft | Network Copyleft |
| --- | --- | --- | --- | --- |
| **Permissive** | OK | Warning | Violation | Violation |
| **Weak Copyleft** | OK | OK | Violation | Violation |
| **Strong Copyleft** | OK | OK | OK | Warning |
| **Network Copyleft** | OK | OK | OK | OK |

MIT, BSD, and Apache-2.0 are permissive; LGPL, MPL-2.0, and EPL are weak copyleft; GPL is strong copyleft; AGPL is network copyleft. A license that cannot be classified, such as a source-available one, or a package with no license metadata, is Unknown and goes to manual review. A strong or network copyleft dependency of another license family than your project's, such as EUPL in a GPL project, is a Warning where the table says OK. The rules for specific license pairs, for `OR` / `AND` / `WITH` expressions, and for dev dependencies are in [How licenseal decides](https://licenseal.shcherbak.ai/concepts/verdicts/).

## How it compares

Comparison last reviewed: June 2026. Tool capabilities change; check each project before making a buying or compliance decision.

| Capability | **licenseal** | [pip-licenses](https://github.com/raimon49/pip-licenses) | [license-checker](https://github.com/RSeidelsohn/license-checker-rseidelsohn) | [LicenseFinder](https://github.com/pivotal/LicenseFinder) | [fossa-cli](https://github.com/fossas/fossa-cli) |
| --- | :-: | :-: | :-: | :-: | :-: |
| Project-license compatibility verdict | ✓ | - | - | ~ | ~ |
| Transitive discovery, no dependency install or build | ✓ | - | - | - | ~ |
| Fast, seconds-scale CI path | ✓ | ~ | ~ | - | - |
| Agent-assisted flagged-finding review | ✓ | - | - | - | - |
| Manual review override file | ✓ | - | ~ | ✓ | ~ |
| Multiple ecosystems in one tool | ✓ (10) | - | - | ✓ | ✓ |
| Local-only full workflow, no hosted service | ✓ | ✓ | ✓ | ✓ | - |
| Offline operation | - | ✓ | ✓ | ~ | - |
| Standards SBOM export (CycloneDX / SPDX) | - | - | - | - | ✓ |

`✓` supported · `~` partial · `-` not supported

No tool clears every row. The discovery row is about source-tree analysis: manifests, lockfiles, and registry metadata before a successful package-manager install is assumed. Some tools can produce broader inventories after installation or hosted analysis. `~` means the capability exists, but with a different workflow, hosted service, package-manager prerequisite, or policy model. The speed row reflects benchmark runs on public repositories, not a vendor guarantee. Pair licenseal with an SBOM generator, hosted compliance platform, or installed-metadata scanner when those are the artifacts or workflows you need.

## Scope

licenseal is intentionally narrow:

- It is a **license compatibility checker**, not a legal approval workflow, a vulnerability scanner, or an SBOM generator.
- It reads **manifests, lockfiles, and public registry metadata** only. A package pinned to a private registry is looked up on the public one by name ([what leaves the process](https://licenseal.shcherbak.ai/security/data-sent/)). A dependency installed from git, a URL, or a path the scan does not read is reported as `UNKNOWN`, and nothing is requested for it ([off-registry dependencies](https://licenseal.shcherbak.ai/concepts/off-registry/)).
- It does not infer licenses from `LICENSE` files or source comments: missing structured metadata is `UNKNOWN` and goes to manual review.
- A review records a maintainer's decision. It is an audit record, not legal sign-off.

The trust boundary and the network allowlist are in the [security model](https://licenseal.shcherbak.ai/security/).

## Documentation

The documentation is at **[licenseal.shcherbak.ai](https://licenseal.shcherbak.ai/)**, with an index for language models and coding agents at [llms.txt](https://licenseal.shcherbak.ai/llms.txt):

- [Quick start](https://licenseal.shcherbak.ai/get-started/quick-start/) and [reading the report](https://licenseal.shcherbak.ai/get-started/read-the-report/)
- [Run it in CI](https://licenseal.shcherbak.ai/guides/ci/) and [fix a failing check](https://licenseal.shcherbak.ai/guides/fix-a-failing-check/)
- [What fails a check](https://licenseal.shcherbak.ai/concepts/check-failures/) and [how licenseal decides](https://licenseal.shcherbak.ai/concepts/verdicts/)
- [Supported ecosystems](https://licenseal.shcherbak.ai/ecosystems/), with a page for each
- [CLI reference](https://licenseal.shcherbak.ai/reference/cli/) and the [JSON report](https://licenseal.shcherbak.ai/reference/json-report/)
- [Security model](https://licenseal.shcherbak.ai/security/): what is read, which hosts are contacted, and what is sent
- [Changelog](https://licenseal.shcherbak.ai/changelog/)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and guidelines. If licenseal helps your project, star ⭐ this repo to help other teams find it too.

## License

[Apache-2.0](LICENSE). See [`LICENSE`](LICENSE) for the full text and [`NOTICE`](NOTICE) for attribution.

<!-- markdownlint-disable MD033 -->
<p align="center"><img src="assets/licenseal-separator.svg" alt="" width="446" height="22"></p>
<!-- markdownlint-enable MD033 -->

## More from shcherbak_ai

<!-- markdownlint-disable MD033 -->
<table>
  <tr>
    <td width="36%" align="center"><a href="https://github.com/shcherbak-ai/contextgem"><img src="assets/contextgem-wordmark.svg" alt="ContextGem" width="252"></a></td>
    <td>Structured extraction from documents with LLMs.</td>
  </tr>
  <tr>
    <td width="36%" align="center"><a href="https://github.com/shcherbak-ai/tethered"><img src="assets/tethered-wordmark.svg" alt="tethered" width="252"></a></td>
    <td>Runtime network egress control for Python.</td>
  </tr>
  <tr>
    <td width="36%" align="center"><a href="https://github.com/shcherbak-ai/omerta"><img src="assets/omerta-wordmark.svg" alt="omerta" width="252"></a></td>
    <td>Catches .env secrets leaking into git: your own values, not lookalikes.</td>
  </tr>
</table>
<!-- markdownlint-enable MD033 -->

Questions or collaboration ideas? Reach out on [LinkedIn](https://www.linkedin.com/in/sergii-shcherbak-10068866/) or [X](https://x.com/seshch). Built with ❤️ in Oslo, Norway.
