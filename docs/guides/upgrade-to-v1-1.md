---
title: "Upgrade to 1.1.0"
description: "What to check in a project, its review file, its checked-in report, and its scripts when upgrading licenseal from 1.0.x to 1.1.0."
---

# Upgrade to 1.1.0

licenseal 1.1.0 finds dependencies that 1.0.x missed and reads licenses more strictly, so a check that passes on 1.0.4 can fail with no change to the project. This page says what to do, in the order a first run brings it up. Every change is listed in the [changelog](../changelog.md).

To stay on 1.0.4 until the project is ready, pin the version: `uvx licenseal@1.0.4 check`, or `licenseal<1.1` where it is a project dependency. Without a pin, `uvx licenseal check` runs the newest release.

## Run the check

```bash
licenseal check
```

An `Error:` line about `licenseal.review.toml` and no report means that an entry cannot be applied: start with [the review file](#the-review-file).

A report can hold more rows, more analysis gaps, and other verdicts than before. [Fix a failing check](fix-a-failing-check.md) says what to do about each. The changelog says what is behind them, under [License verdicts](../changelog.md#license-verdicts), [Dependencies that were missed](../changelog.md#dependencies-that-were-missed), and [New analysis gaps](../changelog.md#new-analysis-gaps).

## The review file

Correct the entries in this order:

1. **A `license` without a version** (`GPL`, `LGPL`, `MPL`) is rejected. Write the version you confirmed, such as `GPL-3.0-only`.
2. **An entry that matches no row** belongs to a dependency that is now reported at another version, from another source, or not at all. Run `licenseal init-review-file --merge`: it adds an empty entry for each flagged dependency that has none. Where the review still holds, move `license` and `note` into the new entry; then delete the old one.
3. **An entry for a dependency that is no longer flagged** is an error too. Delete it.

An [off-registry dependency](review-findings.md#an-off-registry-dependency) is now reviewed for each version: `--merge` adds the entries that are missing. An entry without `version` still applies to every version from its source that has no entry of its own.

## A GPL-family project

In a project under GPL-2.0, GPL-3.0, or AGPL-3.0, a dependency under a license that the FSF lists as GPL-incompatible is now a violation. The licenses are under [Pair-level overrides](../concepts/verdicts.md#pair-level-overrides).

`Python-2.0` is one of them, and a package can declare it although it ships the later Python license text. Read the text in the package. If it is the later one, record a [review](review-findings.md) with `Python-2.0.1` or `PSF-2.0`, whichever it is.

## After the check passes

- **A checked-in `LICENSES.md`.** Regenerate it: `licenseal check -f markdown -o LICENSES.md`.
- **A script that reads the JSON report.** No field was removed or renamed, but three can hold values that are new:
    - `license` and `detected_license` can be the abbreviation of a license family (`GPL`), which is not an SPDX identifier;
    - in a scan with `--dev`, `direct_ancestors` of a `prod` entry lists development dependencies too.
- **The Claude Code skill.** When the project has it installed, `check` prints a reminder that it is out of date: run `licenseal install-skill`.
- **A 1.0.4 pin** that you added for the upgrade: remove it.
