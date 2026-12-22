---
title: "Ruby"
description: "Ruby: the files licenseal reads, what counts as a dev dependency, and what is off-registry."
---

# Ruby

What licenseal reads in a Bundler project. The rules that hold for every ecosystem are under [How a scan works](../concepts/index.md).

- **Registry:** RubyGems and [deps.dev](../security/license-sources.md)
- **Manifests:** `Gemfile` or `gems.rb`, `*.gemspec`
- **Lockfiles:** `Gemfile.lock` or `gems.locked`

## Dev dependencies

- A `Gemfile` gem is a dev dependency only when every group it belongs to is `:development` or `:test`; a gem in any other group, in a mixed list, or in no group is production, and so is one whose group name is not written as a literal.
- A gemspec `add_development_dependency` and a Bundler `plugin` are dev dependencies.

## What is not read

A `Gemfile` and a gemspec are Ruby code, which licenseal does not run. A dependency that is known only when the code runs (`eval_gemfile`, a `gem` call in a loop, a version in a constant) is an [analysis gap](../concepts/check-failures.md#analysis-gaps), and what can be read of it is reported. One that a gemspec adds without `add_dependency` is a gap only with `--dev` when the `Gemfile.lock` beside it holds the gem. A path that starts at `__dir__` or `__FILE__` is read.

A gemspec dependency on a gem whose gemspec is in the project is the project's own code. A `Gemfile` gem is that only with a `path` to it.

## Off-registry dependencies

These are reported as [off-registry dependencies](../concepts/off-registry.md):

- `GIT`, `PATH`, and `PLUGIN SOURCE` specs in `Gemfile.lock`;
- a `Gemfile` gem declared with a `git` / `github` / `gist` / `bitbucket` / `gitlab` / `path` option or block, or with a `git_source` the `Gemfile` defines. A gem whose options are in a variable counts as one, with an unrecorded source, unless `Gemfile.lock` records where it comes from.

## See also

- [Dependency resolution](../concepts/dependency-resolution.md) and [Versions and estimates](../concepts/version-resolution.md), which apply to every ecosystem
- [Alternate registries](../concepts/off-registry.md#alternate-registries), for a gem in a `Gemfile` `source` block
- [License lists](../concepts/license-expressions.md#license-lists), for a gem that declares several licenses
- [Network egress](../security/network.md), for the hosts contacted and what each is asked
