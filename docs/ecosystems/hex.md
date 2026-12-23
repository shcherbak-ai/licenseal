---
title: "Elixir and Erlang"
description: "Elixir and Erlang: the files licenseal reads, what counts as a dev dependency, and what is off-registry."
---

# Elixir and Erlang

What licenseal reads in a Mix, rebar, or erlang.mk project. The rules that hold for every ecosystem are under [How a scan works](../concepts/index.md).

- **Registry:** Hex (`hex.pm`)
- **Manifests:** `mix.exs`, `rebar.config`, erlang.mk `Makefile`
- **Lockfiles:** `mix.lock`, `rebar.lock`

## Dev dependencies

These count as dev dependencies:

- a `mix.exs` dependency whose `only:` does not include `:prod`;
- the dependencies of the rebar `test` and `dev` profiles, unless `rebar.lock` lists them;
- erlang.mk `TEST_DEPS`, `BUILD_DEPS`, `DOC_DEPS`, and `SHELL_DEPS`.

## What is not read

licenseal does not run a `mix.exs`. It reports every dependency written out in the `deps:` list of the project, in the file's own functions and module attributes and in every branch of its conditions. Any other code in the list (`Enum.filter`, a function of another module, options in a variable), or a project that another module defines (`use Shared.MixProject`), is an [analysis gap](../concepts/check-failures.md#analysis-gaps). So is a `rebar.config.script`; beside a `rebar.lock`, only with `--dev` or when the script mentions `profiles`.

In an erlang.mk `Makefile`, every assignment of a variable and every branch of a condition counts. A name that comes from another function, or from a variable the file does not assign, is an analysis gap.

## Off-registry dependencies

These are reported as [off-registry dependencies](../concepts/off-registry.md):

- a `mix.lock` entry that is not a `:hex` tuple;
- `git:` / `github:` / `path:` in `mix.exs`;
- a source tuple other than `{pkg, …}` in `rebar.config` and `rebar.lock`;
- an erlang.mk dependency fetched by a method other than `hex`, or whose name no hex.pm package can have (`ci.erlang.mk`).

Umbrella apps, and apps at a path the scan reads, are the project's own code. So is an app of the project that an erlang.mk `DEPS` names without a `dep_` line.

## See also

- [Dependency resolution](../concepts/dependency-resolution.md) and [Versions and estimates](../concepts/version-resolution.md), which apply to every ecosystem
- [Estimates](../concepts/version-resolution.md#estimates), for the license of a release other than the one published last
- [Failed lookups and rate limits](../concepts/version-resolution.md#failed-lookups-and-rate-limits), for hex.pm's rate limit in a project with more than 100 packages
- [Network egress](../security/network.md), for the hosts contacted and what each is asked
