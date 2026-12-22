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
- the dependencies of the rebar `test` and `dev` profiles, unless `rebar.lock` lists them: rebar3 locks only what production needs;
- erlang.mk `TEST_DEPS`, `BUILD_DEPS`, `DOC_DEPS`, and `SHELL_DEPS`.

## What is not read

A `mix.exs` is Elixir code, which licenseal does not run. It reads the `deps:` list of the project through the functions, module attributes, `++`, and the branches of `if`, `case`, and `cond` in the file, and reports every dependency it finds there. A `path:` that starts at `__DIR__` is read. Any other code in the list (`Enum.filter`, a function of another module, options in a variable), or a project that another module defines (`use Shared.MixProject`), is an [analysis gap](../concepts/check-failures.md#analysis-gaps), and what can be read of it is reported. So is a `rebar.config.script`; with a `rebar.lock` beside it, only for the dependencies of its profiles, in a scan with `--dev` or when the script mentions `profiles`.

In an erlang.mk `Makefile`, every assignment of a variable counts, whatever `ifdef` it is in, and so does every branch of an `$(if …)`. A name that comes from another function, or from a variable the file does not assign, is an analysis gap.

## Off-registry dependencies

These are reported as [off-registry dependencies](../concepts/off-registry.md):

- a `mix.lock` entry that is not a `:hex` tuple;
- `git:` / `github:` / `path:` in `mix.exs`;
- a source tuple other than `{pkg, …}` in `rebar.config` and `rebar.lock`;
- an erlang.mk dependency fetched by a method other than `hex`, or whose name no hex.pm package can have (`ci.erlang.mk`).

An app declared with `in_umbrella: true`, or with a path that the scan reads, is the project's own code. So is a name in an erlang.mk `DEPS` without a `dep_` line, when it is the name of an app in the project.

## See also

- [Dependency resolution](../concepts/dependency-resolution.md) and [Versions and estimates](../concepts/version-resolution.md), which apply to every ecosystem
- [Estimates](../concepts/version-resolution.md#estimates), for the license of a release other than the one published last
- [Failed lookups and rate limits](../concepts/version-resolution.md#failed-lookups-and-rate-limits), for hex.pm's rate limit in a project with more than 100 packages
- [Network egress](../security/network.md), for the hosts contacted and what each is asked
