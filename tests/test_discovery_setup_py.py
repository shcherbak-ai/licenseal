"""Tests for setup.py AST-based discovery.

Covers the literal-extraction paths plus the cross-file ``deps`` dict
resolution that lets us recover setups where pinned versions live in a
generated ``dependency_versions_table.py``-style file alongside setup.py.
"""

from __future__ import annotations

import textwrap
import warnings
from pathlib import Path
from unittest.mock import patch

import pytest

from licenseal.discovery import ProjectLicense, detect_project_license, discover_all_dependencies
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery.python.setup_py import (
    detect_project_license_setup_py,
    discover_setup_py_dependencies,
)
from licenseal.models import DependencyGroup


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content))


class TestSetupPyLicense:
    def test_literal_license_extracted(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="mypkg", license="Apache 2.0 License", install_requires=[])
            """,
        )
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "Apache 2.0 License"

    def test_license_via_name_reference(self, tmp_path):
        # Common pattern: `__license__ = "MIT"` then `setup(license=__license__)`.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            __license__ = "MIT"
            setup(name="mypkg", license=__license__, install_requires=[])
            """,
        )
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "MIT"

    def test_setuptools_attribute_form(self, tmp_path):
        # `import setuptools; setuptools.setup(...)` rather than the
        # `from setuptools import setup` form.
        _write(
            tmp_path / "setup.py",
            """\
            import setuptools
            setuptools.setup(name="mypkg", license="BSD-3-Clause")
            """,
        )
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "BSD-3-Clause"

    def test_dynamic_license_skipped(self, tmp_path):
        # Computed license (function call) is unresolvable — skip.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            def _get_license():
                return "MIT"
            setup(name="mypkg", license=_get_license())
            """,
        )
        assert detect_project_license_setup_py(tmp_path / "setup.py") == ""

    def test_classifier_fallback_when_no_license_kwarg(self, tmp_path):
        # Legacy setuptools pattern: license declared only via the trove
        # classifier (PEP 301), not the `license=` kwarg. Mirror pyproject's
        # classifier fallback so these projects aren't misclassified as
        # Proprietary.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(
                name="mypkg",
                classifiers=[
                    "Development Status :: 3 - Alpha",
                    "License :: OSI Approved :: Apache Software License",
                    "Programming Language :: Python :: 3",
                ],
            )
            """,
        )
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "Apache Software License"

    def test_license_kwarg_takes_precedence_over_classifier(self, tmp_path):
        # When both are present, the explicit `license=` kwarg wins —
        # classifier is a fallback, not an override.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(
                name="mypkg",
                license="BSD-3-Clause",
                classifiers=["License :: OSI Approved :: MIT License"],
            )
            """,
        )
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "BSD-3-Clause"

    def test_family_takes_its_version_from_a_classifier(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(
                license="LGPL",
                classifiers=[
                    "License :: OSI Approved :: GNU Lesser General Public License v3 (LGPLv3)",
                ],
            )
            """,
        )
        assert detect_project_license_setup_py(tmp_path / "setup.py") == (
            "GNU Lesser General Public License v3 (LGPLv3)"
        )

    def test_classifier_fallback_via_name_reference(self, tmp_path):
        # Classifiers can also live in a module-level constant referenced by
        # name — mirror the install_requires resolution path.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            CLASSIFIERS = [
                "License :: OSI Approved :: MIT License",
            ]
            setup(name="mypkg", classifiers=CLASSIFIERS)
            """,
        )
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "MIT License"

    def test_classifier_without_license_entry_yields_empty(self, tmp_path):
        # No `License ::` entry → empty (caller falls through to other
        # detection sources).
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(
                name="mypkg",
                classifiers=[
                    "Development Status :: 3 - Alpha",
                    "Programming Language :: Python :: 3",
                ],
            )
            """,
        )
        assert detect_project_license_setup_py(tmp_path / "setup.py") == ""


class TestSetupPyInstallRequires:
    def test_literal_list(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(
                name="mypkg",
                install_requires=["requests>=2.28", "flask>=3.0", "tqdm"],
            )
            """,
        )
        deps = discover_setup_py_dependencies(tmp_path)
        names = {d.name for d in deps}
        assert names == {"requests", "flask", "tqdm"}
        assert all(d.group == DependencyGroup.PROD for d in deps)
        requests = next(d for d in deps if d.name == "requests")
        assert requests.version_constraint == ">=2.28"

    def test_name_reference_to_module_list(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            INSTALL_REQUIRES = ["requests>=2.28", "flask"]
            setup(name="mypkg", install_requires=INSTALL_REQUIRES)
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"requests", "flask"}

    def test_list_wrap_idiom(self, tmp_path):
        # The `install_requires=list(install_requires)` idiom seen in some
        # large Python packages — `list(...)` wrapping a Name reference to
        # a literal list.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            install_requires = ["requests>=2.28", "flask"]
            setup(name="mypkg", install_requires=list(install_requires))
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"requests", "flask"}

    def test_subscript_resolution_same_file(self, tmp_path):
        # Member-name dict lookup pattern: `install_requires=[deps["x"], deps["y"]]`.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            deps = {
                "requests": "requests>=2.28",
                "flask": "flask>=3.0",
            }
            setup(
                name="mypkg",
                install_requires=[deps["requests"], deps["flask"]],
            )
            """,
        )
        deps = discover_setup_py_dependencies(tmp_path)
        names = {d.name for d in deps}
        assert names == {"requests", "flask"}

    def test_subscript_resolution_across_files(self, tmp_path):
        # Common pattern: setup.py references `deps["key"]` but the literal
        # `deps` dict lives in a sibling `dependency_versions_table.py`
        # (auto-generated).
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            # `deps` here is a DictComp / non-literal — unresolvable in this file.
            deps = {b: a for a, b in []}
            install_requires = [
                deps["requests"],
                deps["flask"],
            ]
            setup(name="mypkg", install_requires=list(install_requires))
            """,
        )
        _write(
            tmp_path / "src" / "mypkg" / "dependency_versions_table.py",
            """\
            deps = {
                "requests": "requests>=2.28",
                "flask": "flask>=3.0",
            }
            """,
        )
        deps_out = discover_setup_py_dependencies(tmp_path)
        names = {d.name for d in deps_out}
        assert names == {"requests", "flask"}

    def test_unresolvable_subscript_leaves_the_other_entries(self, tmp_path):
        # Mixed list: some resolvable, some not. We keep the resolvable
        # entries rather than fail the whole list.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            deps = {"flask": "flask>=3.0"}
            install_requires = [deps["flask"], deps["missing"]]
            setup(name="mypkg", install_requires=install_requires)
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"flask"}

    def test_dynamic_install_requires_skipped_entirely(self, tmp_path):
        # `install_requires=read_deps("requirements.txt")` — Call we don't
        # recognize. We emit nothing rather than guess.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            def read_deps(path):
                return []
            setup(name="mypkg", install_requires=read_deps("requirements.txt"))
            """,
        )
        assert discover_setup_py_dependencies(tmp_path) == []


class TestSetupPyExtras:
    def test_literal_extras_require(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(
                name="mypkg",
                install_requires=["requests"],
                extras_require={
                    "dev": ["pytest", "black"],
                    "ml": ["numpy", "scipy"],
                },
            )
            """,
        )
        deps = discover_setup_py_dependencies(tmp_path)
        groups = {d.name: d.group for d in deps}
        # dev extra → DEV; ml extra (not a dev-name) → PROD.
        assert groups["pytest"] == DependencyGroup.DEV
        assert groups["black"] == DependencyGroup.DEV
        assert groups["numpy"] == DependencyGroup.PROD
        assert groups["scipy"] == DependencyGroup.PROD

    def test_extras_via_name_reference(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            extras = {"dev": ["pytest"]}
            setup(name="mypkg", extras_require=extras)
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"pytest"}

    def test_extras_partial_resolution(self, tmp_path):
        # Some extras are literal lists, others are dynamic call results.
        # We extract the literal ones and silently skip the dynamic ones.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            def deps_list(*names):
                return list(names)
            extras = {
                "literal": ["pytest"],
                "dynamic": deps_list("torch"),
            }
            setup(name="mypkg", extras_require=extras)
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"pytest"}

    def test_source_is_project_relative_path(self, tmp_path):
        # Setup.py at a subdir carries its project-relative path in source.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="root", install_requires=["root-dep"])
            """,
        )
        _write(
            tmp_path / "subpkg" / "setup.py",
            """\
            from setuptools import setup
            setup(name="sub", install_requires=["nested-dep"])
            """,
        )
        deps = discover_setup_py_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["root-dep"].source == "setup.py"
        assert by_name["nested-dep"].source == "subpkg/setup.py"


class TestSetupPyEdgeCases:
    def test_malformed_setup_py_is_skipped(self, tmp_path):
        # SyntaxError must not crash the walk.
        _write(tmp_path / "broken" / "setup.py", "this is = not [ valid python")
        _write(
            tmp_path / "good" / "setup.py",
            """\
            from setuptools import setup
            setup(name="good", install_requires=["requests"])
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"requests"}

    def test_setup_py_without_setup_call_is_skipped(self, tmp_path):
        # A setup.py that doesn't actually call setup() — e.g. just a
        # configuration shim that calls something else. We skip it cleanly.
        _write(
            tmp_path / "setup.py",
            """\
            # No setup() call here.
            print("nothing to do")
            """,
        )
        assert discover_setup_py_dependencies(tmp_path) == []
        assert detect_project_license_setup_py(tmp_path / "setup.py") == ""

    def test_walks_nested_setup_pys(self, tmp_path):
        # Monorepo with two sub-packages, each with its own setup.py.
        _write(
            tmp_path / "pkg-a" / "setup.py",
            """\
            from setuptools import setup
            setup(name="pkg-a", install_requires=["requests"])
            """,
        )
        _write(
            tmp_path / "pkg-b" / "setup.py",
            """\
            from setuptools import setup
            setup(name="pkg-b", install_requires=["flask"])
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"requests", "flask"}

    def test_walk_skips_fixture_and_venv_dirs(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="real", install_requires=["requests"])
            """,
        )
        _write(
            tmp_path / "tests" / "fixtures" / "fake" / "setup.py",
            """\
            from setuptools import setup
            setup(name="fake", install_requires=["should-not-appear"])
            """,
        )
        (tmp_path / ".venv").mkdir()
        (tmp_path / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
        _write(
            tmp_path / ".venv" / "lib" / "pkg" / "setup.py",
            """\
            from setuptools import setup
            setup(name="vendored", install_requires=["also-skip"])
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"requests"}

    def test_unreadable_file_is_skipped(self, tmp_path):
        # OS-level read failure during _parse_ast must not abort the walk.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="x", license="MIT")
            """,
        )
        with patch("licenseal.discovery.python.setup_py.decode_text", return_value=None):
            # `decode_text` records the OS read failure and returns None;
            # `_parse_ast` returns None, so discover / detect both gracefully
            # return their empty result.
            assert discover_setup_py_dependencies(tmp_path) == []
            assert detect_project_license_setup_py(tmp_path / "setup.py") == ""

    def test_malformed_sibling_deps_file_is_skipped(self, tmp_path):
        # Bad sibling deps-table file must not abort setup.py extraction.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            deps = {b: a for a, b in []}
            setup(name="x", install_requires=[deps["flask"]])
            """,
        )
        _write(tmp_path / "src" / "x" / "dependency_versions_table.py", "this is = not [")
        # No resolution possible → silently empty.
        assert discover_setup_py_dependencies(tmp_path) == []

    def test_install_requires_undefined_name_returns_empty(self, tmp_path):
        # `install_requires=some_undefined_var` — Name has no module-level
        # binding. Resolver returns None and we emit nothing.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="x", install_requires=undefined_var)
            """,
        )
        assert discover_setup_py_dependencies(tmp_path) == []

    def test_extras_require_undefined_name_returns_empty(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="x", install_requires=[], extras_require=undefined_extras)
            """,
        )
        assert discover_setup_py_dependencies(tmp_path) == []

    def test_extras_require_non_dict_value_silently_skipped(self, tmp_path):
        # `extras_require=some_function_call()` — not a Dict, not a Name.
        # Resolver gives up cleanly.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            def build_extras():
                return {}
            setup(name="x", install_requires=[], extras_require=build_extras())
            """,
        )
        assert discover_setup_py_dependencies(tmp_path) == []

    def test_extras_require_non_string_key_skipped(self, tmp_path):
        # Dict literal with a non-string key (rare but possible). Skip that
        # entry, extract the rest.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(
                name="x",
                install_requires=[],
                extras_require={
                    "dev": ["pytest"],
                    42: ["weird"],
                },
            )
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"pytest"}

    def test_unparseable_dep_string_dropped(self, tmp_path):
        # A literal element that doesn't start with an identifier char.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(
                name="x",
                install_requires=["requests>=2.0", "!!invalid", "flask"],
            )
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"requests", "flask"}

    def test_license_via_unresolvable_name_returns_empty(self, tmp_path):
        # `license=undefined_name` — Name reference with no binding.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="x", license=undefined_license)
            """,
        )
        assert detect_project_license_setup_py(tmp_path / "setup.py") == ""

    def test_sibling_dir_with_matching_name_is_skipped(self, tmp_path):
        # A *directory* that happens to match the deps-file glob pattern
        # (e.g. someone made a folder named `deps.py`) — must not crash the
        # lookup of the support files.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="x", install_requires=["requests"])
            """,
        )
        (tmp_path / "deps.py").mkdir()
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"requests"}

    def test_tuple_assignment_target_skipped(self, tmp_path):
        # `a, b = "x", "y"` — tuple unpacking at module level.
        # `_module_assignments` only tracks plain `Name = value` so the
        # tuple-target branch must skip cleanly.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            a, b = "x", "y"
            setup(name="pkg", install_requires=["requests"])
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"requests"}

    def test_bare_annotation_without_value_skipped(self, tmp_path):
        # `x: list` — annotated declaration with no value (PEP 526). The
        # module-assignment tracker must skip these (no binding to record).
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            x: list
            setup(name="pkg", install_requires=["requests"])
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"requests"}

    def test_list_call_with_zero_args_returns_none(self, tmp_path):
        # `list()` with no arg — Call branch where `len(node.args) == 1` is
        # False. Resolver must fall through to return None.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="x", install_requires=list())
            """,
        )
        assert discover_setup_py_dependencies(tmp_path) == []

    def test_pep526_annotated_assignment_is_visible(self, tmp_path):
        # `install_requires: list[str] = ["..."]` — annotated assignment.
        # Module assignment tracker must include AnnAssign so resolution
        # succeeds.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            install_requires: list = ["requests"]
            setup(name="x", install_requires=install_requires)
            """,
        )
        names = {d.name for d in discover_setup_py_dependencies(tmp_path)}
        assert names == {"requests"}


_VALID_SETUP_PY = (
    'from setuptools import setup\nsetup(name="x", install_requires=["real-dep>=1"])\n'
)

# Sources the running interpreter's parser rejects on every supported version.
_UNPARSEABLE_SOURCES = {
    "truncated_call": 'from setuptools import setup\nsetup(name="x", install_requires=["a"\n',
    "print_statement": 'print "building"\nfrom setuptools import setup\nsetup()\n',
    "leading_zero_octal": 'import os\nos.chmod("build.sh", 0755)\n',
    "diamond_operator": "import sys\nif sys.version_info[0] <> 3:\n    raise SystemExit\n",
    "tab_space_mix": "if True:\n\tname = 'x'\n        version = '1'\n",
}


def _setup_py_gaps(diags):
    return [d for d in diags if d.is_gap and "not valid Python 3" in d.reason]


def _unread(what: str) -> str:
    return f"holds {what}, which is not read; dependencies may be missing or incomplete"


_INSTALL_REQUIRES = _unread("part of install_requires")
_EXTRAS_REQUIRE = _unread("part of extras_require")


def _read_setup_py(
    tmp_path: Path, body: str, arguments: str
) -> tuple[list[tuple[str, str, str]], list[str]]:
    """``(name, constraint, group)`` of each dependency of a setup.py, and its diagnostics."""
    _write(
        tmp_path / "setup.py",
        f"from setuptools import setup\n{textwrap.dedent(body)}\nsetup(name='app', {arguments})\n",
    )
    with collect_read_diagnostics() as diags:
        deps, _ = discover_all_dependencies(tmp_path)
    return (
        [(d.name, d.version_constraint, d.group.value) for d in deps],
        [d.reason for d in diags],
    )


class TestSetupPyValues:
    """What is read of a dependency list that is not one literal list."""

    @pytest.mark.parametrize(
        ("body", "value"),
        [
            ("", '("alpha", "beta")'),
            ("", '{"alpha", "beta"}'),
            ("", 'tuple(["alpha", "beta"])'),
            ("", 'sorted(set(["alpha", "beta"]))'),
            ("", '"""\nalpha\nbeta  # with a comment\n"""'),
            ("", '["alpha"] + ["beta"]'),
            ("", '["alpha\\nbeta"]'),
            ("", '["al" + "pha", "beta"]'),
            ("base = ['beta']", '["alpha", *base]'),
            ("base = ['alpha']", 'base + ["beta"]'),
            ("reqs = ['alpha']\nreqs += ['beta']", "reqs"),
            ("reqs = ['alpha']\nreqs = reqs + ['beta']", "reqs"),
            ("reqs = ['alpha']\nreqs = list(reqs)\nreqs.append('beta')", "reqs"),
            ("reqs = ['alpha']\nreqs.extend(['beta'])", "reqs"),
            ("reqs = ['beta']\nreqs.insert(0, 'alpha')", "reqs"),
            ("reqs = []\nsame = reqs\nsame += ['alpha', 'beta']", "reqs"),
            ("reqs = 'alpha\\n'\nreqs += 'beta'", "reqs"),
            ("reqs: list[str] = ['alpha', 'beta']", "reqs"),
            ("reqs = ['old']\nreqs = ['alpha', 'beta']", "reqs"),
            ("deps = {'a': 'alpha', 'b': 'beta'}\nkey = 'b'", '[deps["a"], deps[key]]'),
            ("deps = dict(a='alpha', b='beta')", '[deps["a"], deps["b"]]'),
            ("deps = dict({'a': 'alpha'}, **{'b': 'beta'})", '[deps["a"], deps["b"]]'),
            ("deps = {**{'a': 'alpha'}, 'b': 'beta'}", '[deps["a"], deps["b"]]'),
            ("deps = {'a': 'alpha'}\ndeps['b'] = 'beta'", '[deps["a"], deps["b"]]'),
            ("deps = {'all': ['alpha']}\ndeps['all'].append('beta')", 'deps["all"]'),
            ("deps = {'all': ['alpha']}\ndeps['all'] += ['beta']", 'deps["all"]'),
            ("deps = {'all': 'alpha\\n'}\ndeps['all'] += 'beta'", 'deps["all"]'),
            # Whatever a condition decides, both sides count.
            ("reqs = ['alpha']\nif old:\n    reqs.append('beta')", "reqs"),
            ("if old:\n    reqs = ['alpha']\nelse:\n    reqs = ['beta']", "reqs"),
            ("reqs = None\nif old:\n    reqs = ['alpha', 'beta']", "reqs"),
            ("reqs = ['alpha', 'beta']\nif old:\n    reqs = None", "reqs"),
            ("try:\n    reqs = ['alpha']\nexcept E:\n    reqs = ['beta']", "reqs"),
            ("with ctx():\n    reqs = ['alpha', 'beta']", "reqs"),
            ("import app.version\nreqs = ['alpha', 'beta']", "reqs"),
            # A method that adds nothing hides nothing.
            ("reqs = ['beta', 'alpha']\nreqs.sort()", "sorted(reqs)"),
            ("reqs = ['alpha', 'beta']\nconfig().reqs[0] = 'other'", "reqs"),
        ],
    )
    def test_form_is_read(self, tmp_path, body, value):
        deps, reasons = _read_setup_py(tmp_path, body, f"install_requires={value}")
        assert sorted(deps) == [("alpha", "", "prod"), ("beta", "", "prod")]
        assert reasons == []

    @pytest.mark.parametrize(
        ("body", "value"),
        [
            ("", '["alpha", VERSION]'),
            ("", '["alpha", "beta==" + VERSION]'),
            ("", '["alpha", f"beta=={VERSION}"]'),
            ("", '["alpha", "beta==%s" % VERSION]'),
            ("", '["alpha", 3]'),
            ("", '["alpha", ["beta"]]'),
            ("", '["alpha"] + read("beta.txt")'),
            ("", 'read("beta.txt") + ["alpha"]'),
            ("", '["alpha", *read("beta.txt")]'),
            ("", '["alpha", deps["beta"]]'),
            ("deps = {'a': 'alpha'}\ndeps.update(newer())", '[deps["a"]]'),
            ("deps = {'a': ['alpha']}\ndeps.update(newer())", 'deps["a"]'),
            ("deps = {'a': 'beta'}", '["alpha", deps[["a"]]]'),
            ("from reqs import base", 'base + ["alpha"]'),
            ("reqs = ['alpha']\nreqs += read('beta.txt')", "reqs"),
            ("reqs = ['alpha']\nreqs *= 2", "reqs"),
            ("reqs = ['alpha']\nreqs.extend(read('beta.txt'))", "reqs"),
            ("reqs = ['alpha']\nreqs.append()", "reqs"),
            ("reqs = ['alpha']\nreqs[0:0] = ['beta']", "reqs"),
            ("reqs = ['alpha']\nfor line in open('x'):\n    reqs.append(line)", "reqs"),
            ("reqs = ['alpha']\nfor line in open('x'):\n    reqs += [line]", "reqs"),
            ("reqs = ['alpha']\nwhile more():\n    reqs[0:0] = more()", "reqs"),
            ("reqs = ['alpha']\nmatch old:\n    case True:\n        reqs = ['beta']", "reqs"),
            (
                "deps = {'all': ['alpha']}\nfor name in names:\n    deps['all'].append(name)",
                "deps['all']",
            ),
            ("reqs = ['alpha']\n[reqs.append(line) for line in open('x')]", "reqs"),
            ("reqs = ['alpha']\nother, reqs = 1, reqs", "reqs"),
            ("reqs = ['alpha']\nif old:\n    from legacy import reqs", "reqs"),
            ("try:\n    from base import reqs\nexcept E:\n    reqs = ['alpha']", "reqs"),
        ],
    )
    def test_part_that_needs_the_code_to_run_is_a_gap(self, tmp_path, body, value):
        # What could be read stays; that something else belongs there is on record.
        deps, reasons = _read_setup_py(tmp_path, body, f"install_requires={value}")
        assert deps == [("alpha", "", "prod")]
        assert set(reasons) == {_INSTALL_REQUIRES}

    @pytest.mark.parametrize(
        ("body", "value"),
        [
            ("", "read('requirements.txt')"),
            ("", "undefined"),
            ("", "[line for line in lines]"),
            ("", "3"),
            ("", "{'alpha': 1}"),
            ("def reqs(): return ['alpha']", "reqs()"),
            ("reqs = ['alpha']\nfrom legacy import reqs", "reqs"),
            ("reqs = reqs", "reqs"),
            ("reqs = 'alpha'\nif old:\n    reqs = 'beta'", "reqs"),
            ("reqs = 'alpha'\nreqs -= 1", "reqs"),
            ("reqs = 'alpha'\nfor reqs in lines:\n    pass", "reqs"),
            ("tables = {}", "tables['a']['b']"),
        ],
    )
    def test_value_that_needs_the_code_to_run_is_a_gap(self, tmp_path, body, value):
        assert _read_setup_py(tmp_path, body, f"install_requires={value}") == (
            [],
            [_INSTALL_REQUIRES],
        )

    @pytest.mark.parametrize("value", ["None", "[]", '""', "()"])
    def test_empty_value_is_clean(self, tmp_path, value):
        arguments = f"install_requires={value}, extras_require={value}"
        assert _read_setup_py(tmp_path, "", arguments) == ([], [])

    @pytest.mark.parametrize(
        ("body", "value"),
        [
            ("", "{'dev': ('alpha',), 'ml': 'beta'}"),
            ("", "dict(dev=['alpha'], ml=['beta'])"),
            ("extras = {'dev': ['alpha']}\nextras['ml'] = ['beta']", "extras"),
            ("extras = {'dev': ['alpha']}\nextras.update(ml=['beta'])", "extras"),
            ("extras = {'dev': ['alpha']}\nextras.update({'ml': ['beta']})", "extras"),
            ("extras = {'dev': ['alpha']}\nif old:\n    extras = {'ml': ['beta']}", "extras"),
            (
                "extras = {'dev': [], 'ml': ['beta']}\nif old:\n    extras['dev'] = ['alpha']",
                "extras",
            ),
            ("", "{'dev:python_version < \"3.9\"': ['alpha'], ':os_name == \"nt\"': ['beta']}"),
        ],
    )
    def test_extras_are_read(self, tmp_path, body, value):
        deps, reasons = _read_setup_py(tmp_path, body, f"extras_require={value}")
        assert sorted(deps) == [("alpha", "", "dev"), ("beta", "", "prod")]
        assert reasons == []

    @pytest.mark.parametrize(
        ("body", "value"),
        [
            ("", "{'dev': ['alpha'], NAME: ['beta']}"),
            ("", "{'dev': ['alpha'], 'ml': read('beta.txt')}"),
            ("", "{'dev': ['alpha'], **others}"),
            ("extras = {'dev': ['alpha']}\nextras[NAME] = ['beta']", "extras"),
            ("extras = {'dev': ['alpha']}\nextras.update(others)", "extras"),
            ("extras = {'dev': ['alpha']}\nextras.setdefault('ml', ['beta'])", "extras"),
            ("extras = {'dev': ['alpha']}\nif old:\n    extras = others", "extras"),
            ("extras = {'dev': ['alpha']}\nfor name in names:\n    extras[name] = []", "extras"),
            ("extras = {'dev': ['alpha']}\nextras['all'] = sum(extras.values(), [])", "extras"),
        ],
    )
    def test_part_of_the_extras_is_a_gap(self, tmp_path, body, value):
        deps, reasons = _read_setup_py(tmp_path, body, f"extras_require={value}")
        assert deps == [("alpha", "", "dev")]
        assert set(reasons) == {_EXTRAS_REQUIRE}

    def test_tests_require_is_for_development(self, tmp_path):
        arguments = (
            "install_requires=['alpha'], tests_require=['alpha', 'pytest>=8', 'app[fast]'], "
            "extras_require={'fast': ['orjson']}"
        )
        deps, reasons = _read_setup_py(tmp_path, "", arguments)
        assert sorted(deps) == [
            ("alpha", "", "prod"),
            ("orjson", "", "prod"),
            ("pytest", ">=8", "dev"),
        ]
        assert reasons == []

    def test_part_of_tests_require_is_a_gap(self, tmp_path):
        assert _read_setup_py(tmp_path, "", "tests_require=['pytest', *read('test.txt')]") == (
            [("pytest", "", "dev")],
            [_unread("part of tests_require")],
        )

    @pytest.mark.parametrize("value", ["others", "['alpha']", "read()"])
    def test_extras_that_are_no_dict_are_a_gap(self, tmp_path, value):
        assert _read_setup_py(tmp_path, "", f"extras_require={value}") == ([], [_EXTRAS_REQUIRE])

    def test_arguments_passed_as_a_dict_are_read(self, tmp_path):
        body = "metadata = {'install_requires': ['alpha']}\nmetadata['license'] = 'MIT'"
        assert _read_setup_py(tmp_path, body, "**metadata") == ([("alpha", "", "prod")], [])
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "MIT"

    def test_arguments_that_cannot_be_read_are_a_gap(self, tmp_path):
        # Either option may be among them, unless the call names both itself.
        deps, reasons = _read_setup_py(tmp_path, "", "install_requires=['alpha'], **read()")
        assert (deps, reasons) == ([("alpha", "", "prod")], [_unread("an argument of setup()")])
        arguments = "install_requires=['alpha'], extras_require={}, **read()"
        assert _read_setup_py(tmp_path, "", arguments) == ([("alpha", "", "prod")], [])

    def test_options_of_a_dict_that_is_partly_known_can_be_others(self, tmp_path):
        options = "options = {'install_requires': ['alpha'], 'extras_require': {}}"
        body = f"{options}\noptions.update(read())"
        assert _read_setup_py(tmp_path, body, "**options") == (
            [("alpha", "", "prod")],
            [_unread("an argument of setup()")],
        )

    def test_call_in_a_function_sees_its_names(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup

            base = ["alpha"]

            def unrelated():
                base = ["other"]

            def main():
                reqs = base + ["beta"]
                setup(name="app", install_requires=reqs)

            if __name__ == "__main__":
                main()
            """,
        )
        assert [d.name for d in discover_setup_py_dependencies(tmp_path)] == ["alpha", "beta"]

    @pytest.mark.parametrize(
        "body",
        [
            "def main(reqs):\n    setup(install_requires=reqs)\nmain(['beta'])",
            "def main(*reqs):\n    setup(install_requires=reqs)\nmain('beta')",
            "def main():\n    for reqs in lists():\n        setup(install_requires=reqs)",
            "def main():\n    from legacy import reqs\n    setup(install_requires=reqs)",
            "main = lambda reqs: setup(install_requires=reqs)\nmain(['beta'])",
            "[setup(install_requires=reqs) for reqs in (['beta'],)]",
        ],
    )
    def test_name_of_a_function_is_not_the_one_of_the_module(self, tmp_path, body):
        text = f"from setuptools import setup\nreqs = ['alpha']\n{body}\n"
        _write(tmp_path / "setup.py", text)
        with collect_read_diagnostics() as diags:
            assert discover_setup_py_dependencies(tmp_path) == []
        assert {d.reason for d in diags} == {_INSTALL_REQUIRES}
        # What the function does to its own name is nothing to the module's list.
        assert _read_setup_py(tmp_path, f"reqs = ['alpha']\n{body}", "install_requires=reqs")[
            0
        ] == [("alpha", "", "prod")]

    @pytest.mark.parametrize(
        ("declared", "expected"),
        [("", {"beta", "gamma"}), ("global reqs", {"alpha", "beta", "gamma"})],
    )
    def test_name_a_function_assigns_in_two_branches(self, tmp_path, declared, expected):
        _write(
            tmp_path / "setup.py",
            f"""\
            from setuptools import setup

            reqs = ["alpha"]

            def main():
                {declared}
                if old:
                    reqs = ["beta"]
                else:
                    reqs = ["gamma"]
                setup(install_requires=reqs)
            """,
        )
        with collect_read_diagnostics() as diags:
            deps = discover_setup_py_dependencies(tmp_path)
        assert {d.name for d in deps} == expected
        assert diags == []

    def test_call_is_read_where_it_stands(self, tmp_path):
        text = "reqs = ['alpha']\nsetup(install_requires=reqs)\nreqs = []\n"
        _write(tmp_path / "setup.py", f"from setuptools import setup\n{text}")
        assert [d.name for d in discover_setup_py_dependencies(tmp_path)] == ["alpha"]

    @pytest.mark.parametrize(("requires", "group"), [("[]", "dev"), ("['App[all]']", "prod")])
    def test_requirement_on_its_own_extras(self, tmp_path, requires, group):
        extras = "{'test': ['pytest'], 'all': ['App[test]', 'alpha']}"
        deps, reasons = _read_setup_py(
            tmp_path, "", f"install_requires={requires}, extras_require={extras}"
        )
        assert sorted(set(deps)) == [("alpha", "", "prod"), ("pytest", "", group)]
        assert reasons == []

    @pytest.mark.parametrize(
        "body",
        [
            "from _reqs import reqs\nreqs = list(reqs)",
            "reqs = reqs",
            "reqs = []\nreqs.append(reqs)",
            "a = b\nb = a\nreqs = b",
        ],
    )
    def test_value_defined_by_itself_ends(self, tmp_path, body):
        assert _read_setup_py(tmp_path, body, "install_requires=reqs") == ([], [_INSTALL_REQUIRES])

    @pytest.mark.parametrize(
        "item",
        [
            "text + '{}'",
            "[*reqs]",
            "reqs + ['{}']",
            "[*reqs, '{}'][0]",
            "{{**table, 'x': '{}'}}['x']",
        ],
    )
    def test_long_value_copied_many_times_is_given_up(self, tmp_path, item):
        # Each copy is written in a few characters and is as long as the value.
        body = "text = 'x'\n" + "text += text\n" * 12 + "reqs = ['alpha']\n" + "reqs += reqs\n" * 12
        body += "table = {" + ", ".join(f"'k{n}': 1" for n in range(4096)) + "}\n"
        copies = ", ".join(item.format(n) for n in range(2000))
        _, reasons = _read_setup_py(tmp_path, body, f"install_requires=[{copies}]")
        assert set(reasons) == {_INSTALL_REQUIRES}

    @pytest.mark.parametrize("start", ["['alpha']", "'alpha\\n'"])
    def test_value_that_doubles_at_every_line_is_given_up(self, tmp_path, start):
        body = f"reqs = {start}\n" + "reqs = reqs + reqs\n" * 200
        _, reasons = _read_setup_py(tmp_path, body, "install_requires=reqs")
        assert set(reasons) == {_INSTALL_REQUIRES}

    def test_expression_nested_past_the_recursion_limit_is_a_gap(self, tmp_path):
        chain = " + ".join(['"a"'] * 3000)
        (tmp_path / "setup.py").write_text(
            f"from setuptools import setup\nNAME = {chain}\n"
            "setup(name=NAME, install_requires=['alpha', deps['x']])\n",
            encoding="utf-8",
        )
        (tmp_path / "deps.py").write_text(f"deps = {{}}\nX = {chain}\n", encoding="utf-8")
        with collect_read_diagnostics() as diags:
            assert discover_setup_py_dependencies(tmp_path) == []
        assert [d.reason for d in diags] == ["is not valid Python 3; skipped"]

    def test_deep_expression_in_a_support_file_leaves_what_came_before(self, tmp_path):
        chain = " + ".join(['"a"'] * 1500)
        (tmp_path / "deps.py").write_text(
            f"deps = {{'x': 'beta'}}\nX = {chain}\n", encoding="utf-8"
        )
        deps, reasons = _read_setup_py(tmp_path, "", "install_requires=['alpha', deps['x']]")
        assert [name for name, _, _ in deps] == ["alpha", "beta"]
        assert reasons == []


class TestSetupPyListChangedElsewhere:
    """A list that code which is not followed can change is not reported as complete."""

    @pytest.mark.parametrize("defined", ["before", "after"])
    @pytest.mark.parametrize(
        "function",
        [
            "def add():\n    reqs.append('beta')",
            "def add():\n    reqs[1:] = ['beta']",
            "def add():\n    global reqs\n    reqs = reqs + ['beta']",
            "def add():\n    global reqs\n    reqs += ['beta']",
            "def add():\n    more = reqs\n    more.append('beta')",
            "def add():\n    fill(reqs)",
            "def add():\n    return reqs",
            "def add():\n    def really():\n        reqs.append('beta')\n    really()",
            "class Add:\n    def run(self):\n        reqs.append('beta')",
            "add = lambda: reqs.append('beta')",
        ],
    )
    def test_function_that_names_it(self, tmp_path, function, defined):
        parts = ["reqs = ['alpha']", function]
        body = "\n".join(parts if defined == "after" else reversed(parts))
        deps, reasons = _read_setup_py(tmp_path, body, "install_requires=reqs")
        assert deps == [("alpha", "", "prod")]
        assert set(reasons) == {_INSTALL_REQUIRES}

    @pytest.mark.parametrize(
        "code",
        [
            "h.fill(reqs)",
            "_ = h.fill(reqs)",
            "h.fill(to=reqs)",
            "if h.fill([reqs]):\n    pass",
            "with h.filled({'to': reqs}):\n    pass",
            "h.fill(reqs if old else None)",
            "h.fill(**{'to': reqs})",
            "h.fill(dict(to=reqs))",
            "deps = {'all': reqs}\nh.fill(deps)",
            "deps = {'all': reqs}\nh.fill(deps['all'])",
            "def add(to=reqs):\n    to.append('beta')\nadd()",
            # Something else that holds the list.
            "h.later.append(reqs)",
            "h.reqs = reqs\nh.fill()",
            "h.reqs['a'] = reqs\nh.fill()",
            # Another name for it, or for one of its methods.
            "same, other = reqs, 1\nsame.append('beta')",
            "same = reqs if old else []\nsame.append('beta')",
            "for same in [reqs]:\n    same.append('beta')",
            "add = reqs.append\nadd('beta')",
        ],
    )
    def test_code_that_is_given_it(self, tmp_path, code):
        deps, reasons = _read_setup_py(
            tmp_path, f"import h\nreqs = ['alpha']\n{code}", "install_requires=reqs"
        )
        assert deps == [("alpha", "", "prod")]
        assert set(reasons) == {_INSTALL_REQUIRES}

    @pytest.mark.parametrize(
        "body",
        [
            "first = ['alpha']\nadd()\nreqs = list(first)",
            "deps = {'all': ['alpha']}\nadd()\nreqs = deps['all']",
            "deps = {}\nreqs = ['alpha']\ndeps['all'] = reqs\nadd()",
        ],
    )
    def test_list_that_it_is_made_of(self, tmp_path, body):
        body = f"def add():\n    first.append('beta')\n    deps['all'].append('beta')\n{body}"
        deps, reasons = _read_setup_py(tmp_path, body, "install_requires=reqs")
        assert deps == [("alpha", "", "prod")]
        assert set(reasons) == {_INSTALL_REQUIRES}

    @pytest.mark.parametrize("body", ["reqs = 'alpha'", "if old:\n    reqs = 'alpha'"])
    def test_string_that_a_function_replaces_is_a_gap(self, tmp_path, body):
        body = f"def add():\n    global reqs\n    reqs += ' beta'\n{body}\nadd()"
        assert _read_setup_py(tmp_path, body, "install_requires=reqs") == ([], [_INSTALL_REQUIRES])

    @pytest.mark.parametrize(
        "body",
        [
            "def version():\n    return open('app.py').read().splitlines()[0]\nVERSION = version()",
            "def version():\n    reqs = []\n    reqs.append('beta')\n    return reqs",
            "def version(reqs):\n    reqs.append('beta')",
            "def version():\n    from legacy import reqs\n    reqs.append('beta')",
            "strip = lambda reqs: reqs.strip()",
            "lines = [reqs.strip() for reqs in open('x')]",
            "class Lint:\n    reqs = None\n    def run(self):\n        self.reqs = []",
            "import h\nh.build(packages=['app'])",
            "import h\nfirst = h.parse(reqs[0])",
            "import h\nif 'beta' in reqs or not reqs:\n    h.build()",
            "def show():\n    print(len(reqs), ', '.join(reqs), sorted(reqs))",
            "def show():\n    if reqs:\n        return f'{reqs}'",
            "def install():\n    run(['pip'] + reqs)\n    run(['pip', *reqs])",
            "def install():\n    for req in reqs:\n        run(['pip', 'install', req])",
            "def missing():\n    return [req for req in reqs if not found(req)]",
            "command = []\ncommand.extend(reqs)",
            "reqs.sort()\nreqs.remove('beta')",
            "deps = {'a': 'beta'}\ndef pick(name):\n    return deps[name]\nreqs += [deps['a']]",
            "deps = {'test': ['beta']}\ndeps.pop('test')\nprint(deps)\nreqs += []",
        ],
    )
    def test_code_that_does_not_change_it_is_no_gap(self, tmp_path, body):
        deps, reasons = _read_setup_py(
            tmp_path, f"reqs = ['alpha']\n{body}", "install_requires=reqs"
        )
        assert ("alpha", "", "prod") in deps
        assert reasons == []

    def test_change_in_the_function_that_calls_setup_is_followed(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup

            reqs = ["alpha"]

            def main():
                metadata = dict(name="app", license="MIT", install_requires=reqs)
                if old:
                    reqs.append("beta")
                metadata["install_requires"].append("gamma")
                setup(**metadata)

            main()
            """,
        )
        with collect_read_diagnostics() as diags:
            deps = discover_setup_py_dependencies(tmp_path)
        assert [d.name for d in deps] == ["alpha", "beta", "gamma"]
        assert diags == []
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "MIT"

    @pytest.mark.parametrize(
        "function",
        [
            "def main():\n    buildhelper.setup(**options)",
            # A helper that passes its own arguments on declares nothing.
            "def run(*command, **more):\n    call(command, **more)\n"
            "def main():\n    options['install_requires'] += []\n    setup(**options)",
        ],
    )
    def test_function_that_passes_a_dict_of_the_module(self, tmp_path, function):
        body = f"options = {{'install_requires': ['alpha']}}\n{function}\nmain()\n"
        (tmp_path / "setup.py").write_text(f"from setuptools import setup\n{body}", "utf-8")
        with collect_read_diagnostics() as diags:
            deps = discover_setup_py_dependencies(tmp_path)
        assert [d.name for d in deps] == ["alpha"]
        assert diags == []

    @pytest.mark.parametrize(
        "other",
        [
            "setup(install_requires=list(reqs))",
            "def other():\n    setup(install_requires=list(reqs))\nother()",
            "options = dict(install_requires=list(reqs))\nrun(**options)",
        ],
    )
    def test_change_in_one_of_several_functions_that_call_setup(self, tmp_path, other):
        """What one of them does to a list is not known to have been done for the others."""
        body = f"def main():\n    reqs.append(newer())\n    setup(name='app')\nmain()\n{other}\n"
        (tmp_path / "setup.py").write_text(
            f"from setuptools import setup\nreqs = ['alpha']\n{body}", "utf-8"
        )
        with collect_read_diagnostics() as diags:
            deps = discover_setup_py_dependencies(tmp_path)
        assert [d.name for d in deps] == ["alpha"]
        assert {d.reason for d in diags} == {_INSTALL_REQUIRES}

    def test_list_in_the_table_of_a_support_file(self, tmp_path):
        table = "deps = {'a': 'alpha'}\ndef newer():\n    deps['a'] = 'alpha>=2'\nnewer()\n"
        (tmp_path / "deps.py").write_text(table, encoding="utf-8")
        assert _read_setup_py(tmp_path, "", "install_requires=[deps['a']]") == (
            [("alpha", "", "prod")],
            [_INSTALL_REQUIRES],
        )

    def test_long_value_given_away_many_times_is_given_up(self, tmp_path):
        # The values it holds are looked through each time, up to a limit.
        body = "inner = ['alpha']\nouter = [inner" + ", 'x'" * 4000 + "]\n" + "fill(outer)\n" * 4000
        deps, reasons = _read_setup_py(tmp_path, body, "install_requires=inner")
        assert deps == [("alpha", "", "prod")]
        assert set(reasons) == {_INSTALL_REQUIRES, _unread("an argument of setup()")}

    @pytest.mark.parametrize(
        "nested",
        [
            "setup(a=" * 90 + "1" + ")" * 90,
            "f(**g(b=" * 45 + "1" + "))" * 45,
            "f(g(" * 45 + "1" + "))" * 45,
            "[x for x in " * 90 + "y" + "]" * 90,
        ],
    )
    def test_nested_code_is_gone_through_once(self, tmp_path, nested):
        body = f"x = {nested}\n{nested}"
        deps, reasons = _read_setup_py(tmp_path, body, "install_requires=['alpha']")
        assert (deps, reasons) == ([("alpha", "", "prod")], [])


class TestSetupPyCall:
    """Which call declares the project."""

    @pytest.mark.parametrize(
        ("imports", "call"),
        [
            ("from setuptools import setup", "setup"),
            ("from setuptools import setup as declare", "declare"),
            ("import setuptools", "setuptools.setup"),
            ("import setuptools as st", "st.setup"),
            ("import setuptools.command.build_py", "setuptools.setup"),
            ("import distutils.core", "distutils.core.setup"),
            ("from distutils import core", "core.setup"),
            ("", "__import__('setuptools').setup"),
            ("import importlib", "importlib.import_module('distutils.core').setup"),
            ("st = __import__('setuptools')", "st.setup"),
            ("import setuptools\nrun = setuptools.setup", "run"),
            ("from setuptools import setup\nfirst = setup\nrun: object = first", "run"),
            # A build helper that wraps the function under its own name.
            ("from buildhelper import setup", "setup"),
            ("from buildhelper import setup as declare", "declare"),
        ],
    )
    def test_setup_function_is_found(self, tmp_path, imports, call):
        _write(tmp_path / "setup.py", f"{imports}\n{call}(name='app', license='MIT')\n")
        with collect_read_diagnostics() as diags:
            assert detect_project_license_setup_py(tmp_path / "setup.py") == "MIT"
            assert discover_setup_py_dependencies(tmp_path) == []
        assert diags == []

    @pytest.mark.parametrize(
        ("option", "expected"),
        [
            ("install_requires=['alpha']", ("alpha", "prod")),
            ("extras_require={'test': ['alpha']}", ("alpha", "dev")),
            ("**{'install_requires': ['alpha']}", ("alpha", "prod")),
        ],
    )
    @pytest.mark.parametrize(
        "call",
        [
            "buildhelper.setup({})",
            "sys.exit(buildhelper.setup({}))",
            "helper().run({})",
            "functools.partial(buildhelper.setup, {})()",
            "[buildhelper.setup({}) for _ in (1,)]",
            "for _ in (1,):\n    buildhelper.setup({})",
            "def main():\n    return buildhelper.setup({})\nmain()",
            "class App:\n    def run(self):\n        buildhelper.setup({})",
            "main = lambda: buildhelper.setup({})",
        ],
    )
    def test_call_that_passes_a_dependency_option(self, tmp_path, call, option, expected):
        """Whatever the function is, nothing else has such an argument."""
        _write(
            tmp_path / "setup.py",
            "import buildhelper, functools, sys\n"
            + call.format(f"name='app', license='MIT', {option}")
            + "\n",
        )
        with collect_read_diagnostics() as diags:
            deps = discover_setup_py_dependencies(tmp_path)
        assert [(d.name, d.group.value) for d in deps] == [expected]
        assert diags == []
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "MIT"

    @pytest.mark.parametrize("call", ["buildhelper.setup", "run"])
    def test_call_that_passes_a_dict_with_a_dependency_option(self, tmp_path, call):
        _write(
            tmp_path / "setup.py",
            f"""\
            options = dict(license="MIT")

            def main():
                options = {{"name": "app"}}
                options["install_requires"] = ["alpha"]
                {call}(**options)

            {call}(**options)
            options["extras_require"] = {{"test": ["beta"]}}
            {call}(**options)
            """,
        )
        with collect_read_diagnostics() as diags:
            deps = discover_setup_py_dependencies(tmp_path)
        assert [(d.name, d.group.value) for d in deps] == [("alpha", "prod"), ("beta", "dev")]
        assert diags == []
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "MIT"

    @pytest.mark.parametrize(
        "text",
        [
            "from setuptools import setup\nrun(setup, 'app')",
            "from buildhelper import setup as declare",
            "import setuptools\nrun(setuptools.setup)",
            "import buildhelper\nbuildhelper.setup(name='app', **read())",
        ],
    )
    def test_setup_function_without_a_call_that_is_recognised_is_a_gap(self, tmp_path, text):
        _write(tmp_path / "setup.py", f"{text}\n")
        with collect_read_diagnostics() as diags:
            assert discover_setup_py_dependencies(tmp_path) == []
        assert [d.reason for d in diags] == [_unread("a call of setup()")]

    @pytest.mark.parametrize(
        "other", ["logconfig.setup()", "logconfig().setup()", "app.log.setup()"]
    )
    def test_method_of_that_name_is_another_function(self, tmp_path, other):
        _write(
            tmp_path / "setup.py",
            f"import logconfig, app.log\nfrom setuptools import setup\n{other}\n"
            "setup(name='app', license='GPL-3.0-only', install_requires=['alpha'])\n",
        )
        assert [d.name for d in discover_setup_py_dependencies(tmp_path)] == ["alpha"]
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "GPL-3.0-only"

    def test_every_call_counts(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            import sys
            from setuptools import setup

            if sys.platform == "win32":
                setup(name="app", install_requires=["alpha"])
            else:
                setup(name="app", license="MIT", install_requires=["beta"])
            """,
        )
        assert [d.name for d in discover_setup_py_dependencies(tmp_path)] == ["alpha", "beta"]
        assert detect_project_license_setup_py(tmp_path / "setup.py") == "MIT"


class TestSetupPySupportFiles:
    """Where ``deps["x"]`` is looked up when setup.py does not hold the dict."""

    _SETUP_PY = """\
        from setuptools import setup
        setup(name="app", install_requires=[deps["alpha"], "beta"])
        """

    def _discover(self, root: Path, *exclude: Path) -> tuple[list[str], list[tuple[Path, str]]]:
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(root, exclude_paths=frozenset(exclude))
        return [d.name for d in deps], [(d.path, d.reason) for d in diags]

    @pytest.mark.parametrize(
        "where", ["deps.py", "src/app/deps.py", "tools/dependency_versions.py"]
    )
    def test_beside_the_setup_py_or_below_it(self, tmp_path, where):
        _write(tmp_path / "pkg" / "setup.py", self._SETUP_PY)
        _write(tmp_path / "pkg" / where, "PYTHON = '3.12'\ndeps: dict = {'alpha': 'alpha==1.0'}\n")
        assert self._discover(tmp_path) == (["alpha", "beta"], [])

    @pytest.mark.parametrize(
        "where",
        [
            "deps.py",
            "other/deps.py",
            "pkg/node_modules/x/deps.py",
            "pkg/env/Lib/site-packages/other/deps.py",
            "pkg/excluded/deps.py",
            "pkg/nested/src/deps.py",
        ],
    )
    def test_nowhere_else(self, tmp_path, where):
        # Above the setup.py, in another directory, in one the walk does not
        # enter, or in a project with a setup.py of its own.
        _write(tmp_path / "pkg" / "setup.py", self._SETUP_PY)
        _write(tmp_path / "pkg" / "env" / "pyvenv.cfg", "")
        _write(tmp_path / "pkg" / "nested" / "setup.py", "from setuptools import setup\nsetup()\n")
        _write(tmp_path / where, "deps = {'alpha': 'unrelated==6.6.6'}\n")
        assert self._discover(tmp_path, (tmp_path / "pkg" / "excluded").resolve()) == (
            ["beta"],
            [(tmp_path / "pkg" / "setup.py", _INSTALL_REQUIRES)],
        )

    def test_not_opened_unless_a_subscript_needs_one(self, tmp_path):
        _write(
            tmp_path / "setup.py", "from setuptools import setup\nsetup(install_requires=['a'])\n"
        )
        (tmp_path / "deps.py").write_bytes(b"\x00binary")
        assert self._discover(tmp_path) == (["a"], [])


class TestSetupPyParserWarnings:
    def test_warning_about_the_source_is_not_printed(self, tmp_path):
        # Python's own warning quotes the line, escape sequences included.
        (tmp_path / "setup.py").write_text(
            "from setuptools import setup\nPATTERN = '\\d'  # \x1b[31mred\x1b[0m\n"
            "setup(name='app', license='MIT', install_requires=['alpha'])\n",
            encoding="utf-8",
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            assert detect_project_license_setup_py(tmp_path / "setup.py") == "MIT"
            assert len(discover_setup_py_dependencies(tmp_path)) == 1
        assert caught == []


class TestSetupPyParseGaps:
    """A ``setup.py`` that can't be parsed is an analysis gap, never a silent
    "no dependencies"."""

    @pytest.mark.parametrize("source", _UNPARSEABLE_SOURCES.values(), ids=_UNPARSEABLE_SOURCES)
    def test_unparseable_setup_py_records_gap(self, tmp_path, source):
        (tmp_path / "setup.py").write_bytes(source.encode("utf-8"))
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert deps == []
        assert [(d.path, d.reason) for d in _setup_py_gaps(diags)] == [
            (tmp_path / "setup.py", "is not valid Python 3; skipped")
        ]

    @pytest.mark.parametrize("error", [ValueError, RecursionError, MemoryError])
    def test_parser_value_and_recursion_errors_record_gap(self, tmp_path, error):
        # ``ast.parse`` raises these for source it refuses outright and for an
        # expression nested past the parser's depth limit; which input
        # triggers them varies by interpreter version, so the error is
        # injected.
        (tmp_path / "setup.py").write_text(_VALID_SETUP_PY, encoding="utf-8")
        with (
            patch("licenseal.discovery.python.setup_py.ast.parse", side_effect=error("boom")),
            collect_read_diagnostics() as diags,
        ):
            deps, _ = discover_all_dependencies(tmp_path)
        assert deps == []
        assert len(_setup_py_gaps(diags)) == 1

    def test_recursion_error_while_following_the_file_records_gap(self, tmp_path):
        # Which expression the parser takes and the reading of the file gives
        # up on varies by interpreter version, so the error is injected.
        (tmp_path / "setup.py").write_text(_VALID_SETUP_PY, encoding="utf-8")
        with (
            patch(
                "licenseal.discovery.python.setup_py._run_scope",
                side_effect=RecursionError("boom"),
            ),
            collect_read_diagnostics() as diags,
        ):
            deps, _ = discover_all_dependencies(tmp_path)
        assert deps == []
        assert [(d.path, d.reason) for d in _setup_py_gaps(diags)] == [
            (tmp_path / "setup.py", "is not valid Python 3; skipped")
        ]

    def test_long_expression_does_not_abort_the_scan(self, tmp_path):
        # Depending on the interpreter this either parses or exceeds the
        # parser's depth limit; neither outcome may escape as an exception.
        chain = " + ".join(['"a"'] * 3000)
        (tmp_path / "setup.py").write_text(
            f"from setuptools import setup\nsetup(install_requires=[{chain}])\n", encoding="utf-8"
        )
        (tmp_path / "requirements.txt").write_text("other-dep\n", encoding="utf-8")
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert [d.name for d in deps] == ["other-dep"]
        assert all(d.path == tmp_path / "setup.py" for d in diags)

    def test_expression_that_overflows_the_parser_stack_records_gap(self, tmp_path):
        # Nested lambdas exhaust the parser's own stack, which it reports as
        # MemoryError rather than as a syntax or recursion error.
        nested = "lambda: " * 5000 + "1"
        (tmp_path / "setup.py").write_text(
            f"from setuptools import setup\nhook = {nested}\nsetup(name='x')\n", encoding="utf-8"
        )
        (tmp_path / "requirements.txt").write_text("other-dep\n", encoding="utf-8")
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert [d.name for d in deps] == ["other-dep"]
        assert [(d.path, d.reason) for d in _setup_py_gaps(diags)] == [
            (tmp_path / "setup.py", "is not valid Python 3; skipped")
        ]

    def test_gap_does_not_stop_other_manifests(self, tmp_path):
        _write(tmp_path / "legacy" / "setup.py", 'print "python 2 only"\n')
        (tmp_path / "legacy" / "requirements.txt").write_text("from-requirements\n")
        (tmp_path / "modern").mkdir()
        (tmp_path / "modern" / "setup.py").write_text(_VALID_SETUP_PY, encoding="utf-8")
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name for d in deps} == {"from-requirements", "real-dep"}
        assert [d.path for d in _setup_py_gaps(diags)] == [tmp_path / "legacy" / "setup.py"]

    def test_project_license_probe_records_the_same_gap(self, tmp_path):
        (tmp_path / "setup.py").write_text('print "python 2 only"\n', encoding="utf-8")
        with collect_read_diagnostics() as diags:
            assert detect_project_license(tmp_path) == ProjectLicense()
        assert [d.path for d in _setup_py_gaps(diags)] == [tmp_path / "setup.py"]

    def test_unparseable_sibling_deps_table_is_not_a_gap(self, tmp_path):
        # The deps-table lookup is a best-effort probe of sibling files; only
        # the setup.py itself is a manifest whose loss is a gap.
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="x", install_requires=["real-dep", deps["pinned"]])
            """,
        )
        _write(tmp_path / "src" / "x" / "dependency_versions_table.py", "deps = {\n")
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert [d.name for d in deps] == ["real-dep"]
        assert [(d.path, d.reason, d.is_gap) for d in diags] == [
            (tmp_path / "setup.py", _INSTALL_REQUIRES, True)
        ]

    def test_dynamic_install_requires_is_a_gap(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="x", install_requires=open("requirements/base.txt").read().split())
            """,
        )
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert deps == []
        assert [(d.path, d.reason, d.is_gap) for d in diags] == [
            (tmp_path / "setup.py", _INSTALL_REQUIRES, True)
        ]

    def test_unreadable_setup_py_is_one_read_gap(self, tmp_path, monkeypatch):
        (tmp_path / "setup.py").write_text(_VALID_SETUP_PY, encoding="utf-8")

        def boom(self, *args, **kwargs):
            raise OSError("denied")

        monkeypatch.setattr(Path, "open", boom)
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert deps == []
        assert [d.reason for d in diags] == ["could not be read (OSError); skipped"]


class TestSetupPyEncodings:
    """setup.py is decoded like every other manifest before it is parsed."""

    @pytest.mark.parametrize("encoding", ["utf-16", "utf-8-sig", "utf-32"])
    def test_bom_marked_setup_py_is_parsed(self, tmp_path, encoding):
        (tmp_path / "setup.py").write_bytes(_VALID_SETUP_PY.encode(encoding))
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.version_constraint) for d in deps] == [("real-dep", ">=1")]
        assert diags == []

    def test_non_utf8_byte_is_recovered_with_a_warning(self, tmp_path):
        (tmp_path / "setup.py").write_bytes(
            b"# maintainer: Jos\xe9\n" + _VALID_SETUP_PY.encode("ascii")
        )
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert [d.name for d in deps] == ["real-dep"]
        assert [(d.is_gap, "latin-1" in d.reason) for d in diags] == [(False, True)]


class TestSetupPyTopLevelIntegration:
    """Confirm setup.py discovery is wired into the top-level walker."""

    def test_discover_all_picks_up_setup_py(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="x", install_requires=["requests"])
            """,
        )
        all_deps, _ = discover_all_dependencies(tmp_path)
        names = {d.name for d in all_deps}
        assert "requests" in names

    def test_detect_project_license_picks_up_setup_py(self, tmp_path):
        _write(
            tmp_path / "setup.py",
            """\
            from setuptools import setup
            setup(name="x", license="Apache 2.0 License")
            """,
        )
        # The declared value is kept beside its SPDX form.
        assert detect_project_license(tmp_path) == ProjectLicense(
            license="Apache-2.0", source="setup.py", declared=(("setup.py", "Apache 2.0 License"),)
        )
