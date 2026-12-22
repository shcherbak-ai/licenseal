"""Reachability in the graph of a lockfile."""

from __future__ import annotations

import pytest

from licenseal._graph import production_nodes, reachable


class TestReachable:
    def test_two_paths_to_one_node_and_a_cycle(self):
        edges = {"a": {"b", "c"}, "b": {"d"}, "c": {"d"}, "d": {"a"}, "e": {"a"}}
        assert reachable(edges, {"a"}) == {"a", "b", "c", "d"}

    def test_no_roots(self):
        assert reachable({"a": {"b"}}, set()) == set()


class TestProductionNodes:
    # ``lib`` is required for production, ``tool`` for development, and no
    # manifest names ``script``.
    _EDGES = {"lib": {"shared"}, "tool": {"shared", "deep"}, "script": {"mid"}, "mid": {"deep"}}

    @pytest.mark.parametrize(
        ("edges", "expected"),
        [
            (_EDGES, {"lib", "shared", "script", "mid", "deep"}),
            # What the package that no manifest names requires can be a DEV
            # root, and what that one requires is then needed as well.
            (
                {**_EDGES, "script": {"tool"}},
                {"lib", "shared", "script", "tool", "deep", "mid"},
            ),
            # Nothing is left that no root reaches.
            ({**_EDGES, "tool": {"script"}}, {"lib", "shared"}),
        ],
    )
    def test_what_an_unattributed_node_requires_is_production(self, edges, expected):
        nodes = {"lib", "shared", "tool", "script", "mid", "deep"}
        assert production_nodes(edges, nodes, {"lib"}, {"tool"}) == expected
