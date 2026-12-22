"""The commit hooks take the name of a staged file for a name, whatever it is."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

_CONFIG = Path(__file__).resolve().parent.parent / ".pre-commit-config.yaml"
_HOOKS = {
    hook["id"]: hook
    for repo in yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))["repos"]
    for hook in repo["hooks"]
}


@pytest.mark.parametrize(
    "hook",
    [
        hook
        for hook in _HOOKS.values()
        # The commit message's file, which git names, is the value of an option.
        if hook.get("pass_filenames", True) and hook.get("stages") != ["commit-msg"]
    ],
    ids=lambda hook: hook["id"],
)
def test_a_file_name_is_no_option_of_a_hook(hook: dict):
    # pre-commit puts the names after `args`: without the `--`, a tool prints
    # its help for a file named `-h`, and the hook passes.
    if hook["id"] == "markdownlint-cli2":
        # `--` does not keep this tool from reading a name as a glob. The
        # script has no options, and passes each argument on as a name.
        assert hook["entry"] == "node scripts/markdownlint.mjs"
    else:
        assert hook.get("args", [])[-1:] == ["--"]
