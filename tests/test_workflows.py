"""The workflows: a release is published only after every check of the tagged commit."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

_WORKFLOWS = {
    path.stem: yaml.safe_load(path.read_text(encoding="utf-8"))
    for path in sorted((Path(__file__).resolve().parent.parent / ".github" / "workflows").iterdir())
}
_CI = _WORKFLOWS["ci"]
_PUBLISH = _WORKFLOWS["publish"]

# YAML 1.1, which PyYAML reads, takes a workflow's `on` for a boolean.
_ON = True


def _steps(workflow: dict) -> list[dict]:
    """The steps of all the jobs of a workflow."""
    return [step for job in workflow["jobs"].values() for step in job["steps"]]


def test_the_release_waits_for_ci_on_a_branch_or_a_tag():
    # A tag's run has the name of the tag for its branch, so a filter of
    # branches would leave it out, and a tag pushed after main's run finished
    # would publish nothing.
    assert _PUBLISH[_ON] == {"workflow_run": {"workflows": [_CI["name"]], "types": ["completed"]}}
    assert _CI[_ON]["push"] == {"branches": ["main", "dev"], "tags": ["v*"]}


@pytest.mark.parametrize(
    "command",
    [
        "pre-commit run --all-files",
        "pytest tests/",
        "licenseal check --no-dev",
        "licenseal check --dev",
        "zensical build --strict",
    ],
)
def test_ci_runs_each_check_that_a_release_waits_for(command: str):
    # The release waits for no other workflow.
    assert any(command in step.get("run", "") for step in _steps(_CI))


def test_a_check_that_fails_stops_the_release():
    gate = _PUBLISH["jobs"]["publish-gate"]
    # A pull request's run checks a merge commit, not the commit it is named after.
    assert gate["if"] == (
        "github.event.workflow_run.conclusion == 'success'"
        " && github.event.workflow_run.event != 'pull_request'"
    )
    # No job of CI passes with a step that failed.
    assert not any("continue-on-error" in part for part in [*_CI["jobs"].values(), *_steps(_CI)])


def test_the_publish_runs_of_a_commit_wait_for_each_other():
    # Cancelled, a run could be the one that is uploading, or the only one of
    # those waiting that finds the tag.
    assert _PUBLISH["concurrency"] == {
        "group": "publish-${{ github.event.workflow_run.head_sha }}",
        "cancel-in-progress": False,
        "queue": "max",
    }
    (upload,) = [
        step for step in _steps(_PUBLISH) if "gh-action-pypi-publish@" in step.get("uses", "")
    ]
    assert upload["with"] == {"skip-existing": True}


def test_only_the_job_of_the_github_release_can_write_the_repository():
    assert _PUBLISH["permissions"] == {"contents": "read"}
    jobs = _PUBLISH["jobs"]
    assert [name for name, job in jobs.items() if "write" in str(job.get("permissions"))] == [
        "publish",  # the token that PyPI's trusted publishing asks for
        "release",
    ]
    assert jobs["publish"]["permissions"] == {"contents": "read", "id-token": "write"}
    assert jobs["release"]["permissions"] == {"contents": "write"}
    assert not any("checkout@" in step.get("uses", "") for step in jobs["release"]["steps"])


@pytest.mark.parametrize("name", _WORKFLOWS)
def test_a_job_names_the_jobs_and_outputs_it_reads(name: str):
    # A name that is none is an empty string in an expression, not an error.
    jobs = _WORKFLOWS[name]["jobs"]
    for job in jobs.values():
        needs = job.get("needs", [])
        needs = [needs] if isinstance(needs, str) else needs
        assert set(needs) <= jobs.keys()
        for needed, output in re.findall(r"\bneeds\.([\w-]+)\.outputs\.([\w-]+)", str(job)):
            assert needed in needs
            assert output in jobs[needed]["outputs"]


def test_every_workflow_installs_the_one_version_of_uv():
    # The version of UV_VERSION is the one whose advisories
    # scripts/check_advisories.py asks for, so no step names another.
    uses = [
        (workflow["env"]["UV_VERSION"], step["with"]["version"])
        for workflow in _WORKFLOWS.values()
        for step in _steps(workflow)
        if "setup-uv@" in step.get("uses", "")
    ]
    assert uses == [(uses[0][0], "${{ env.UV_VERSION }}")] * len(uses)
