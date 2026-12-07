from pathlib import Path

import pytest

from reposentinel.scanner import scan_repository, scan_secrets, scan_workflows


def test_detects_aws_key_without_printing_full_value(tmp_path: Path):
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"
    (tmp_path / "settings.py").write_text(f'AWS_KEY = "{secret}"')
    findings = scan_secrets(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule == "aws-access-key"
    assert secret not in findings[0].evidence


def test_detects_fine_grained_github_token(tmp_path: Path):
    token = "github_pat_" + "abcdefghijklmnopqrstuvwxyz0123456789_ABCDEF"
    (tmp_path / ".env").write_text(f"GITHUB_TOKEN={token}\n")
    findings = scan_secrets(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule == "github-token"
    assert token not in findings[0].evidence


def test_detects_unquoted_secret_assignments_but_not_env_lookups(tmp_path: Path):
    content = "API_KEY=" + "abcDEF1234567890" + "\nPASSWORD=" + "$" + "{PASSWORD}\n"
    content += 'password = os.getenv("PASSWORD")\n'
    (tmp_path / ".env").write_text(content)
    findings = scan_secrets(tmp_path)
    assert [item.rule for item in findings] == ["generic-secret-assignment"]


def test_detects_common_secret_environment_variable_names(tmp_path: Path):
    fixture = (
        "AWS_SECRET_ACCESS_KEY=" + "abcDEF1234567890" + "\n"
        + "DATABASE_URL=" + '"postgres://user:pass123@example.invalid/db"' + "\n"
        + "SIGNING_KEY=" + '"signing-key-value-123"' + "\n"
        + 'API_TOKEN="${API_TOKEN}"' + "\n"
        + 'PASSWORD="%PASSWORD%"' + "\n"
    )
    (tmp_path / ".env").write_text(fixture)
    findings = scan_secrets(tmp_path)
    assert [item.rule for item in findings] == [
        "generic-secret-assignment", "generic-secret-assignment",
        "generic-secret-assignment",
    ]


def test_skips_git_and_venv_directories(tmp_path: Path):
    assignment = "pass" + 'word = "super-secret-value"'
    for folder in (".git", ".venv", "node_modules"):
        directory = tmp_path / folder
        directory.mkdir()
        (directory / "leak.txt").write_text(assignment)
    assert scan_secrets(tmp_path) == []


def test_ignores_binary_files(tmp_path: Path):
    data = b"\x00" + b"pass" + b'word = "super-secret-value"'
    (tmp_path / "binary.dat").write_bytes(data)
    assert scan_secrets(tmp_path) == []


def test_detects_risky_workflow_permissions(tmp_path: Path):
    workflow = tmp_path / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (workflow / "privileged.yml").write_text(
        "on:\n"
        "  pull_request_target:\n"
        "permissions: write-all\n"
    )
    (workflow / "deploy.yml").write_text(
        "permissions:\n"
        "  contents: write\n"
    )
    findings = scan_workflows(tmp_path)
    assert {item.rule for item in findings} == {
        "workflow-write-all", "workflow-pull-request-target", "workflow-content-write"
    }


def test_detects_mutable_action_and_reusable_workflow_refs(tmp_path: Path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "steps:\n"
        "  - uses: actions/checkout@v4\n"
        "  - uses: owner/repo/.github/workflows/build.yml@main\n"
        "  - uses: actions/setup-python@1234567890abcdef1234567890abcdef12345678\n"
        "jobs:\n"
        "  build:\n"
        '    uses: "owner/repo/.github/workflows/release.yml@stable" # reusable workflow\n'
    )
    findings = [item for item in scan_workflows(tmp_path) if item.rule == "workflow-unpinned-action"]
    assert len(findings) == 3
    assert findings[0].evidence == "actions/checkout@v4"
    assert findings[1].evidence == "owner/repo/.github/workflows/build.yml@main"
    assert findings[2].evidence == "owner/repo/.github/workflows/release.yml@stable"



def test_detects_action_in_yaml_flow_mapping_step(tmp_path: Path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      - { name: checkout, uses: actions/checkout@v4 }\n"
    )
    findings = [item for item in scan_workflows(tmp_path) if item.rule == "workflow-unpinned-action"]
    assert len(findings) == 1
    assert findings[0].evidence == "actions/checkout@v4"

def test_detects_pull_request_target_in_inline_and_list_event_syntax(tmp_path: Path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "# pull_request_target: this comment is not an event\n"
        "on: [push, pull_request_target]\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
    )
    findings = scan_workflows(tmp_path)
    assert [item.rule for item in findings] == ["workflow-pull-request-target"]

    workflow.write_text(
        "on:\n"
        "  - pull_request_target\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
    )
    findings = scan_workflows(tmp_path)
    assert [item.rule for item in findings] == ["workflow-pull-request-target"]



def test_detects_pull_request_target_in_inline_event_mapping(tmp_path: Path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        '"on": { pull_request_target: {}, push: {} }\n'
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
    )
    findings = scan_workflows(tmp_path)
    assert [item.rule for item in findings] == ["workflow-pull-request-target"]

def test_ignores_local_docker_and_sha_pinned_actions(tmp_path: Path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "steps:\n"
        "  - uses: ./.github/actions/local\n"
        "  - uses: docker://alpine:3.20\n"
        "  - uses: actions/checkout@1234567890abcdef1234567890abcdef12345678\n"
    )
    assert not [item for item in scan_workflows(tmp_path) if item.rule == "workflow-unpinned-action"]



def test_skips_oversized_workflow_files(tmp_path: Path):
    workflow = tmp_path / ".github" / "workflows" / "large.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text("uses: actions/checkout@v4\n" + ("# filler\n" * 150_000))
    assert scan_workflows(tmp_path) == []


def test_does_not_follow_symlinked_workflow_directories(tmp_path: Path):
    outside = tmp_path.parent / "external-workflows"
    outside.mkdir()
    (outside / "ci.yml").write_text("steps:\n  - uses: actions/checkout@v4\n")
    workflow_dir = tmp_path / ".github" / "workflows"
    workflow_dir.mkdir(parents=True)
    try:
        (workflow_dir / "external").symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Symlink creation is unavailable: {exc}")
    assert scan_workflows(tmp_path) == []

def test_missing_path_raises():
    import pytest
    with pytest.raises(FileNotFoundError):
        scan_repository("definitely-not-a-real-repository-path")


def test_dotfiles_are_scanned_by_default(tmp_path: Path):
    assignment = "pass" + 'word="top-secret-password"'
    (tmp_path / ".env").write_text(assignment)
    assert len(scan_secrets(tmp_path)) == 1
    assert scan_secrets(tmp_path, include_hidden=False) == []


def test_symlinked_files_are_not_followed(tmp_path: Path):
    outside = tmp_path.parent / "outside-secret.txt"
    outside.write_text("pass" + 'word="secret-outside-repository"')
    try:
        (tmp_path / "linked.txt").symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"Symlink creation is unavailable: {exc}")
    assert scan_secrets(tmp_path) == []


def test_symlinked_directories_are_not_traversed(tmp_path: Path):
    outside = tmp_path.parent / "outside-dir"
    outside.mkdir()
    (outside / "leak.txt").write_text("pass" + 'word="secret-outside-repository"')
    try:
        (tmp_path / "linked-dir").symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Symlink creation is unavailable: {exc}")
    assert scan_secrets(tmp_path) == []
