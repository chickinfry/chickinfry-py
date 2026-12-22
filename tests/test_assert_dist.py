"""The publish allowlist must accept the real build and reject extra files."""

import io
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "release" / "assert_dist.py"
PUBLISH_WORKFLOW = ROOT / ".github" / "workflows" / "publish-gated.yml"


class AssertDistTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def wheel(self, names: list[str]) -> None:
        with zipfile.ZipFile(
            self.directory / "chickinfry-0.1.0-py3-none-any.whl", "w"
        ) as archive:
            for name in names:
                archive.writestr(name, b"")

    def sdist(self, names: list[str]) -> None:
        with tarfile.open(
            self.directory / "chickinfry-0.1.0.tar.gz", "w:gz"
        ) as archive:
            for name in names:
                body = b""
                member = tarfile.TarInfo(name)
                member.size = len(body)
                archive.addfile(member, io.BytesIO(body))

    def run_script(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", "-B", str(SCRIPT), str(self.directory)],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_accepts_runtime_sources_and_metadata(self) -> None:
        self.wheel(
            [
                "chickinfry/__init__.py",
                "chickinfry-0.1.0.dist-info/METADATA",
            ]
        )
        self.sdist(
            [
                "chickinfry-0.1.0/pyproject.toml",
                "chickinfry-0.1.0/src/chickinfry/__init__.py",
            ]
        )
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_test_tree_in_sdist(self) -> None:
        self.wheel(["chickinfry/__init__.py", "chickinfry-0.1.0.dist-info/METADATA"])
        self.sdist(
            [
                "chickinfry-0.1.0/pyproject.toml",
                "chickinfry-0.1.0/src/chickinfry/__init__.py",
                "chickinfry-0.1.0/tests/test_session.py",
            ]
        )
        result = self.run_script()
        self.assertEqual(result.returncode, 1)

    def test_rejects_extra_wheel_entry(self) -> None:
        self.wheel(
            [
                "chickinfry/__init__.py",
                "chickinfry-0.1.0.dist-info/METADATA",
                "wheelhouse/httpx.whl",
            ]
        )
        self.sdist(
            [
                "chickinfry-0.1.0/pyproject.toml",
                "chickinfry-0.1.0/src/chickinfry/__init__.py",
            ]
        )
        result = self.run_script()
        self.assertEqual(result.returncode, 1)

    def test_rejects_extra_file_in_dist_directory(self) -> None:
        self.wheel(["chickinfry/__init__.py", "chickinfry-0.1.0.dist-info/METADATA"])
        self.sdist(
            [
                "chickinfry-0.1.0/pyproject.toml",
                "chickinfry-0.1.0/src/chickinfry/__init__.py",
            ]
        )
        (self.directory / "extra.txt").write_text("unexpected", encoding="utf-8")
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn("extra.txt", result.stderr)

    def test_rejects_extra_subdirectory_in_dist_directory(self) -> None:
        self.wheel(["chickinfry/__init__.py", "chickinfry-0.1.0.dist-info/METADATA"])
        self.sdist(
            [
                "chickinfry-0.1.0/pyproject.toml",
                "chickinfry-0.1.0/src/chickinfry/__init__.py",
            ]
        )
        (self.directory / "extra-dir").mkdir()
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn("extra-dir", result.stderr)


class PublishGatedWorkflowTest(unittest.TestCase):
    def read_workflow(self) -> str:
        if not PUBLISH_WORKFLOW.parent.exists():
            self.skipTest("workflow directory is not included in this checkout")
        self.assertTrue(
            PUBLISH_WORKFLOW.is_file(),
            f"missing release workflow: {PUBLISH_WORKFLOW}",
        )
        return PUBLISH_WORKFLOW.read_text(encoding="utf-8")

    def parse_steps(self, workflow: str) -> list[str]:
        _, steps_section = workflow.split("\n    steps:\n", 1)
        blocks: list[list[str]] = []
        for line in steps_section.splitlines():
            if line.startswith("      - "):
                blocks.append([line])
            elif blocks:
                blocks[-1].append(line)
        return ["\n".join(block) for block in blocks]

    def test_single_publish_job_without_artifacts(self) -> None:
        workflow = self.read_workflow()
        _, jobs_section = workflow.split("\njobs:\n", 1)
        job_names = re.findall(r"^  ([A-Za-z0-9_-]+):\s*$", jobs_section, re.MULTILINE)
        self.assertEqual(job_names, ["publish"])

        job_header, _ = jobs_section.split("\n    steps:\n", 1)
        self.assertIsNone(re.search(r"^\s+needs:", job_header, re.MULTILINE))
        self.assertNotIn("actions/upload-artifact@", workflow)
        self.assertNotIn("actions/download-artifact@", workflow)
        self.assertNotIn("/actions/artifacts", workflow)

    def test_preserves_trigger_environment_permissions_and_runner(self) -> None:
        workflow = self.read_workflow()
        self.assertRegex(
            workflow,
            r"(?ms)^on:\n  push:\n    tags:\n      - \"v\*\"\n",
        )
        _, jobs_section = workflow.split("\njobs:\n", 1)
        job_header, _ = jobs_section.split("\n    steps:\n", 1)
        runner_labels = ["-".join(("self", "hosted")), "linux", "x64", "light"]
        self.assertIn(f"    runs-on: [{', '.join(runner_labels)}]\n", job_header)
        self.assertIn("    environment: pypi\n", job_header)
        self.assertRegex(
            job_header,
            r"(?ms)^    permissions:\n"
            r"      contents: read\n"
            r"      actions: read\n"
            r"      id-token: write\s*$",
        )

    def test_preserves_security_step_order_before_publish(self) -> None:
        workflow = self.read_workflow()
        self.assertIn("# BEGIN GENERATED PUBLIC BOUNDARY POLICY", workflow)
        self.assertIn("# END GENERATED PUBLIC BOUNDARY POLICY", workflow)

        steps = self.parse_steps(workflow)

        def step_index(marker: str) -> int:
            matches = [i for i, step in enumerate(steps) if marker in step]
            self.assertEqual(
                len(matches),
                1,
                f"expected exactly one step containing {marker!r}, found {matches}",
            )
            return matches[0]

        verify_idx = step_index("Verify release source before running code")
        build_idx = step_index("python -m hatchling build -t sdist -t wheel")
        assert_dist_idx = step_index("scripts/release/assert_dist.py")
        boundary_scan_idx = step_index('"$BOUNDARY_DIRECTORY/sync.py" gate files')
        control_plane_idx = step_index("/control_plane.version")
        pypi_floor_idx = step_index("https://pypi.org/pypi/chickinfry/json")
        verify_digests_idx = step_index(
            'sha256sum --check --strict "$RUNNER_TEMP/dist.sha256"'
        )
        publish_idx = step_index("pypa/gh-action-pypi-publish@")

        self.assertLess(verify_idx, build_idx)
        self.assertLess(build_idx, assert_dist_idx)
        self.assertLess(assert_dist_idx, boundary_scan_idx)
        self.assertLess(boundary_scan_idx, control_plane_idx)
        self.assertLess(control_plane_idx, pypi_floor_idx)
        self.assertLess(pypi_floor_idx, verify_digests_idx)
        self.assertEqual(verify_digests_idx + 1, publish_idx)
        self.assertIn(
            "- name: Verify scanned distribution digests", steps[verify_digests_idx]
        )
        self.assertIn("shell: bash", steps[verify_digests_idx])
        self.assertIn("set -euo pipefail", steps[verify_digests_idx])

    def test_verification_and_gate_steps_use_system_python(self) -> None:
        workflow = self.read_workflow()
        steps = self.parse_steps(workflow)
        gate_step_names = (
            "Verify the release tag matches the package version",
            "Assert the published file list",
            "Scan the exact publish bytes",
            "Check the deployed control plane is new enough",
            "Refuse a version at or below an existing release",
        )
        for step_name in gate_step_names:
            matches = [step for step in steps if f"- name: {step_name}" in step]
            self.assertEqual(
                len(matches),
                1,
                f"expected exactly one step named {step_name!r}, found {len(matches)}",
            )
            step = matches[0]
            self.assertIn("/usr/bin/python3 -I -B", step)
            self.assertIsNone(
                re.search(r"(?<!/usr/bin/)python3\b", step),
                f"step {step_name!r} must not invoke bare python3",
            )


if __name__ == "__main__":
    unittest.main()
