"""Regression guard for the dependency-audit workflow."""

import unittest
from pathlib import Path

WORKFLOW = (
    Path(__file__).resolve().parents[1] / ".github/workflows/dependency-audit.yml"
)


@unittest.skipUnless(WORKFLOW.is_file(), "workflow absent in mirror checkout")
class DependencyAuditWorkflowTest(unittest.TestCase):
    def test_sbom_job_does_not_upload_artifacts(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("actions/upload-artifact@", text)
        self.assertNotIn("workflow artifact", text)
        self.assertNotIn("gh release create", text)
        _, sbom = text.split("\n  sbom:\n", 1)
        self.assertIn(
            "if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')",
            sbom,
        )
        self.assertIn("permissions:\n      contents: write", sbom)
        self.assertIn(
            'gh release upload "$GITHUB_REF_NAME" "sbom/$GITHUB_REF_NAME.spdx.json" --clobber',
            sbom,
        )
