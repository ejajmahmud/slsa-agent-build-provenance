"""Unit tests for slsa_agent_build_provenance."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from slsa_agent_build_provenance import (
    ProvenanceError,
    collect_directory_artifacts,
    generate_provenance_envelope,
    verify_provenance_envelope,
)
from slsa_agent_build_provenance.cli import main


class TestSlsaAgentBuildProvenance(unittest.TestCase):
    def test_generate_and_verify_happy_path(self) -> None:
        artifacts = {"SKILL.md": b"# Skill", "agent.py": b"print('ok')"}
        key = b"prod-slsa-hmac-key"
        env = generate_provenance_envelope(
            artifacts=artifacts,
            model_id="gemini-2.5-pro",
            prompt_text="System prompt v1",
            ci_results={"total": 8, "passed": 8, "failed": 0},
            signing_key=key,
        )
        res = verify_provenance_envelope(
            env,
            signing_key=key,
            artifacts=artifacts,
            expected_prompt_text="System prompt v1",
            allowed_models=["gemini-2.5-pro"],
        )
        self.assertTrue(res.verified)
        self.assertEqual(res.subject_count, 2)
        self.assertTrue(res.ci_passed)

    def test_detects_tampered_artifact_prompt_signature_and_ci_failure(self) -> None:
        artifacts = {"SKILL.md": b"# Skill"}
        key = b"prod-slsa-hmac-key"
        env = generate_provenance_envelope(
            artifacts=artifacts,
            model_id="gemini-2.5-pro",
            prompt_text="Original prompt",
            ci_results={"total": 5, "passed": 4, "failed": 1},
            signing_key=key,
        )
        # Tampered artifact + wrong prompt + failed CI + disallowed model
        res = verify_provenance_envelope(
            env,
            signing_key=key,
            artifacts={"SKILL.md": b"# Tampered"},
            expected_prompt_text="Changed prompt",
            allowed_models=["gemini-2.5-flash"],
        )
        self.assertFalse(res.verified)
        self.assertGreaterEqual(len(res.errors), 4)

        # Wrong signing key
        bad_sig = verify_provenance_envelope(env, signing_key=b"wrong-signing-key", require_ci_pass=False)
        self.assertFalse(bad_sig.verified)

    def test_directory_collection_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.txt").write_text("hello", encoding="utf-8")
            collected = collect_directory_artifacts(tmp)
            self.assertIn("a.txt", collected)

        with self.assertRaises(ProvenanceError):
            generate_provenance_envelope({}, "m", "p", {}, b"12345678")
        with self.assertRaises(ProvenanceError):
            generate_provenance_envelope({"a": b"1"}, "m", "p", {}, b"short")

    def test_cli_demo(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["verification"]["verified"])
        self.assertEqual(data["envelope"]["payloadType"], "application/vnd.in-toto+json")


if __name__ == "__main__":
    unittest.main()
