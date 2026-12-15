"""CLI entrypoint for slsa-agent-build-provenance."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import (
    ProvenanceError,
    collect_directory_artifacts,
    generate_provenance_envelope,
    verify_provenance_envelope,
)


DEMO_ARTIFACTS = {
    "SKILL.md": b"# Safe Analyzer\nAnalyze files read-only.\n",
    "manifest.json": b'{"name":"safe-analyzer","version":"0.1.0"}',
}
DEMO_PROMPT = "You are a read-only security analyzer."


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="slsa-agent-build-provenance",
        description="Generate and verify SLSA v1.0 DSSE provenance attestations for agent bundles.",
    )
    parser.add_argument("--bundle-dir", default=None, help="Directory of agent skill artifacts")
    parser.add_argument("--model-id", default="gemini-2.5-pro", help="Target model ID to bind")
    parser.add_argument("--prompt-file", default=None, help="Path to system prompt file")
    parser.add_argument("--key", default="demo-slsa-hmac-key", help="HMAC-SHA256 signing key")
    parser.add_argument("--envelope-file", default=None, help="Path to existing provenance JSON envelope to verify")
    parser.add_argument("--verify", action="store_true", help="Verify provenance envelope")
    parser.add_argument("--demo", action="store_true", help="Generate and verify built-in SLSA v1.0 provenance demo")
    args = parser.parse_args(argv)

    try:
        key_bytes = args.key.encode("utf-8")
        artifacts = collect_directory_artifacts(args.bundle_dir) if args.bundle_dir else DEMO_ARTIFACTS
        prompt = Path(args.prompt_file).read_text(encoding="utf-8") if args.prompt_file else DEMO_PROMPT

        if args.verify and args.envelope_file:
            envelope = json.loads(Path(args.envelope_file).read_text(encoding="utf-8"))
            v_res = verify_provenance_envelope(
                envelope,
                signing_key=key_bytes,
                artifacts=artifacts,
                expected_prompt_text=prompt,
                allowed_models=[args.model_id],
            )
            print(json.dumps(v_res.to_dict(), indent=2))
            return 0 if v_res.verified else 1

        envelope = generate_provenance_envelope(
            artifacts=artifacts,
            model_id=args.model_id,
            prompt_text=prompt,
            ci_results={"total": 10, "passed": 10, "failed": 0},
            signing_key=key_bytes,
        )
        v_res = verify_provenance_envelope(
            envelope,
            signing_key=key_bytes,
            artifacts=artifacts,
            expected_prompt_text=prompt,
            allowed_models=[args.model_id],
        )
        print(json.dumps({"envelope": envelope, "verification": v_res.to_dict()}, indent=2))
        return 0 if v_res.verified else 1
    except (ProvenanceError, json.JSONDecodeError, OSError) as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
