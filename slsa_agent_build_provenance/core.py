"""Core SLSA v1.0 in-toto provenance builder, DSSE PAE HMAC-SHA256 signer, and verifier."""
import base64
import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SLSA_PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
PAYLOAD_TYPE_IN_TOTO = "application/vnd.in-toto+json"
AGENT_BUILD_TYPE = "https://antigravity.dev/AgentBundleBuild/v1"


class ProvenanceError(Exception):
    """Raised when provenance generation or verification encounters invalid input."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ProvenanceVerificationResult:
    """Result of verifying an agent SLSA v1.0 DSSE provenance envelope."""

    verified: bool
    model_id: str
    prompt_sha256: str
    subject_count: int
    ci_passed: bool
    errors: Tuple[str, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "verified": self.verified,
            "model_id": self.model_id,
            "prompt_sha256": self.prompt_sha256,
            "subject_count": self.subject_count,
            "ci_passed": self.ci_passed,
            "errors": list(self.errors),
        }


def compute_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Compute DSSE Pre-Authentication Encoding (PAE) frame."""
    pt_bytes = payload_type.encode("utf-8")
    header = f"DSSEv1 {len(pt_bytes)} ".encode("ascii") + pt_bytes + f" {len(payload_bytes)} ".encode("ascii")
    return header + payload_bytes


def collect_directory_artifacts(bundle_dir: str) -> Dict[str, bytes]:
    """Read all regular files under bundle_dir into a sorted relative-POSIX-path mapping."""
    root = Path(bundle_dir)
    if not root.is_dir():
        raise ProvenanceError("INVALID_BUNDLE_DIR", f"Bundle directory does not exist: {bundle_dir}")
    artifacts: Dict[str, bytes] = {}
    for file_path in sorted(root.rglob("*")):
        if file_path.is_file() and "__pycache__" not in file_path.parts:
            rel = file_path.relative_to(root).as_posix()
            artifacts[rel] = file_path.read_bytes()
    if not artifacts:
        raise ProvenanceError("EMPTY_BUNDLE", f"No artifact files found in {bundle_dir}")
    return artifacts


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_provenance_envelope(
    artifacts: Dict[str, bytes],
    model_id: str,
    prompt_text: str,
    ci_results: Dict[str, int],
    signing_key: bytes,
    builder_id: str = "https://github.com/actions/runner/agent-ci",
    key_id: str = "ci-hmac-key-1",
    invocation_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an in-toto SLSA v1.0 provenance statement and wrap it in a DSSE HMAC-SHA256 envelope."""
    if not artifacts:
        raise ProvenanceError("EMPTY_ARTIFACTS", "At least one subject artifact is required.")
    if not model_id or not str(model_id).strip():
        raise ProvenanceError("MISSING_MODEL_ID", "model_id must be non-empty.")
    if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) < 8:
        raise ProvenanceError("INVALID_SIGNING_KEY", "signing_key must be bytes of length >= 8.")

    subjects = [
        {"name": name, "digest": {"sha256": _sha256_hex(artifacts[name])}}
        for name in sorted(artifacts.keys())
    ]
    prompt_digest = _sha256_hex(prompt_text.encode("utf-8"))
    bundle_merkle_seed = json.dumps(subjects, sort_keys=True, separators=(",", ":")).encode("utf-8")
    bundle_digest = _sha256_hex(bundle_merkle_seed)

    total = int(ci_results.get("total", 0))
    passed = int(ci_results.get("passed", 0))
    failed = int(ci_results.get("failed", max(0, total - passed)))
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    statement: Dict[str, Any] = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": SLSA_PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": AGENT_BUILD_TYPE,
                "externalParameters": {
                    "modelId": model_id.strip(),
                    "promptDigest": {"sha256": prompt_digest},
                    "bundleDigest": {"sha256": bundle_digest},
                },
                "internalParameters": {
                    "ciTestSummary": {
                        "total": total,
                        "passed": passed,
                        "failed": failed,
                    }
                },
                "resolvedDependencies": [
                    {"uri": f"model://{model_id.strip()}", "digest": {"sha256": prompt_digest}}
                ],
            },
            "runDetails": {
                "builder": {"id": builder_id},
                "metadata": {
                    "invocationId": invocation_id or str(uuid.uuid4()),
                    "startedOn": now_iso,
                    "finishedOn": now_iso,
                },
            },
        },
    }

    payload_bytes = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pae = compute_pae(PAYLOAD_TYPE_IN_TOTO, payload_bytes)
    sig_hex = hmac.new(bytes(signing_key), pae, hashlib.sha256).hexdigest()

    return {
        "payloadType": PAYLOAD_TYPE_IN_TOTO,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [
            {
                "keyid": key_id,
                "alg": "hmac-sha256",
                "sig": sig_hex,
            }
        ],
    }


def verify_provenance_envelope(
    envelope: Dict[str, Any],
    signing_key: bytes,
    artifacts: Optional[Dict[str, bytes]] = None,
    expected_prompt_text: Optional[str] = None,
    allowed_models: Optional[Sequence[str]] = None,
    require_ci_pass: bool = True,
) -> ProvenanceVerificationResult:
    """Verify DSSE HMAC-SHA256 signature, SLSA v1.0 schema, artifact digests, model allowlist, and CI gate."""
    if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) < 8:
        raise ProvenanceError("INVALID_SIGNING_KEY", "signing_key must be bytes of length >= 8.")
    if not isinstance(envelope, dict):
        raise ProvenanceError("INVALID_ENVELOPE", "Provenance envelope must be a dictionary.")

    errors: List[str] = []
    payload_type = str(envelope.get("payloadType", ""))
    payload_b64 = str(envelope.get("payload", ""))
    sigs = envelope.get("signatures", [])

    if payload_type != PAYLOAD_TYPE_IN_TOTO:
        errors.append(f"Unexpected payloadType '{payload_type}'.")

    try:
        payload_bytes = base64.b64decode(payload_b64.encode("ascii"), validate=True)
    except Exception:
        return ProvenanceVerificationResult(False, "", "", 0, False, ("Invalid base64 payload.",))

    pae = compute_pae(payload_type, payload_bytes)
    expected_sig = hmac.new(bytes(signing_key), pae, hashlib.sha256).hexdigest()

    sig_valid = False
    if isinstance(sigs, list):
        for entry in sigs:
            if isinstance(entry, dict) and entry.get("alg") == "hmac-sha256":
                candidate = str(entry.get("sig", ""))
                if hmac.compare_digest(candidate, expected_sig):
                    sig_valid = True
                    break
    if not sig_valid:
        errors.append("DSSE HMAC-SHA256 signature verification failed.")

    try:
        statement = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return ProvenanceVerificationResult(False, "", "", 0, False, tuple(errors + ["Payload is not valid UTF-8 JSON."]))

    if statement.get("_type") != IN_TOTO_STATEMENT_TYPE or statement.get("predicateType") != SLSA_PREDICATE_TYPE:
        errors.append("Statement is not valid in-toto v1 / SLSA v1.0 provenance.")

    predicate = statement.get("predicate", {})
    build_def = predicate.get("buildDefinition", {})
    ext_params = build_def.get("externalParameters", {})
    int_params = build_def.get("internalParameters", {})

    model_id = str(ext_params.get("modelId", ""))
    prompt_sha256 = str(ext_params.get("promptDigest", {}).get("sha256", ""))
    subjects = statement.get("subject", [])
    subject_map: Dict[str, str] = {}
    if isinstance(subjects, list):
        for sub in subjects:
            if isinstance(sub, dict):
                name = str(sub.get("name", ""))
                digest = str(sub.get("digest", {}).get("sha256", ""))
                if name and digest:
                    subject_map[name] = digest

    if not subject_map:
        errors.append("Provenance contains zero valid subject digests.")

    if artifacts is not None:
        if set(artifacts.keys()) != set(subject_map.keys()):
            errors.append("Artifact set mismatch against provenance subjects.")
        for name, data in artifacts.items():
            if name in subject_map and _sha256_hex(data) != subject_map[name]:
                errors.append(f"SHA-256 mismatch for artifact '{name}'.")

    if expected_prompt_text is not None:
        expected_p_hash = _sha256_hex(expected_prompt_text.encode("utf-8"))
        if not hmac.compare_digest(prompt_sha256, expected_p_hash):
            errors.append("Prompt SHA-256 digest mismatch.")

    if allowed_models is not None and model_id not in set(allowed_models):
        errors.append(f"Model '{model_id}' is not in allowed_models {list(allowed_models)}.")

    ci_sum = int_params.get("ciTestSummary", {})
    total = int(ci_sum.get("total", 0))
    passed = int(ci_sum.get("passed", 0))
    failed = int(ci_sum.get("failed", 0))
    ci_ok = total > 0 and failed == 0 and passed == total
    if require_ci_pass and not ci_ok:
        errors.append(f"CI test gate failed (total={total}, passed={passed}, failed={failed}).")

    return ProvenanceVerificationResult(
        verified=(len(errors) == 0),
        model_id=model_id,
        prompt_sha256=prompt_sha256,
        subject_count=len(subject_map),
        ci_passed=ci_ok,
        errors=tuple(errors),
    )
