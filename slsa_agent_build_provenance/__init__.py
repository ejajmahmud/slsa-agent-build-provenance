"""SLSA Agent Build Provenance: SLSA v1.0 in-toto + DSSE attestation generator and verifier."""
from .core import (
    IN_TOTO_STATEMENT_TYPE,
    PAYLOAD_TYPE_IN_TOTO,
    SLSA_PREDICATE_TYPE,
    ProvenanceError,
    ProvenanceVerificationResult,
    collect_directory_artifacts,
    compute_pae,
    generate_provenance_envelope,
    verify_provenance_envelope,
)

__version__ = "0.1.0"
__all__ = [
    "IN_TOTO_STATEMENT_TYPE",
    "PAYLOAD_TYPE_IN_TOTO",
    "SLSA_PREDICATE_TYPE",
    "ProvenanceError",
    "ProvenanceVerificationResult",
    "collect_directory_artifacts",
    "compute_pae",
    "generate_provenance_envelope",
    "verify_provenance_envelope",
]
