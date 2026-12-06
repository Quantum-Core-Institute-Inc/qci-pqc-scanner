from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class QuantumStatus(str, Enum):
    VULNERABLE = "vulnerable"      # Shor-vulnerable (RSA, ECDSA, etc.)
    PQC = "pqc"                    # Post-quantum (ML-KEM, ML-DSA, etc.)
    HYBRID = "hybrid"
    SAFE_SYMMETRIC = "safe_symmetric"  # AES-256, SHA-256, etc.
    WEAK = "weak"                  # MD5, SHA-1, DES, small keys
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class CertificateEvidence:
    fingerprint: str
    not_before: str
    not_after: str
    public_key_oid: str
    key_primitive: str
    key_functions: tuple[str, ...]
    signature_name: str
    signature_oid: str


@dataclass(frozen=True)
class ImageLibraryEvidence:
    archive: str
    abi: str
    package: str | None = None
    version: str | None = None
    architecture: str | None = None
    library_path: str | None = None
    ownership_source: str | None = None


@dataclass(frozen=True)
class TlsPolicyEvidence:
    resource: str
    field: str
    listener_protocol: str
    resolution: str
    policy: str | None = None
    reference: str | None = None
    value_path: str | None = None
    value_line: int | None = None
    minimum_tls_version: str | None = None
    protocol_source: str | None = None
    reason: str | None = None
    maximum_tls_version: str | None = None
    cipher_suite: str | None = None
    mode: str | None = None
    reference_resolution: str | None = None
    validation_hostname: str | None = None
    trust: str | None = None
    targets: tuple[str, ...] = ()


@dataclass(frozen=True)
class PythonWrapperEvidence:
    implementation_path: str
    implementation_line: int
    function: str
    wrapper_import_line: int
    package: str
    api: str
    provider_import_line: int


@dataclass
class Finding:
    id: str
    evidence_path: str
    evidence_line: Optional[int]
    evidence_snippet: str
    family: str
    parameter_set: Optional[str] = None
    role: Optional[str] = None
    quantum_status: QuantumStatus = QuantumStatus.UNKNOWN
    classical_weak: bool = False
    defect_cwe: Optional[str] = None
    source_scanner: str = "qci-internal"
    confidence: float = 0.5
    notes: str = ""
    # New actionable fields
    priority_score: int = 0
    priority_reasons: list[str] = field(default_factory=list)
    compliance_note: str = ""
    migration_phase: str = ""
    timeline_flags: list[str] = field(default_factory=list)
    recommendation: str = ""
    subject: str = ""
    not_after: str = ""
    curve: str = ""
    issuer: str = ""
    risk_category: str = ""
    certificate: CertificateEvidence | None = None
    certificate_role: str = ""
    image_library: ImageLibraryEvidence | None = None
    tls_policy: TlsPolicyEvidence | None = None
    python_wrapper: PythonWrapperEvidence | None = None
    owner: str = ""
    system: str = ""
    data_lifetime: str = ""
    ownership_sources: dict[str, str] = field(default_factory=dict)

    @property
    def lifetime(self) -> str:
        """Compatibility alias used by callers before data_lifetime was a field."""
        return self.data_lifetime

    @lifetime.setter
    def lifetime(self, value: str) -> None:
        self.data_lifetime = value


@dataclass
class CoverageScore:
    recognised: int = 0
    total: int = 0
    false_alarms: int = 0

    @property
    def recall(self) -> float:
        return self.recognised / self.total if self.total else 0.0


@dataclass
class Inventory:
    project: str
    scanners_used: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    coverage: dict[str, CoverageScore] = field(default_factory=dict)
    readiness_score: float = 0.0
    readiness_breakdown: dict = field(default_factory=dict)
    priority_findings: list[Finding] = field(default_factory=list)
    calibration: dict = field(default_factory=dict)
    reproducible: bool = False
    policy_result: dict = field(default_factory=dict)
    scan_coverage: dict = field(default_factory=dict)
