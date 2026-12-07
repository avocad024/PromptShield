"""Sign actual firewall trace metadata and verify strict receipts."""
import base64
from datetime import UTC
from hashlib import sha256
import json
import os
import stat
from uuid import uuid4

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.firewall_schemas import FirewallResult, InspectionSummary
from app.receipt_schemas import (
    ALGORITHM, MAX_RECEIPT_BYTES, SCHEMA_VERSION, KeyMode, PublicKeyInfo, ReceiptAssessment,
    ReceiptPayload, ReceiptPayloadV2, ShieldProofReceipt, VerificationResult,
)

DOMAIN = "PromptShield ShieldProof receipt v"
MAX_KEY_BYTES = 4096


def canonical_bytes(payload: ReceiptPayload) -> bytes:
    """Canonical UTF-8 JSON with a product-specific domain prefix."""
    encoded = json.dumps(payload.model_dump(mode="json"), sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False)
    return f"{DOMAIN}{payload.schema_version}\n".encode("ascii") + encoded.encode("utf-8")


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate JSON property.")
        result[name] = value
    return result


def _integer(value: str) -> int:
    if value.startswith("-") or len(value) > 16:
        raise ValueError("Unsupported receipt number.")
    return int(value)


def _reject_number(_value: str) -> None:
    raise ValueError("Receipts only support unsigned integers.")


def _encode_signature(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def parse_receipt(raw: bytes) -> ShieldProofReceipt:
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ValueError("Receipt exceeds the size limit.")
    try:
        decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys, parse_int=_integer,
                             parse_float=_reject_number, parse_constant=_reject_number)
        receipt = ShieldProofReceipt.model_validate(decoded)
        signature = base64.urlsafe_b64decode(receipt.signature + "==")
        if _encode_signature(signature) != receipt.signature:
            raise ValueError("Noncanonical signature encoding.")
        return receipt
    except (ValueError, RecursionError):
        raise ValueError("Malformed or unsupported ShieldProof receipt.") from None


def key_fingerprint(public_key: Ed25519PublicKey) -> str:
    return sha256(public_key.public_bytes_raw()).hexdigest()


def verify_receipt(receipt: ShieldProofReceipt, trusted_key: Ed25519PublicKey) -> VerificationResult:
    fingerprint = "sha256:" + key_fingerprint(trusted_key)
    if receipt.payload.public_key_fingerprint != fingerprint:
        return VerificationResult(valid=False, status="key_mismatch", receipt_id=None)
    try:
        trusted_key.verify(base64.urlsafe_b64decode(receipt.signature + "=="), canonical_bytes(receipt.payload))
    except InvalidSignature:
        return VerificationResult(valid=False, status="invalid_signature", receipt_id=None)
    return VerificationResult(valid=True, status="verified", receipt_id=receipt.payload.receipt_id)


def _load_private_key(path: str) -> Ed25519PrivateKey:
    try:
        # Check the opened file, not the path, and never block on a special file.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid not in (os.geteuid(), 0):
                raise ValueError
            data = stream.read(MAX_KEY_BYTES + 1)
        if len(data) > MAX_KEY_BYTES:
            raise ValueError
        data = data.strip()
        if (not data.startswith(b"-----BEGIN PRIVATE KEY-----")
                or not data.endswith(b"-----END PRIVATE KEY-----") or data.count(b"-----BEGIN ") != 1):
            raise ValueError
        key = serialization.load_pem_private_key(data, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError
        return key
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        raise ValueError("Invalid PROMPTSHIELD_SIGNING_KEY_FILE. Use a protected Ed25519 PKCS#8 PEM file.") from None


def _assessment(assessment: InspectionSummary | None) -> ReceiptAssessment | None:
    if assessment is None:
        return None
    return ReceiptAssessment(
        risk_score=assessment.risk_score, severity=assessment.severity,
        findings=[{"rule_id": item.rule_id, "weight": item.weight, "start": item.start, "end": item.end}
                  for item in assessment.findings],
        privacy_findings=[{"category": item.category, "start": item.start, "end": item.end}
                          for item in assessment.privacy_findings],
    )


class ReceiptSigner:
    def __init__(self, private_key: Ed25519PrivateKey, key_mode: KeyMode) -> None:
        self._private_key = private_key
        self.public_key = private_key.public_key()
        fingerprint = key_fingerprint(self.public_key)
        pem = self.public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.key_info = PublicKeyInfo(
            signing_algorithm=ALGORITHM, signing_key_id="ed25519:" + fingerprint,
            public_key_fingerprint="sha256:" + fingerprint, key_mode=key_mode, public_key_pem=pem.decode("ascii"),
        )

    @classmethod
    def configure(cls, key_file: str | None) -> "ReceiptSigner":
        if key_file is None:
            return cls(Ed25519PrivateKey.generate(), "ephemeral")
        return cls(_load_private_key(key_file), "persistent")

    def sign(self, result: FirewallResult) -> ShieldProofReceipt:
        trace = result.trace
        info = self.key_info
        payload = ReceiptPayload(
            schema_version=SCHEMA_VERSION, receipt_id=str(uuid4()), request_id=trace.request_id,
            timestamp=trace.timestamp.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z"),
            ruleset_version=trace.ruleset_version, policy_id=trace.policy_id.value,
            policy_version=trace.policy_version, upstream_model=result.upstream_model,
            inbound_assessment=_assessment(trace.inbound_assessment),
            inbound_decision=trace.inbound_decision.decision.value if trace.inbound_decision else None,
            upstream_invocations=trace.upstream_invocations, upstream_status=trace.upstream_status,
            outbound_status=trace.outbound_status, outbound_assessment=_assessment(trace.outbound_assessment),
            outbound_decision=trace.outbound_decision.decision.value if trace.outbound_decision else None,
            inbound_redactions=trace.inbound_redactions, outbound_redactions=trace.outbound_redactions,
            final_decision=trace.final_decision.value, error_code=trace.error.code if trace.error else None,
            stages=[{"operation": stage.operation, "status": stage.status,
                     "duration_us": None if stage.duration_ms is None else round(stage.duration_ms * 1000)}
                    for stage in trace.stages],
            signing_algorithm=info.signing_algorithm, signing_key_id=info.signing_key_id,
            public_key_fingerprint=info.public_key_fingerprint, key_mode=info.key_mode,
        )
        if trace.adaptive_version not in (None, "sl-0"):
            inbound = trace.inbound_assessment
            outbound = trace.outbound_assessment
            payload = ReceiptPayloadV2.model_validate({
                **payload.model_dump(mode="json"), "schema_version": "2", "adaptive_version": trace.adaptive_version,
                "inbound_adaptive_evidence": inbound.adaptive_evidence.model_dump() if inbound and inbound.adaptive_evidence else None,
                "outbound_adaptive_evidence": outbound.adaptive_evidence.model_dump() if outbound and outbound.adaptive_evidence else None,
                "adaptive_unavailable": bool((inbound and inbound.adaptive_unavailable) or (outbound and outbound.adaptive_unavailable)),
            })
        signature = self._private_key.sign(canonical_bytes(payload))
        return ShieldProofReceipt(payload=payload, signature=_encode_signature(signature))
