"""Human-readable evidence shared by infrastructure reports and tickets."""

from .models import TlsPolicyEvidence


def tls_policy_details(policy: TlsPolicyEvidence) -> list[str]:
    details = [f"{policy.resource}.{policy.field}", f"Configured protocol {policy.listener_protocol}"]
    if policy.policy:
        details.append(f"Policy {policy.policy} ({policy.resolution})")
    else:
        details.append(f"Policy resolution {policy.resolution}")
    if policy.reference:
        state = f" {policy.reference_resolution}" if policy.reference_resolution else ""
        details.append(f"Reference{state} ({policy.reference})")
    for label, value in (
        ("Mode", policy.mode),
        ("Minimum", policy.minimum_tls_version),
        ("Maximum", policy.maximum_tls_version),
        ("Cipher suite", policy.cipher_suite),
        ("Validation hostname", policy.validation_hostname),
        ("Trust", policy.trust),
    ):
        if value:
            details.append(f"{label} {value}")
    if policy.targets:
        details.append(f"Targets {', '.join(policy.targets)}")
    if policy.value_path:
        line = f":{policy.value_line}" if policy.value_line is not None else ""
        details.append(f"Value source {policy.value_path}{line}")
    if policy.protocol_source:
        details.append(f"Protocol source {policy.protocol_source}")
    if policy.reason:
        details.append(policy.reason)
    return details
