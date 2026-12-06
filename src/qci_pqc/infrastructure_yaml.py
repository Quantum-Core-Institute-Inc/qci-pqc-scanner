"""Read checked-in Kubernetes and Envoy TLS evidence from marked YAML nodes."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path
import re

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from . import tls
from .coverage import inspected, skip, used
from .models import Finding, QuantumStatus, TlsPolicyEvidence

_TLS_SOCKET = "envoy.transport_sockets.tls"
_DOWNSTREAM = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext"
_ENV_VERSIONS = {f"TLSv1_{i}": f"TLSv1.{i}" for i in range(4)}
_CANDIDATE = re.compile(r"\b(?:apiVersion|static_resources)\b")
_OPAQUE = re.compile(r"\b(?:tls_minimum_protocol_version|tls_maximum_protocol_version|cipher_suites|tls_certificate_sds_secret_configs)\s*:")

RefKey = tuple[str, str, str, str]


def _member(node: Node | None, name: str) -> tuple[int, Node | None]:
    if isinstance(node, MappingNode):
        matches = [(key.start_mark.line + 1, value) for key, value in node.value if _text(key) == name]
        if len(matches) == 1:
            return matches[0]
    return 0, None


def _get(node: Node | None, name: str) -> Node | None:
    return _member(node, name)[1]


def _items(node: Node | None) -> list[Node]:
    return node.value if isinstance(node, SequenceNode) else []


def _text(node: Node | None) -> str:
    return node.value if isinstance(node, ScalarNode) and node.tag == "tag:yaml.org,2002:str" else ""


def _line(node: Node) -> int:
    return node.start_mark.line + 1


@dataclass
class YamlTlsInventory:
    findings: list[Finding] = field(default_factory=list)
    _targets: dict[RefKey, list[tuple[str, int]]] = field(default_factory=lambda: defaultdict(list))
    _links: list[tuple[Finding, RefKey, bool]] = field(default_factory=list)

    def inspect(self, path: Path, root: Path, text: str) -> set[int]:
        if path.suffix.lower() not in {".yaml", ".yml"} or not _CANDIDATE.search(text):
            return set()
        rel = path.relative_to(root).as_posix()
        try:
            documents = list(yaml.compose_all(text, Loader=yaml.BaseLoader))
        except (yaml.YAMLError, RecursionError):
            skip(rel, "YAML could not be parsed for structured infrastructure TLS inspection", layer="infrastructure")
            return set()
        inspected("infrastructure", rel)
        current = _YamlFile(self, rel, text.splitlines())
        for document in documents:
            current.kubernetes(document)
            current.envoy(_get(document, "static_resources"))
        return current.handled_lines

    def resolve(self) -> list[Finding]:
        for finding, key, promote in self._links:
            policy = finding.tls_policy
            matches = self._targets.get(key, ())
            if len(matches) == 1:
                ((path, line),) = matches
                finding.tls_policy = replace(
                    policy, reference_resolution="resolved", value_path=path, value_line=line,
                    resolution="resolved" if promote else policy.resolution, reason=None,
                )
                finding.notes = f"{policy.resource}.{policy.field}: reference {policy.reference} matches {path}:{line}."
            elif matches:
                reason = "Multiple checked-in objects match this reference."
                finding.tls_policy = replace(policy, reason=reason)
                finding.notes = f"{policy.resource}.{policy.field}: {reason}"
        return self.findings


@dataclass
class _YamlFile:
    inventory: YamlTlsInventory
    path: str
    lines: list[str]
    handled_lines: set[int] = field(default_factory=set)

    def emit(
        self, line: int, source: str, family: str, policy: TlsPolicyEvidence,
        status: QuantumStatus = QuantumStatus.UNKNOWN, weak: bool = False,
    ) -> Finding:
        used(source)
        finding = Finding(
            id="INFRA-TLS", evidence_path=self.path, evidence_line=line, family=family,
            evidence_snippet=self.lines[line - 1].strip()[:200],
            parameter_set=policy.policy, role="tls-policy", quantum_status=status,
            classical_weak=weak, source_scanner=f"qci-{source}", confidence=0.9,
            notes=f"{policy.resource}.{policy.field}: {policy.reason or policy.policy or policy.reference or policy.mode or 'TLS configuration'}.",
            tls_policy=policy,
        )
        self.inventory.findings.append(finding)
        return finding

    def kube_ref(
        self, line: int, resource: str, field: str, namespace: str, kind: str, name: str, *,
        protocol: str = "HTTPS", mode: str | None = None, target_namespace: str | None = None,
        group: str = "", validation_hostname: str | None = None, targets: tuple[str, ...] = (),
    ) -> None:
        target_ns = target_namespace or namespace
        can_resolve = not group and target_ns == namespace and kind in {"Secret", "ConfigMap"}
        evidence = TlsPolicyEvidence(
            resource, field, protocol, "declared", reference=f"{kind}/{target_ns}/{name}",
            mode=mode, reference_resolution="unknown", validation_hostname=validation_hostname, targets=targets,
            reason="Referenced certificate material was not found in the checked-in manifests." if can_resolve
            else "This certificate reference requires cross-namespace or implementation-specific resolution.",
        )
        finding = self.emit(line, "kubernetes-tls", "Kubernetes-TLS-Policy", evidence)
        if can_resolve:
            purpose = "ca" if validation_hostname is not None else "tls"
            self.inventory._links.append((finding, (f"kube-{purpose}", target_ns, kind, name), False))

    def kubernetes(self, doc: Node | None) -> None:
        api, kind = (_text(_get(doc, k)) for k in ("apiVersion", "kind"))
        metadata = _get(doc, "metadata")
        name = _text(_get(metadata, "name"))
        namespace = _text(_get(metadata, "namespace")) or "default"
        if not name:
            return
        resource = f"{kind}/{namespace}/{name}"
        spec = _get(doc, "spec")
        if api == "v1" and kind in {"Secret", "ConfigMap"}:
            self._kube_material(doc, kind, name, namespace)
        elif api == "networking.k8s.io/v1" and kind == "Ingress":
            for i, entry in enumerate(_items(_get(spec, "tls"))):
                line, secret = _member(entry, "secretName")
                if target := _text(secret):
                    self.kube_ref(line, resource, f"spec.tls[{i}].secretName", namespace, "Secret", target)
        elif api in {"gateway.networking.k8s.io/v1", "gateway.networking.k8s.io/v1beta1",
                     "gateway.networking.k8s.io/v1alpha3"}:
            if kind == "Gateway":
                self._gateway(spec, resource, namespace)
            elif kind == "BackendTLSPolicy":
                self._backend(spec, resource, namespace)

    def _kube_material(self, doc: Node, kind: str, name: str, namespace: str) -> None:
        for section in ("data", "stringData" if kind == "Secret" else "binaryData"):
            mapping = _get(doc, section)
            for purpose, key in (("tls", "tls.crt"), ("ca", "ca.crt")):
                line, value = _member(mapping, key)
                if purpose == "tls" and (kind != "Secret" or _text(_get(doc, "type")) != "kubernetes.io/tls"):
                    continue
                record = (self.path, line)
                target = self.inventory._targets[(f"kube-{purpose}", namespace, kind, name)]
                if _text(value).strip() and record not in target:
                    target.append(record)
            if kind == "ConfigMap" and isinstance(mapping, MappingNode):
                for _, value in mapping.value:
                    if not isinstance(value, ScalarNode) or not _OPAQUE.search(value.value):
                        continue
                    if value.style in ("|", ">"):
                        last = value.end_mark.line + bool(value.end_mark.column)
                        for line in range(_line(value) + 1, min(last, len(self.lines)) + 1):
                            if _OPAQUE.search(self.lines[line - 1]):
                                self.handled_lines.add(line)
                    else:
                        self.handled_lines.add(_line(value))

    def _gateway(self, spec: Node | None, resource: str, namespace: str) -> None:
        for i, listener in enumerate(_items(_get(spec, "listeners"))):
            name, protocol = (_text(_get(listener, k)) for k in ("name", "protocol"))
            if not name or protocol not in {"HTTPS", "TLS"}:
                continue
            context = _get(listener, "tls")
            mode_line, mode_node = _member(context, "mode")
            mode = _text(mode_node)
            label = f"{resource}#{name}"
            prefix = f"spec.listeners[{i}].tls"
            if mode == "Passthrough" and protocol == "TLS":
                self.emit(mode_line, "kubernetes-tls", "Kubernetes-TLS-Policy", TlsPolicyEvidence(
                    label, f"{prefix}.mode", protocol, "declared", mode=mode,
                    reason="The listener passes through TLS and does not terminate it.",
                ))
            elif mode in {"", "Terminate"}:
                for j, entry in enumerate(_items(_get(context, "certificateRefs"))):
                    line, target = _member(entry, "name")
                    if certificate := _text(target):
                        self.kube_ref(
                            line, label, f"{prefix}.certificateRefs[{j}]", namespace,
                            _text(_get(entry, "kind")) or "Secret", certificate,
                            protocol=protocol, mode=mode or None,
                            target_namespace=_text(_get(entry, "namespace")) or None,
                            group=_text(_get(entry, "group")),
                        )

    def _backend(self, spec: Node | None, resource: str, namespace: str) -> None:
        validation = _get(spec, "validation")
        host_line, host = _member(validation, "hostname")
        hostname = _text(host)
        if not hostname:
            return
        targets = tuple(
            f"{_text(_get(item, 'kind'))}/{namespace}/{_text(_get(item, 'name'))}"
            for item in _items(_get(spec, "targetRefs"))
            if _text(_get(item, "kind")) and _text(_get(item, "name"))
        )
        trust = _text(_get(validation, "wellKnownCACertificates"))
        references = _items(_get(validation, "caCertificateRefs"))
        if trust and references:
            self.emit(host_line, "kubernetes-tls", "Kubernetes-TLS-Policy", TlsPolicyEvidence(
                resource, "spec.validation", "TLS", "unknown", validation_hostname=hostname,
                targets=targets, reason="Validation declares both system roots and explicit CA references.",
            ))
            return
        if trust:
            self.emit(host_line, "kubernetes-tls", "Kubernetes-TLS-Policy", TlsPolicyEvidence(
                resource, "spec.validation", "TLS", "declared", trust=trust,
                validation_hostname=hostname, targets=targets,
            ))
        for i, item in enumerate(references):
            line, entry = _member(item, "name")
            if name := _text(entry):
                self.kube_ref(
                    line, resource, f"spec.validation.caCertificateRefs[{i}]", namespace,
                    _text(_get(item, "kind")) or "ConfigMap", name, protocol="TLS",
                    group=_text(_get(item, "group")), validation_hostname=hostname, targets=targets,
                )

    def envoy(self, static: Node | None) -> None:
        for secret in _items(_get(static, "secrets")):
            name = _text(_get(secret, "name"))
            chain = _get(_get(secret, "tls_certificate"), "certificate_chain")
            if name and any(_text(_get(chain, field)) for field in ("filename", "inline_string", "inline_bytes")):
                self.inventory._targets[("envoy", self.path, "Secret", name)].append((self.path, _line(secret)))

        for listener in _items(_get(static, "listeners")):
            name = _text(_get(listener, "name"))
            if not name:
                continue
            chains = [(f"filter_chains[{i}]", chain) for i, chain in enumerate(_items(_get(listener, "filter_chains")))]
            default = _get(listener, "default_filter_chain")
            if default is not None:
                chains.append(("default_filter_chain", default))
            for label, chain in chains:
                socket = _get(chain, "transport_socket")
                config = _get(socket, "typed_config")
                if _text(_get(socket, "name")) != _TLS_SOCKET or _text(_get(config, "@type")) != _DOWNSTREAM:
                    continue
                line, context = _member(config, "common_tls_context")
                if not isinstance(context, MappingNode):
                    continue
                resource = f"Listener/{name}" if len(chains) == 1 else f"Listener/{name}#{label}"
                self._envoy_context(context, line, resource)

    def _envoy_context(self, context: Node, context_line: int, resource: str) -> None:
        prefix = "common_tls_context"
        params = _get(context, "tls_params")
        self._envoy_version(params, "tls_minimum_protocol_version", context_line, resource, minimum=True)
        if _get(params, "tls_maximum_protocol_version") is not None:
            self._envoy_version(params, "tls_maximum_protocol_version", context_line, resource, minimum=False)
        line, ciphers = _member(params, "cipher_suites")
        if line:
            self.handled_lines.add(line)
        for i, item in enumerate(_items(ciphers)):
            value = _text(item)
            if not value:
                continue
            item_line = _line(item)
            self.handled_lines.add(item_line)
            normalized = tls.suites_in(f"cipher_suites: [{value}]", ".yaml") if re.fullmatch(r"[A-Z0-9_-]+", value) else []
            suite = normalized[0] if len(normalized) == 1 else None
            status, weak = tls.suite_status(suite) if suite else (QuantumStatus.UNKNOWN, False)
            self.emit(item_line, "envoy-tls", suite or "Envoy-TLS-Policy", TlsPolicyEvidence(
                resource, f"{prefix}.tls_params.cipher_suites[{i}]", "TLS", "declared",
                policy=value, cipher_suite=suite,
            ), status, weak)

        line, configs = _member(context, "tls_certificate_sds_secret_configs")
        if line:
            self.handled_lines.add(line)
        for i, entry in enumerate(_items(configs)):
            name_line, node = _member(entry, "name")
            if not (name := _text(node)):
                continue
            # Keep the field location for the first reference and distinguish later entries.
            anchor = line if i == 0 else name_line
            self.handled_lines.add(name_line)
            local = _get(entry, "sds_config") is None
            evidence = TlsPolicyEvidence(
                resource, f"{prefix}.tls_certificate_sds_secret_configs[{i}]", "TLS", "unknown",
                reference=name, reference_resolution="unknown",
                reason="Static SDS secret was not found in this Envoy configuration." if local
                else "The external SDS source is outside checked-in listener resolution.",
            )
            finding = self.emit(anchor, "envoy-tls", "Envoy-TLS-Policy", evidence)
            if local:
                self.inventory._links.append((finding, ("envoy", self.path, "Secret", name), True))

    def _envoy_version(self, params: Node | None, key: str, fallback: int, resource: str, *, minimum: bool) -> None:
        line, node = _member(params, key)
        raw = _text(node)
        version = _ENV_VERSIONS.get(raw)
        if line:
            self.handled_lines.add(line)
        weak = version in {"TLSv1.0", "TLSv1.1"}
        self.emit(line or fallback, "envoy-tls", version.replace("TLSv", "TLS-") if version else "Envoy-TLS-Policy",
                  TlsPolicyEvidence(
                      resource, f"common_tls_context.tls_params.{key}", "TLS", "declared" if version else "unknown",
                      policy=raw or None,
                      minimum_tls_version=version if minimum else None,
                      maximum_tls_version=version if not minimum else None,
                      reason=None if version else "A TLS version is absent or automatic in the checked-in policy.",
                  ), QuantumStatus.WEAK if weak else QuantumStatus.UNKNOWN, weak)
