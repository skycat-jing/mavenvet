"""Rules for mavenvet: review Maven pom.xml and settings.xml for risky settings."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Tuple

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "http-repository": "high",
    "plaintext-password": "high",
    "snapshot-dependency": "medium",
    "version-range-or-latest": "medium",
    "checksum-policy-ignore": "medium",
    "snapshot-repository-enabled": "medium",
    "system-scope-dependency": "medium",
    "plugin-version-missing": "low",
    "dependency-version-missing": "low",
    "old-java-target": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

REPOSITORY_TAGS = {"repository", "pluginRepository", "mirror", "site", "snapshotRepository"}
JAVA_PROPERTIES = {"maven.compiler.source", "maven.compiler.target", "maven.compiler.release"}
OLD_JAVA_LIMIT = 8


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, object]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "source": self.source,
            "subject": self.subject,
            "message": self.message,
        }


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.rule, f.subject))


def _finding(rule: str, message: str, subject: str = "") -> Finding:
    return Finding(rule, RULE_SEVERITY[rule], message, subject)


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def child_text(element: Optional[ET.Element], name: str) -> Optional[str]:
    if element is None:
        return None
    for child in element:
        if local(child.tag) == name:
            return (child.text or "").strip()
    return None


def has_child(element: ET.Element, name: str) -> bool:
    return any(local(child.tag) == name for child in element)


def _label(element: Optional[ET.Element]) -> str:
    if element is None:
        return ""
    artifact = child_text(element, "artifactId")
    if artifact:
        group = child_text(element, "groupId")
        return f"{group}:{artifact}" if group else artifact
    identifier = child_text(element, "id")
    if identifier:
        return identifier
    return local(element.tag)


def _walk(element: ET.Element, parent: Optional[ET.Element], ancestors: List[str]) -> Iterator[Tuple[ET.Element, Optional[ET.Element], List[str]]]:
    yield element, parent, ancestors
    for child in element:
        yield from _walk(child, element, ancestors + [local(element.tag)])


def parse_xml(text: str) -> ET.Element:
    return ET.fromstring(text)


def _managed_dependencies(root: ET.Element) -> set:
    managed = set()
    for element, parent, ancestors in _walk(root, None, []):
        if local(element.tag) == "dependency" and "dependencyManagement" in ancestors:
            managed.add(_label(element))
    return managed


def analyse(root: ET.Element) -> List[Finding]:
    findings: List[Finding] = []
    managed = _managed_dependencies(root)

    for element, parent, ancestors in _walk(root, None, []):
        tag = local(element.tag)
        text = (element.text or "").strip()
        parent_tag = local(parent.tag) if parent is not None else ""

        if tag == "url" and parent_tag in REPOSITORY_TAGS and text.lower().startswith("http://"):
            findings.append(
                _finding("http-repository", "repository URL uses plain HTTP; artifacts can be tampered with in transit", f"{_label(parent)} {text}")
            )

        if tag == "password" and text and not text.startswith("${") and not text.startswith("{"):
            findings.append(
                _finding("plaintext-password", "credential is stored in plain text; use Maven password encryption or a vault", _label(parent) or "password")
            )

        if tag == "checksumPolicy" and text.lower() == "ignore":
            findings.append(_finding("checksum-policy-ignore", "checksum verification is ignored for this repository", _label(parent)))

        if tag == "snapshots" and parent_tag in REPOSITORY_TAGS:
            enabled = child_text(element, "enabled")
            if enabled is not None and enabled.lower() == "true":
                findings.append(
                    _finding(
                        "snapshot-repository-enabled",
                        "repository accepts snapshot artifacts; unreviewed builds can replace released versions",
                        _label(parent),
                    )
                )

        if tag == "version" and text:
            upper = text.upper()
            if upper in ("LATEST", "RELEASE") or text.startswith("[") or text.startswith("(") or "+" in text:
                owner = _label(parent) if parent_tag in ("dependency", "plugin", "parent", "extension") else (parent_tag or "version")
                findings.append(_finding("version-range-or-latest", f"version '{text}' is a range or moving target; pin an exact release", owner))

        if tag == "dependency":
            version = child_text(element, "version")
            scope = child_text(element, "scope")
            label = _label(element)
            if version and version.upper().endswith("-SNAPSHOT"):
                findings.append(_finding("snapshot-dependency", "dependency on a SNAPSHOT build; it can change without a version bump", label))
            if scope and scope.lower() == "system":
                findings.append(
                    _finding("system-scope-dependency", "system scope depends on a local file path; the build breaks on other machines", label)
                )
            if "dependencyManagement" not in ancestors and not version and label not in managed:
                findings.append(
                    _finding("dependency-version-missing", "dependency has no version; the build depends on a parent or local repository state", label)
                )

        if tag == "plugin" and not has_child(element, "version"):
            findings.append(_finding("plugin-version-missing", "plugin has no version; the build picks whatever the Maven default is", _label(element)))

        if tag in JAVA_PROPERTIES and text.isdigit() and int(text) <= OLD_JAVA_LIMIT:
            findings.append(
                _finding("old-java-target", f"{tag} is {text}; Java 8 and older no longer receive public security updates", f"{tag}={text}")
            )

    return findings
