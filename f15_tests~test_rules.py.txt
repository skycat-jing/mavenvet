import unittest
import xml.etree.ElementTree as ET

from mavenvet.rules import analyse

HEADER = '<?xml version="1.0"?>\n'


def rules_of(xml):
    return [f.rule for f in analyse(ET.fromstring(HEADER + xml))]


def pom(body):
    return f'<project xmlns="http://maven.apache.org/POM/4.0.0">{body}</project>'


def settings(body):
    return f'<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">{body}</settings>'


class RulesTest(unittest.TestCase):
    def test_clean_pom(self):
        xml = pom(
            "<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency></dependencies>"
            '<build><plugins><plugin><artifactId>p</artifactId><version>1.0</version></plugin></plugins></build>'
        )
        self.assertEqual(rules_of(xml), [])

    def test_http_repository(self):
        xml = pom("<repositories><repository><id>r</id><url>http://repo.example.com</url></repository></repositories>")
        self.assertIn("http-repository", rules_of(xml))

    def test_https_repository_ok(self):
        xml = pom("<repositories><repository><id>r</id><url>https://repo.example.com</url></repository></repositories>")
        self.assertNotIn("http-repository", rules_of(xml))

    def test_settings_mirror_http(self):
        xml = settings("<mirrors><mirror><id>m</id><url>http://mirror.example.com</url></mirror></mirrors>")
        self.assertIn("http-repository", rules_of(xml))

    def test_plaintext_password(self):
        xml = settings("<servers><server><id>s</id><password>hunter2pass</password></server></servers>")
        findings = analyse(ET.fromstring(HEADER + xml))
        self.assertEqual([f.rule for f in findings], ["plaintext-password"])
        self.assertEqual(findings[0].subject, "s")

    def test_encrypted_password_ok(self):
        xml = settings("<servers><server><id>s</id><password>{abcDEF123=}</password></server></servers>")
        self.assertNotIn("plaintext-password", rules_of(xml))

    def test_property_password_ok(self):
        xml = settings("<servers><server><id>s</id><password>${env.REPO_PASSWORD}</password></server></servers>")
        self.assertNotIn("plaintext-password", rules_of(xml))

    def test_snapshot_dependency(self):
        xml = pom("<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>2.0-SNAPSHOT</version></dependency></dependencies>")
        self.assertIn("snapshot-dependency", rules_of(xml))

    def test_version_latest(self):
        xml = pom("<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>LATEST</version></dependency></dependencies>")
        self.assertIn("version-range-or-latest", rules_of(xml))

    def test_version_range(self):
        xml = pom("<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>[1.0,2.0)</version></dependency></dependencies>")
        self.assertIn("version-range-or-latest", rules_of(xml))

    def test_version_wildcard(self):
        xml = pom("<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.+</version></dependency></dependencies>")
        self.assertIn("version-range-or-latest", rules_of(xml))

    def test_pinned_version_ok(self):
        xml = pom("<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.2.3</version></dependency></dependencies>")
        self.assertNotIn("version-range-or-latest", rules_of(xml))

    def test_checksum_policy_ignore(self):
        xml = pom("<repositories><repository><id>r</id><checksumPolicy>ignore</checksumPolicy></repository></repositories>")
        self.assertIn("checksum-policy-ignore", rules_of(xml))

    def test_checksum_policy_fail_ok(self):
        xml = pom("<repositories><repository><id>r</id><checksumPolicy>fail</checksumPolicy></repository></repositories>")
        self.assertNotIn("checksum-policy-ignore", rules_of(xml))

    def test_snapshot_repository_enabled(self):
        xml = pom("<repositories><repository><id>r</id><snapshots><enabled>true</enabled></snapshots></repository></repositories>")
        self.assertIn("snapshot-repository-enabled", rules_of(xml))

    def test_snapshot_repository_disabled_ok(self):
        xml = pom("<repositories><repository><id>r</id><snapshots><enabled>false</enabled></snapshots></repository></repositories>")
        self.assertNotIn("snapshot-repository-enabled", rules_of(xml))

    def test_system_scope(self):
        xml = pom("<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1</version><scope>system</scope></dependency></dependencies>")
        self.assertIn("system-scope-dependency", rules_of(xml))

    def test_dependency_without_version(self):
        xml = pom("<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId></dependency></dependencies>")
        self.assertIn("dependency-version-missing", rules_of(xml))

    def test_managed_dependency_ok(self):
        xml = pom(
            "<dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency></dependencies></dependencyManagement>"
            "<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId></dependency></dependencies>"
        )
        self.assertNotIn("dependency-version-missing", rules_of(xml))

    def test_plugin_without_version(self):
        xml = pom("<build><plugins><plugin><artifactId>p</artifactId></plugin></plugins></build>")
        self.assertIn("plugin-version-missing", rules_of(xml))

    def test_plugin_with_version_ok(self):
        xml = pom("<build><plugins><plugin><artifactId>p</artifactId><version>1.0</version></plugin></plugins></build>")
        self.assertNotIn("plugin-version-missing", rules_of(xml))

    def test_old_java_source(self):
        xml = pom("<properties><maven.compiler.source>8</maven.compiler.source></properties>")
        self.assertIn("old-java-target", rules_of(xml))

    def test_java_17_ok(self):
        xml = pom("<properties><maven.compiler.release>17</maven.compiler.release></properties>")
        self.assertNotIn("old-java-target", rules_of(xml))

    def test_java_7_flagged(self):
        xml = pom("<properties><maven.compiler.target>7</maven.compiler.target></properties>")
        self.assertIn("old-java-target", rules_of(xml))

    def test_severity_levels(self):
        xml = pom("<repositories><repository><id>r</id><url>http://x</url></repository></repositories>")
        findings = analyse(ET.fromstring(HEADER + xml))
        self.assertEqual(findings[0].severity, "high")


if __name__ == "__main__":
    unittest.main()
