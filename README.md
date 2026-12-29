# mavenvet

Static review of Maven `pom.xml` and `settings.xml` for supply-chain and
credential risks.

Maven builds pull code from repositories, resolve version ranges and read
credentials from `settings.xml`. `mavenvet` reads those files and reports plain
HTTP repositories, snapshot and floating versions, plaintext passwords,
unverified checksums, system-scope dependencies and unversioned plugins.

It is a single Python package with no dependencies beyond the standard library.

## Install

```bash
pip install .
```

Or run it from the source tree:

```bash
PYTHONPATH=src python3 -m mavenvet pom.xml
```

## Usage

```bash
mavenvet examples/pom.xml
mavenvet examples/settings.xml --format json
mavenvet ~/.m2/settings.xml --fail-on medium
mavenvet --list-rules
```

```
HIGH pom.xml internal http://maven.example.com/repo http-repository
       repository URL uses plain HTTP; artifacts can be tampered with in transit
MED  pom.xml internal                             checksum-policy-ignore
       checksum verification is ignored for this repository
MED  pom.xml org.example:widget                   snapshot-dependency
       dependency on a SNAPSHOT build; it can change without a version bump
...
summary: 1 high, 5 medium, 4 low in 1 file(s)
```

Options:

| Option | Description |
| --- | --- |
| `--format text\|json` | Output format (default `text`). |
| `--fail-on low\|medium\|high\|never` | Lowest severity that makes the exit code 1 (default `high`). |
| `--list-rules` | Print every rule id and severity, then exit. |

Directories are scanned for `pom.xml`, `settings.xml` and `*.pom` files, skipping
`target` and other build directories.

Exit codes: `0` no finding at or above `--fail-on`, `1` findings, `2` no
readable Maven files.

## Rules

| Rule | Severity | What it looks for |
| --- | --- | --- |
| `http-repository` | high | `repository`, `pluginRepository`, `mirror`, `site` or `snapshotRepository` URL starting with `http://`. |
| `plaintext-password` | high | `<password>` value that is not a `${property}` reference and not Maven-encrypted (`{...}`). |
| `snapshot-dependency` | medium | Dependency version ending in `-SNAPSHOT`. |
| `version-range-or-latest` | medium | `LATEST`, `RELEASE`, `1.+` or a version range such as `[1.0,2.0)`. |
| `checksum-policy-ignore` | medium | `<checksumPolicy>ignore</checksumPolicy>`. |
| `snapshot-repository-enabled` | medium | Repository with `<snapshots><enabled>true</enabled></snapshots>`. |
| `system-scope-dependency` | medium | Dependency with `<scope>system</scope>`. |
| `plugin-version-missing` | low | `<plugin>` without `<version>`. |
| `dependency-version-missing` | low | Dependency without `<version>` that is not managed in the same file's `dependencyManagement`. |
| `old-java-target` | low | `maven.compiler.source`, `target` or `release` at 8 or lower. |

## Limitations

`mavenvet` reads each file on its own. It does not resolve parent POMs from the
local repository or the network, so a dependency version managed by a parent
POM is reported as missing unless the same file manages it. Profiles are
inspected the same way as the main build.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT
