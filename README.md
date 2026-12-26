# ruggedx-triage-lookup

Shows the verdict [ruggedx Triage](https://ruggedx.si/triage.html) already has on an agent skill or an MCP package, beside
the result of a scanner you run yourself:

- NVIDIA SkillSpector
- Cisco skill-scanner
- Cisco mcp-scanner

It is a lookup only. It never uploads a file and never starts a scan. It is made by ruggedx; NVIDIA and Cisco have not
endorsed it and have no part in it.

One small Python package, Python 3.10 or later, no dependencies.

## Install

    pipx install ruggedx-triage-lookup

You need a free API key: <https://ruggedx.si/triage-account.html>. Give it in one of two ways:

    export RUGGEDX_API_KEY=...            # the environment

    mkdir -p ~/.config/ruggedx            # or a file only you can read (Linux, macOS)
    (umask 077; cat > ~/.config/ruggedx/triage-key)   # paste the key, Enter, Ctrl-D

A key file that others can read is refused. The key is never printed.

## Use

Run the scanner, save its JSON or SARIF report, then name what you scanned by its public name.

**SkillSpector**

    skillspector scan ./pdf --format json --output report.json
    ruggedx-lookup report.json --target github:OWNER/REPO/skills/pdf@COMMIT

**skill-scanner**

    skill-scanner scan ./pdf --format json --output-json report.json
    ruggedx-lookup report.json --target github:OWNER/REPO/skills/pdf@COMMIT

**mcp-scanner**

    mcp-scanner npm-scan @scope/name --version 1.2.3 --format raw > report.json    # needs a language model key of your own
    ruggedx-lookup report.json --target npm:@scope/name@1.2.3

    mcp-scanner --analyzers yara --format raw static --tools tools.json > report.json
    ruggedx-lookup report.json --target pypi:name==1.2.3

You see both results, one under the other:

    SkillSpector (its own result, unchanged)
      risk LOW (score 9), recommendation SAFE, 1 finding(s), highest MEDIUM

    ruggedx Triage (a separate lookup of an earlier scan)
      NOT CHECKED: GitHub skill OWNER/REPO/skills/pdf at 0123456789ab
        ruggedx Triage has no scan of it from the last 30 days. Not checked does not mean safe.

### Targets

| Target | |
|---|---|
| `npm:NAME@1.2.3` | an npm package; without a version, the worst rated recent one answers |
| `pypi:NAME==1.2.3` | a PyPI package, the same way |
| `github:OWNER/REPO/FOLDER@COMMIT` | the folder that holds SKILL.md; the full 40-digit commit, or none |
| `https://github.com/OWNER/REPO/tree/REF/FOLDER` | the same, as a link; a branch or tag name is not sent |

Repeat `--target` for more than one item. A local path is refused.

### Options

| Option | |
|---|---|
| `-o FILE` | also write the scanner's report with the lookup added: a second run in SARIF, a `ruggedx_triage` key in JSON |
| `--json` | print that combined report instead of text |
| `--from-report` | take the public name from the report. Works when SkillSpector scanned a GitHub link to a folder, or mcp-scanner's `--format raw` output names a package. SkillSpector's links name a branch, so that answer is not about one commit |
| `--fail-on malicious` or `--fail-on suspicious` | exit 1 at that verdict or worse |
| `--fail-if-unchecked` | exit 3 when something was not checked |
| `--dry-run` | show what would be sent; send nothing, use no lookup |
| `--timeout SECONDS` | for each lookup, 1 to 60 (default 10) |
| `--key-file FILE` | another key file |

Exit codes: 0 done, 1 `--fail-on` was reached, 2 it could not run, 3 not checked. An outage alone does not fail your build
unless you add `--fail-if-unchecked`. The scanner's own exit code is its own: check it too.

## What the answers mean

- **Malicious, suspicious, insecure, caution**: Triage's verdict, worst first.
- **Clean**: no Triage check found anything. That is evidence, not a guarantee.
- **Not checked**: no recent scan, no verdict, or no answer. It never means safe.

The lookup does not change the scanner's findings or severity. If the scanner warns and Triage says clean, the warning
still stands.

## What is sent

To `https://ruggedx.si`, over HTTPS, for each item:

- the package's registry, name and version; or the skill's GitHub owner, repository, folder and commit;
- your key, and this tool's name and version.

Nothing else: no file contents, no hashes, no local paths, nothing from the scanner's report. Redirects are not followed.
`--dry-run` shows the exact fields. The name of a private package or repository is still a name: do not look it up if it
must stay private.

Nothing is sent to NVIDIA or Cisco by this tool, and it contains no verdicts or detection rules. A report written with
`-o` contains Triage's verdict, so treat it like any other security report when you share it.

## In Python, with Cisco's libraries

Both Cisco scanners accept extra analysers from Python code (not from their command lines). SkillSpector has no such
place, so it uses `ruggedx-lookup` only.

    from skill_scanner import SkillScanner
    from ruggedx_triage_lookup.analyzers import add_to_skill_scanner

    with SkillScanner() as scanner:
        add_to_skill_scanner(scanner, "github:OWNER/REPO/skills/pdf@COMMIT")
        result = scanner.scan_skill("./pdf")

    from mcpscanner import Config, Scanner
    from ruggedx_triage_lookup.analyzers import mcp_scanner_analyzer

    config = Config()
    lookup = mcp_scanner_analyzer("npm:@scope/name@1.2.3", config)
    scanner = Scanner(config, custom_analyzers=[lookup])
    # after a scan: lookup.answer.word, lookup.answer.message

In skill-scanner the lookup is one more finding: malicious is critical, suspicious high, insecure medium, caution low;
clean and not checked are information only. In mcp-scanner malicious is high, suspicious medium, insecure low, caution
information; clean and not checked add no finding, because that scanner counts any finding as unsafe. Read
`lookup.answer` for those.

These scanners can pass findings to a language model service. The analysers refuse to look anything up when such a step is
switched on, so the verdict does not go there. Do not hand a finished result to a model step afterwards either. Run
`ruggedx-lookup` on the finished report instead.

## Limits

- The free key gives 10,000 lookups a month, 60 a minute at most. Each item is one lookup, found or not. For more, or to
  build verdicts into a product: sales@ruggedx.si.
- Answers come from scans of the last 30 days.
- A skill at the top level of a repository cannot be looked up; it must be in a folder.
- In a GitHub link, a branch name with a slash is read wrongly. Use the commit.
- You name the target; the tool cannot tell whether your local copy is the same as the public one.
- At most 50 targets in one run. Not covered: container images, remote MCP servers, private registries.

## Tests

    python -m unittest discover -s tests

They use a mock server on your own computer (needs `openssl`). The tests for the native analysers run when
`cisco-ai-skill-scanner` and `cisco-ai-mcp-scanner` are installed.

## Licence

Apache-2.0. NVIDIA and Cisco are trade marks of their owners, named here only to say what this tool works with.
