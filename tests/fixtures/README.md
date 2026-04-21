These fixtures are synthetic and safe.

- `safe/` contains deterministic benign inputs used by automated tests.
- `suspicious/` contains controlled non-malicious samples that trigger heuristics or YARA rules.
- `suspicious/*.ps1` covers encoded command, download cradle, and obfuscation-style PowerShell patterns.
- `archives/` contains synthetic but safe ZIP fixtures used for archive scanning tests, including stored, deflated, encrypted, and nested containers.
- `iocs/` contains deterministic IOC lists for parser and matching tests.
