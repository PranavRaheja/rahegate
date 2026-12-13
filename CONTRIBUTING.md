# Contributing

Please add tests for every detection and remediation rule. Security-changing operations must never be introduced without explicit policy control, operator approval, dry-run/read-back verification, rollback guidance, and an updated threat model. Do not add real credentials or private customer data to fixtures. Test with `PYTHONPATH=src python -m pytest`. Keep current finding schema backwards compatible or document migrations.
