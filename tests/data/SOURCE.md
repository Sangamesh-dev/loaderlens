# tests/data provenance

- `sarif-schema-2.1.0.json`: the official OASIS SARIF 2.1.0 (errata 01) JSON schema, downloaded once on 2026-12-22 from
  https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
  sha256 `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` (112768 bytes).
  Used offline by `tests/test_report.py`; the test checks the hash before validating.
