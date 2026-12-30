# Test fixtures

`raw/` is a trimmed copy of real CCADB downloads in the layout `ccadb-distill fetch` writes.
The reports were downloaded on 2026-12-10; the API page on the same day (decade 2010s, page 1,
all field sets). Rows were filtered, never edited:

- `v5/v5.csv`: 12 records, chosen so every root store report lists at least one fixture root.
  They include a duplicate fingerprint (Certum Trusted Network CA 2, recorded as root and
  intermediate) and records the fixture API pages don't contain (`api-v5-diff:only-in-v5`).
- `api/`: 9 records from the real API page, split into two pages of the 2010s decade to
  exercise pagination. AC CAMERFIRMA - 2016 is only in the API. Other decades are empty pages.
- `pem/`: each year report keeps only fixture fingerprints. `2013.csv` keeps none, so
  Actalis Authentication CA G2 (2013) has no PEM.
- `trust-bits/` and `root-store/`: only the fixture roots' rows.
- `inclusion-requests/`: 4 rows, downloaded on 2026-12-30. One root has three cases and one has a
  single case with several use cases. Neither root is in the other fixtures.

`certs/cca-india-2015-spl.pem` is the CCA India 2015 SPL root from CCADB. Its self-signature is valid
but its PKCS#1 DigestInfo omits the NULL hash parameters, which exercises
`nonstandard-signature-encoding`.

The `.meta.json` files carry each body's real URL and SHA-256. Fetch times are set to a Monday
(2026-12-07) so the run looks like a weekly API day.
