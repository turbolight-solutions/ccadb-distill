# ccadb-distill

ccadb-distill publishes one CSV file with every CA certificate record from the
[Common CA Database (CCADB)](https://www.ccadb.org/). Each row includes the certificate itself (PEM)
and the trust settings of each root program: Apple, Chrome, Microsoft and Mozilla.

> [!WARNING]
> **This is not a trust store.** The file describes CCADB's records. Do not install it as a list of
> trusted roots. CCADB warns that reusing a root program's list for other purposes has security and
> compatibility risks.

## Get the data

| Where | What you get |
| --- | --- |
| [Latest release](../../releases/latest) | `ccadb-distill.csv`, a gzipped copy, `README.md`, `LICENSE` and `raw-sources.tar.gz` (the CCADB downloads used for the build) |
| [All releases](../../releases) | One release for each day the data changed, tagged `data-YYYYMMDD` |
| [`data` branch](../../tree/data) | The latest CSV. Its Git history shows every change. |

### How often it updates

- A new build runs every day.
- A new release is published only when the CSV changes.
- If the data changes more than once in a day, later releases get a suffix: `data-YYYYMMDD-2`.

### Quality checks

A build is published only if it passes these checks:

| Check | Rule |
| --- | --- |
| Size | The file has at most 2% fewer rows than the previous release. |
| PEM coverage | At least 99.5% of rows have a certificate. |
| Root store reports | Every root store report matches at least one root in the file. |
| Status agreement | At most 5 rows have a `status-mismatch` anomaly. |

## File format

| Property | Value |
| --- | --- |
| Format | CSV with a header row, UTF-8, `\n` line endings |
| Rows | One row for each CCADB certificate record (about 10,500) |
| Columns | 124 |
| Order | Sorted by `SHA-256 Fingerprint`, then `Salesforce Record ID` |
| Dates | `YYYY-MM-DD` |
| Timestamps | `YYYY-MM-DDTHH:MM:SSZ` (UTC) |
| True or false | `True` / `False` in the added columns |
| Lists | Items separated by `;`, without spaces |
| Empty cell | No value |

## Columns

### CCADB columns (89)

The first 89 columns are CCADB's **All Certificate Information (V5)** report. They have the same
names and the same order. The values are CCADB's, with one change: dates use `YYYY-MM-DD` instead of
`YYYY.MM.DD`.

See [CCADB's resources](https://www.ccadb.org/resources) for what these columns mean.

### Certificate columns

| Column | Description |
| --- | --- |
| `X.509 Certificate (PEM)` | The certificate in PEM format. It always matches the row's `SHA-256 Fingerprint`. Empty if CCADB has no PEM for it. |
| `PEM Source` | `ccadb-year-report` if the PEM came from CCADB, or `missing`. |
| `Records With Same Fingerprint` | How many CCADB records describe this certificate. Usually `1`. |
| `Record Source` | Which CCADB source supplied the row's CCADB columns: `v5` (the V5 report) or `api` (the AllCertificateRecords API). |
| `Verified Issuer SHA-256 Fingerprints` | Certificates in the file that issued this one. See [Verified issuers](#verified-issuers). |

### Root program columns

These columns are filled for **root certificates only**. They are empty for intermediates.

| Program | Column | Description |
| --- | --- | --- |
| Apple | `Apple Trust Bits` | Apple's trust bits, for example `clientAuth;serverAuth`. |
| | `Apple Use Cases` | The Apple root store reports that list this root, for example `TLS Server Authentication;S/MIME`. |
| | `Apple EV Enabled` | `True` if Apple enables this root for EV. |
| | `Apple Applied Constraints` | Constraints Apple applies to this root. |
| Chrome | `Chrome Use Cases` | The Chrome root store reports that list this root. |
| | `Chrome EV Enabled` | `True` if Chrome enables this root for EV. |
| | `Chrome SCT Not After (UTC)` | Chrome does not trust certificates from this root with SCTs dated after this time. |
| | `Chrome Permitted DNS Names` | DNS names Chrome allows this root to issue for. |
| Microsoft | `Microsoft EKUs` | The extended key usages Microsoft trusts this root for. |
| | `Microsoft Use Cases` | The Microsoft root store reports that list this root. |
| | `Microsoft EV Enabled` | `True` if Microsoft enables this root for EV. |
| | `Microsoft Not Before Date` | Microsoft does not trust certificates from this root issued after this date, for the EKUs in the next column. |
| | `Microsoft Not Before EKUs` | The EKUs that `Microsoft Not Before Date` applies to. |
| | `Microsoft Disallowed EKUs` | EKUs Microsoft no longer trusts this root for. |
| | `Microsoft Disabled Date` | The date Microsoft disabled this root. |
| | `Microsoft TLD Restriction` | Top-level domains Microsoft limits this root to. |
| Mozilla | `Mozilla Trust Bits` | Mozilla's trust bits. |
| | `Mozilla Use Cases` | The Mozilla root store reports that list this root. |
| | `Mozilla EV Policy OIDs` | The EV policy OIDs Mozilla accepts from this root. |
| | `Mozilla Distrust TLS After` | Mozilla does not trust TLS certificates from this root issued after this date. |
| | `Mozilla Distrust S/MIME After` | Mozilla does not trust S/MIME certificates from this root issued after this date. |
| | `Mozilla Applied Constraints` | Constraints Mozilla applies to this root. |

All values come from CCADB. An empty `Use Cases` column means that program's reports do not list
the root.

### Inclusion request columns

These columns show which root programs a CA has asked to include the root. They are filled for
**root certificates only**.

| Column | Description |
| --- | --- |
| `Apple Inclusion Requested` | `True` if CCADB lists a request to Apple for this root. |
| `Chrome Inclusion Requested` | `True` if CCADB lists a request to Chrome for this root. |
| `Microsoft Inclusion Requested` | `True` if CCADB lists a request to Microsoft for this root. |
| `Mozilla Inclusion Requested` | `True` if CCADB lists a request to Mozilla for this root. |
| `Inclusion Request Use Cases` | The uses the CA intends for this root, for example `Client Authentication 1.3.6.1.5.5.7.3.2;Server Authentication (TLS) 1.3.6.1.5.5.7.3.1`. Empty if CCADB lists none. |
| `Inclusion Request Case Numbers` | The CCADB case numbers of the requests, for example `00002207;00002651`. The zeros at the start are part of the number. |

Keep in mind:

- A request does not mean the root is new. Some roots with a request are already included.
- To find roots that are waiting for a program, look for `True` here and `Not Included` in that
  program's status column. For example, `Apple Inclusion Requested` and `Apple Status`.
- If a root has more than one request, the columns combine them.

### Build columns

| Column | Description |
| --- | --- |
| `EV As Of` | The date the row's current EV values first appeared. It changes only when the EV values change. |
| `Anomalies` | Problems found in the row, separated by `;`. Empty if there are none. See [Anomalies](#anomalies). |

## Verified issuers

The `Verified Issuer SHA-256 Fingerprints` column lists every certificate in the file that issued
this certificate. A certificate is listed when all three conditions are true:

| Condition | Meaning |
| --- | --- |
| Names match | Its subject name matches this certificate's issuer name. Letter case is ignored. |
| Signature verifies | Its public key verifies this certificate's signature. |
| Dates overlap | The two certificates were valid at the same time at some point. |

Keep in mind:

- A certificate can have more than one issuer, for example when a CA has cross-certificates.
- A self-signed root does not list itself.
- This is not full path validation. Constraints, key usage and revocation are not checked.
- CCADB's own `Parent SHA-256 Fingerprint` column is not changed.

## Anomalies

The `Anomalies` column flags rows that need attention. A row can have more than one anomaly.

### Record anomalies

| Anomaly | Meaning |
| --- | --- |
| `missing-pem` | CCADB has no PEM for this certificate. |
| `duplicate-fingerprint` | More than one CCADB record describes this certificate. |
| `status-mismatch` | CCADB's included-roots report gives a different root store status than this row. |
| `restriction-mismatch` | One program's reports give different restrictions for this root. The file keeps one value and prefers the TLS server authentication report. |

### Source comparison anomalies

CCADB publishes certificate records in two ways: the V5 report and the AllCertificateRecords API.
When both are available, the build compares them.

| Anomaly | Meaning |
| --- | --- |
| `api-v5-diff:<column>` | The API and the V5 report disagree on this column. The file keeps the V5 value. |
| `api-v5-diff:only-in-api` | The record is in the API but not in the V5 report. |
| `api-v5-diff:only-in-v5` | The record is in the V5 report but not in the API. |

> [!NOTE]
> For roots, `CA Document Repository` and `Policy Documentation` are not compared. In the V5
> report these columns hold the CA owner's values. In the API they hold the root's own values.

### Issuer anomalies

| Anomaly | Meaning |
| --- | --- |
| `unparseable-certificate` | The PEM is not a valid X.509 certificate. |
| `unverifiable-signature` | A possible issuer exists, but the signature uses an algorithm that is not checked, such as MD2 or MD5. |
| `nonstandard-signature-encoding` | The signature is valid but encoded in a non-standard way that strict software rejects. The issuer is still listed. |
| `issuer-not-found` | The certificate is not self-signed, and no certificate in the file issued it. |
| `parent-not-verified` | The parent that CCADB records for this certificate did not issue it. |
| `issuer-name-mismatch` | The parent's key signed this certificate, but the names do not match. The parent is not listed as an issuer. |

## Build it yourself

You need [Rust](https://www.rust-lang.org/tools/install).

```sh
cargo build --release
./target/release/ccadb-distill run --raw-dir raw --out out --api daily --records v5
```

To compare with a previous release, add `--previous <folder>` with the folder that holds its
`ccadb-distill.csv`.

| Command | What it does | Uses the network |
| --- | --- | --- |
| `fetch` | Downloads all CCADB sources into `--raw-dir` | Yes |
| `build` | Builds the CSV from the downloads into `--out` | No |
| `validate` | Runs the quality checks on `--out` | No |
| `run` | Runs `fetch`, `build` and `validate` in order | Yes |

| Option | Values | Default |
| --- | --- | --- |
| `--api` | `off`, `weekly` (Mondays, UTC) or `daily`: when to download from the API | `off` |
| `--records` | `auto`, `api` or `v5`: which source supplies the CCADB columns | `auto` |
| `--max-shrink` | The largest row-count drop allowed, for example `2%` | `2%` |
| `--user-agent` | The User-Agent sent to CCADB | `ccadb-distill/<version>` |
| `--clean` | Empties `--raw-dir` before downloading | — |

## License

| Part | License |
| --- | --- |
| Data | CCADB data is used under [CDLA-Permissive-2.0](https://cdla.dev/permissive-2-0/), following the [CCADB Data Usage Terms](https://www.ccadb.org/rootstores/usage). Each release includes the license text. |
| Code | MIT or Apache-2.0, at your option. |

This project is not affiliated with or endorsed by CCADB or any root program.
