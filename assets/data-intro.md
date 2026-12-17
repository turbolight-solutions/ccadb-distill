`ccadb-distill.csv` lists every CA certificate record in the
[Common CA Database (CCADB)](https://www.ccadb.org/). Each row includes the certificate (PEM) and
the trust settings of each root program.

| | |
| --- | --- |
| Updated | Daily. A new [release](../../releases) is published when the data changes. |
| Columns | See [Columns](../../tree/main#columns) and [Anomalies](../../tree/main#anomalies). |
| Raw downloads | Each release includes the CCADB files used for the build. |

> [!WARNING]
> **This is not a trust store.** The file describes CCADB's records. Do not install it as a list of
> trusted roots. CCADB warns that reusing a root program's list for other purposes has security and
> compatibility risks.
