# Sources of the bundled policy and ratings

The BSI TR-02102 policy (`scanner/shorsight/knowledge/data/policy_tr02102.json`) is encoded from
the official documents below; every entry's `reference` names the table or section it rests on.
The documents themselves are not redistributed here; read them at the BSI.

| Document | Version | Date | Used for |
|---|---|---|---|
| [BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile): Cryptographic Mechanisms, Recommendations and Key Lengths | 2026-01 | 2026-01-23 | allow-list, key sizes, parameter sets, transitions (Tables 2.1–2.7, 3.1–3.2, 4.1, 5.1–5.8, B.3) |
| [BSI TR-02102-2](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf?__blob=publicationFile): Use of TLS | 2026-01 | 2026-01-27 | TLS versions (Table 2), groups (Tables 6, 10), hybrid outlook |
| [BSI TR-02102-4](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-4.pdf?__blob=publicationFile): Use of SSH | 2026-01 | 2026-01-27 | SSH key exchange, hybrid outlook |
| [BSI: Hinweise zu aktuellen Entwicklungen um Classic McEliece](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Krypto/Hinweis_Classic_McEliece.pdf) ([press release](https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/Classic-McEliece_261001.html)) | | dated 2026-09-29, published 2026-10-01 | Classic McEliece: not for new systems |
| [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024): PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3 | | 2026-08 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 |
| [NIST FIPS 203, 204, 205](https://csrc.nist.gov/projects/post-quantum-cryptography) | | 2024-08-13 | ML-KEM, ML-DSA, SLH-DSA |
| [NIST IR 8545](https://csrc.nist.gov/pubs/ir/8545/final): status report on the fourth round | | 2025-03 | HQC selection |

The risk analysis rests on:

| Source | Used for |
|---|---|
| [BSI-Standard 200-3](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/BSI_Standards/standard_200_3.pdf?__blob=publicationFile): Risikoanalyse auf der Basis von IT-Grundschutz | the risk matrix (figure 3) |
| [BSI: Entwicklungsstand Quantencomputer](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/Studien/Quantencomputer/Entwicklungstand_QC_V_2_2.pdf?__blob=publicationFile), version 2.2 | the late case for the CRQC year, 2040 (15 years from 2025) |
| [Cloudflare post-quantum roadmap](https://blog.cloudflare.com/post-quantum-roadmap/) | the early case for signatures, 2030 |

All three years are assumptions, not predictions, and can be changed in `governance.json`.
