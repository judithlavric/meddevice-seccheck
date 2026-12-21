# Patient-Risk Prioritization: Results for Orthanc 26.12.0

Full ranked list: [`results/orthanc-26.12.0.prioritized.csv`](../results/orthanc-26.12.0.prioritized.csv).
Generated summary: [`results/orthanc-26.12.0.prioritized.md`](../results/orthanc-26.12.0.prioritized.md).
Method: [`prioritization-method.md`](prioritization-method.md).

## Headline

200 distinct findings (from 565 scanner matches) were reduced to **13 P1** and **4 P2** findings, about 9% of the list.

| Scanner severity | P1 | P2 | P3 | P4 | Total |
|---|---|---|---|---|---|
| High | 0 | 0 | 0 | 1 | 1 |
| Medium | 5 | 4 | 68 | 104 | 181 |
| Low | 8 | 0 | 2 | 7 | 17 |
| Negligible | 0 | 0 | 1 | 0 | 1 |

## What changed compared with scanner severity

- **The only High finding drops to P4.** CVE-2026-150246 affects the user account tools (`shadow`: `passwd`, `login.defs`). The container has no interactive login, so exploitation needs prior access, and the medical function is not directly affected.
- **Network-facing and image-decoding components move up.** All P1 findings are in components that an attacker can reach from outside: the embedded web server (CivetWeb), the HTTP client (curl) and the JPEG / JPEG 2000 decoders that process pixel data of received DICOM files.
- **8 Low findings become P1.** They are in JPEG decoders (`libjpeg6b`, `libjpeg-turbo`, `openjpeg2`) with comparatively high EPSS percentiles.

## Critical review of the result

The Low -> P1 shift needs manual confirmation before anyone acts on it:

1. The context file rates JPEG decoders at clinical impact 5 (integrity), assuming a decoding flaw could alter a displayed diagnostic image. Many decoder vulnerabilities only cause a crash (availability, impact 4) or affect command-line tools of the library rather than the decoding code Orthanc uses. The model cannot tell these apart because impact is assigned per component (see limitations in the method).
2. It has not yet been verified which of the two JPEG libraries Orthanc actually loads.

This is the intended role of the tool: it produces a short, reasoned triage queue. Each P1 item is then reviewed manually and the outcome recorded (for example as a VEX statement: affected / not affected, with justification).

## Next steps

- Manual triage of the 13 P1 findings, recorded as VEX.
- Verify runtime reachability of components in a running container.
- Refine clinical impact per vulnerability using CWE / CVSS impact metrics.
