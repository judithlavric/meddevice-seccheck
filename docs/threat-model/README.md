# Threat Model (STRIDE): Orthanc as a hospital mini-PACS

Status: **Part 1 of 2** — system description and data flow diagram. Part 2: [STRIDE analysis and mitigations](stride-analysis.md).

## 1. Why a threat model

A vulnerability scan only finds *known* flaws in *listed* components. A threat model asks a different question: *how could this system be attacked by design, even with fully patched components?*
The FDA premarket cybersecurity guidance (27 June 2025) expects threat modeling as part of a premarket submission, and it is the basis for selecting security controls.

## 2. System and assumptions

| Item | Value |
|---|---|
| Product | Orthanc 26.12.0, Docker image `orthancteam/orthanc` (see [`../scope-and-assumptions.md`](../scope-and-assumptions.md)) |
| Assumed intended use | Store, retrieve and transfer diagnostic images within a hospital network |
| Deployment assumed | One container in the hospital network, default configuration of the image, no reverse proxy |

Configuration facts used below (sources at the end):

| Setting | Default in this image | Security meaning |
|---|---|---|
| HTTP port 8042 (REST API + web UI) | reachable from the network (`RemoteAccessAllowed: true`) | API and UI exposed to the whole hospital network |
| HTTP authentication | enabled (`AuthenticationEnabled: true`), HTTP Basic | passwords sent in every request; readable unless HTTPS is used |
| HTTPS | not configured by default *(to verify)* | credentials and images in clear text on the network |
| DICOM port 4242 | open | the DICOM protocol has no user authentication; trust is based on AE titles and, optionally, IP addresses |
| DICOM from unknown senders | C-ECHO and C-STORE **accepted**, C-FIND and C-MOVE blocked | any device on the network can push images into the archive |
| DICOM TLS | not configured by default *(to verify)* | images and patient data in clear text |
| Plugins enabled by default | GDCM (image decoding), Orthanc Explorer 2 (web UI) | additional parsing and web attack surface |
| Lua scripting via REST (`/tools/execute-script`) | disabled (`ExecuteLuaEnabled: false`) | if enabled, an authenticated user can run system commands |
| Storage | DICOM files in `/var/lib/orthanc/db` | |
| Index database | SQLite *(Orthanc core default; to verify for this image)* | links patients, studies and files |

## 3. Data flow diagram

```mermaid
flowchart LR
    subgraph HN["Hospital network (TB1)"]
        MOD["Imaging modality<br/>CT / MR / X-ray"]
        WS["Radiologist workstation<br/>web browser / viewer"]
        PEER["Other DICOM node<br/>PACS, workstation"]
        ADM["Administrator"]
    end

    subgraph CT["Orthanc container (TB2)"]
        DICOM(("DICOM server<br/>port 4242"))
        HTTP(("HTTP server + REST API<br/>CivetWeb, port 8042"))
        DEC(("Image decoding<br/>GDCM, JPEG, JPEG 2000"))
        UI(("Web UI<br/>Orthanc Explorer 2"))
        IDX[("Index DB<br/>SQLite")]
        STO[("DICOM file storage<br/>/var/lib/orthanc/db")]
    end

    subgraph HOST["Host / orchestration (TB3)"]
        CFG[("Configuration<br/>JSON, env vars, credentials")]
    end

    MOD -- "DF1 C-STORE images<br/>clear text, no user auth" --> DICOM
    PEER -- "DF2 C-STORE / C-FIND / C-MOVE" --> DICOM
    DICOM -- "DF3 C-STORE send" --> PEER
    WS -- "DF4 HTTP Basic auth<br/>REST calls, uploads, deletes" --> HTTP
    HTTP -- "DF5 images, metadata, rendered previews" --> WS
    ADM -- "DF6 admin REST calls" --> HTTP
    HTTP --- UI
    DICOM -- "DF7 store" --> STO
    DICOM -- "DF8 index" --> IDX
    HTTP -- "DF9 read / write / delete" --> STO
    HTTP -- "DF10 query / update" --> IDX
    HTTP -- "DF11 decode for preview" --> DEC
    DEC -- "DF12 read pixel data" --> STO
    CFG -- "DF13 load at start-up" --> HTTP
    CFG -- "DF13 load at start-up" --> DICOM
```

*Mermaid renders directly on GitHub. Circles are processes, cylinders are data stores, boxes outside the container are external entities.*

### Trust boundaries

| ID | Boundary | Why it matters |
|---|---|---|
| TB1 | Hospital network → Orthanc container | Everything crossing it is untrusted input: DICOM files and HTTP requests from devices Orthanc does not control. Hospital networks are flat in many organisations, so "internal" does not mean "trusted". |
| TB2 | Orthanc processes → storage | Images and index must stay consistent; whoever can write here can change diagnoses without passing any application check. |
| TB3 | Host / orchestration → container | Configuration contains user passwords and decides which security features are on. |

## 4. Assets and what their loss means for the patient

| Asset | Security property | Clinical consequence if lost |
|---|---|---|
| Pixel data of diagnostic images | Integrity | Manipulated or corrupted image → misdiagnosis |
| Patient ↔ study mapping (index DB, DICOM tags) | Integrity | Images attached to the wrong patient → wrong treatment |
| Availability of the archive | Availability | Images not available during diagnosis or surgery → delayed treatment |
| Patient identity and findings in DICOM headers | Confidentiality | Privacy breach (GDPR / HIPAA), no direct physical harm |
| Credentials and configuration | Integrity, confidentiality | Gateway to all of the above |

The same mapping drives the clinical impact levels used in the prioritization tool ([`../prioritization-method.md`](../prioritization-method.md)).

## 5. Entry points

| Entry point | Data flows | Reached from | Authentication |
|---|---|---|---|
| DICOM port 4242 | DF1, DF2 | Any host in the hospital network | AE title only (C-STORE from unknown senders accepted) |
| REST API port 8042 | DF4, DF6 | Any host in the hospital network | HTTP Basic, no TLS by default |
| Web UI (Orthanc Explorer 2) | DF4, DF5 | Browser | Same as REST API |
| DICOM file content | DF1, DF2, DF4 (upload) | Whoever can send a file | None: content is parsed and decoded (DF11, DF12) |
| Configuration | DF13 | Host administrator | Host access |

## Sources

- Orthanc Book, "orthancteam/orthanc Docker images": https://orthanc.uclouvain.be/book/users/docker-orthancteam.html (non-standard defaults of the image, plugins enabled by default)
- Orthanc Book, "Securing Orthanc": https://orthanc.uclouvain.be/book/faq/security.html (DICOM defaults for unknown modalities, `/tools/execute-script`, hardening options)
- FDA, "Cybersecurity in Medical Devices: Quality System Considerations and Content of Premarket Submissions", final guidance, 27 June 2025
