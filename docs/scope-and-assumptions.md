# Scope and Assumptions

## Target software

- **Product:** Orthanc DICOM server, official Docker image `orthancteam/orthanc`
- **Version analysed:** `orthancteam/orthanc:26.12.0`, digest `sha256:50c85939a9b4f5755d09f298e54cba420ec208cd21a5d95e1cb8adc76f181d86` (linux/amd64)

## Assumed intended use

> Storage, retrieval and transfer of diagnostic medical images (DICOM) within a hospital network, used by clinical staff to support diagnosis.

This is an **assumption made for this case study**, not a statement by the Orthanc project.
Whether PACS software qualifies as medical device software (MDSW), and in which class, depends on the manufacturer's intended purpose (EU: MDR 2017/745 and MDCG 2019-11; US: FD&C Act section 520(o)).

## System boundary

In scope:
- Orthanc server and the third-party components shipped in the Docker image
- Network interfaces: DICOM (port 4242), REST API / web UI (port 8042)

Out of scope:
- Imaging modalities, viewers, hospital network infrastructure
- Source-code review and penetration testing

## Ethical boundary

All analysis is performed on a local, isolated copy. No external or clinical systems are scanned or tested.
