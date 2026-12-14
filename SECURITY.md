# Security policy

archwarden runs with elevated privileges and parses untrusted files, so
security bugs in it matter.

- **Vulnerabilities in archwarden:** please report privately through GitHub's
  "Report a vulnerability" button (Security tab) rather than a public issue.
- **False positives / missed detections:** open a regular issue. Include the
  signature name and the file's SHA-256. Do **not** attach live malware samples
  to issues or pull requests.

Signatures are contributed as hashes and byte patterns only; this repository
does not host malware samples.
