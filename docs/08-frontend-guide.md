# 8. React Frontend Guide

## Pages
1. Login / Register
2. Dashboard
3. Upload File
4. Scan Details
5. Scan History
6. Admin Health (admin role only)

## Dashboard cards
- Total scans
- Clean by engine
- Threats detected
- Scan errors
- Recent scans

## Upload UX
- Drag-and-drop or file picker.
- Show configured maximum size and accepted formats.
- Show upload progress.
- After upload, display scan ID and `QUEUED` state.
- Poll scan endpoint with a reasonable interval and stop when terminal.
- Clearly distinguish scanner error from clean result.

## Scan detail fields
- Original filename (escaped)
- Size
- SHA-256
- Scan status and verdict
- Engine/version/signature version
- Scan time and duration
- Threat name, if detected
- Disclaimer: "No known threat was detected by this engine; this is not a guarantee of safety."

## Suggested components
- `FileDropzone`
- `UploadProgress`
- `ScanStatusBadge`
- `ScanSummaryCard`
- `ScanHistoryTable`
- `ThreatDetails`
- `EngineHealthPanel`

## Frontend security
- Never render uploaded HTML/SVG or preview untrusted files.
- Do not create public download links for quarantined files.
- Do not put access tokens in local storage without evaluating XSS risk; prefer a carefully designed secure cookie approach where appropriate.
- Use server-side authorization; hiding a button is not authorization.
