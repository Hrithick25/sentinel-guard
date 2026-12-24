Developer prototype. Try it on test data first.

## Downloads

| File | What it is |
|---|---|
| `sentinel-windows-x64.zip`, `sentinel-linux-x64.tar.gz`, `sentinel-macos-arm64.tar.gz` | The Sentinel Guard program: `sentinel ui`, `sentinel scan` and the MCP wrapper |
| `sentinel_action_sdk-….whl` | The Python SDK and the `sentinel-release preview` command, for Python 3.10 or later |
| `sentinel_action_sdk-….tar.gz` | The SDK source. Building it needs Rust. |
| `SHA256SUMS` | Checksums |

Install the SDK by downloading the wheel for your system, then run `python -m pip install "<wheel file>[pdf]"`.

## Included

- **Guard:** checks AI agent tool calls, holds risky ones for your approval and keeps an audit log.
- **Preview:** compares a batch of planned sends with your client list and looks for other clients' details inside PDF, DOCX, CSV and TXT files. It sends nothing. Documents can be in a local folder, SharePoint or OneDrive for Business.
- **Release SDK:** hands one approved document to one verified recipient, at most once per job.

## Limits

- The programs are not code-signed, so Windows SmartScreen and macOS Gatekeeper may warn. `gh attestation verify <file> --repo Hrithick25/sentinel-guard` shows that a file was built from this repository.
- A program with free use of your user account can edit Sentinel's files.
- The preview does not read text inside images and finds only the client names and numbers you list.
- The SharePoint connector is tested against simulated replies, not yet a live tenant.
- The experimental ML classifier is not included.
- There is no Intel macOS build.
