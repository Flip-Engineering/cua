# Required release payloads

The release assembler requires these files when it builds the checksum manifest.
Use the Flip column for packages assembled with `--flip`.
See the [packaging guide](../../README.md) for the build and installation procedure.

| Payload | Standard release | Flip release |
| --- | --- | --- |
| `LICENSE-FSL-1.1-MIT` | Required | Required |
| `cua-cursor-theme-x86_64-unknown-linux-gnu` | Required | Required |
| `cua-netgw-Apache-2.0-gvisor-tap-vsock.txt` | Required | Required |
| `cua-netgw-NOTICE.txt` | Required | Required |
| `cua-netgw-x86_64-pc-windows-msvc.exe` | Required | Required |
| `cua-spaces-cli-aarch64-apple-darwin` | Required | Required |
| `cua-spaces-cli-aarch64-unknown-linux-gnu` | Required | Required |
| `cua-spaces-cli-x86_64-apple-darwin` | Required | Required |
| `cua-spaces-cli-x86_64-pc-windows-msvc.exe` | Required | Required |
| `cua-spaces-cli-x86_64-unknown-linux-gnu` | Required | Required |
| `cua-spacesd-aarch64-apple-darwin` | Required | Required |
| `cua-spacesd-aarch64-apple-darwin.tar.gz` | Required | Required |
| `cua-spacesd-aarch64-unknown-linux-gnu` | Required | Required |
| `cua-spacesd-aarch64-unknown-linux-gnu.tar.gz` | Required | Required |
| `cua-spacesd-aarch64-unknown-linux-musl` | Required | Required |
| `cua-spacesd-aarch64-unknown-linux-musl.tar.gz` | Required | Required |
| `cua-spacesd-linux-aarch64.tar.gz` | Required | Required |
| `cua-spacesd-linux-static-aarch64.tar.gz` | Required | Required |
| `cua-spacesd-linux-static-x86_64.tar.gz` | Required | Required |
| `cua-spacesd-linux-x86_64.tar.gz` | Required | Required |
| `cua-spacesd-macos-aarch64.tar.gz` | Required | Required |
| `cua-spacesd-macos-universal.app.zip` | Required | Required |
| `cua-spacesd-macos-x86_64.tar.gz` | Required | Required |
| `cua-spacesd-windows-x86_64.tar.gz` | Required | Required |
| `cua-spacesd-x86_64-apple-darwin` | Required | Required |
| `cua-spacesd-x86_64-apple-darwin.tar.gz` | Required | Required |
| `cua-spacesd-x86_64-pc-windows-msvc.exe` | Required | Required |
| `cua-spacesd-x86_64-pc-windows-msvc.zip` | Required | Required |
| `cua-spacesd-x86_64-unknown-linux-gnu` | Required | Required |
| `cua-spacesd-x86_64-unknown-linux-gnu.tar.gz` | Required | Required |
| `cua-spacesd-x86_64-unknown-linux-musl` | Required | Required |
| `cua-spacesd-x86_64-unknown-linux-musl.tar.gz` | Required | Required |
| `flip-hcs-guest-x86_64.tar.gz` | — | Required |
| `flip-runsc-bulletins.json` | — | Required |

Regenerate from the checkout with `python3 libs/cua-spacesd/packaging/release/document_assets.py`.
Add `--check` to inspect the difference.
