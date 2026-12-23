<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/secstant-white.svg">
    <img src="assets/secstant-black.svg" alt="Secstant" width="320">
  </picture>
</p>

<p align="center"><b>Command-line client and MCP server</b></p>

## Overview

Secstant is:

- An AI-assisted security review tool built by Sigma Prime.
- Ready for Go, Solidity, Rust, Python and TypeScript, with more languages on the way.
- Available as a web app, a command-line client and an MCP server for coding agents.

This repository holds the command-line client and the MCP server. Sign in with your Sigma Prime account to estimate scans, run them and read the findings. Start scanning your codebase today with a free account.

[Learn more about Secstant](https://sigmaprime.io/products/secstant/)

## Install

For macOS and Linux. There is no Windows build.

Download the installer and read it:

```sh
curl -fsSLO https://github.com/sigp/secstant-cli-mcp/releases/latest/download/install.sh
less install.sh
```

Optional: verify that this repository's release workflow built it. This needs a recent [GitHub CLI](https://cli.github.com) with the `attestation` command:

```sh
gh attestation verify install.sh --repo sigp/secstant-cli-mcp --signer-workflow sigp/secstant-cli-mcp/.github/workflows/release.yml
```

Then run it:

```sh
sh install.sh
```

The installer downloads the archive for your system, checks it against the release's `SHA256SUMS` and installs `secstant` in `~/.local/bin`.

### Without the installer

Download the archive for your system: `linux-x64`, `linux-arm64`, `darwin-arm64` (Apple silicon) or `darwin-x64` (Intel Mac). For example:

```sh
curl -fsSLO https://github.com/sigp/secstant-cli-mcp/releases/latest/download/secstant-linux-x64.tar.gz
```

Verify it with the `gh attestation verify` command above, with the archive's name in place of `install.sh`. Then unpack it into a directory on your `PATH`:

```sh
mkdir -p ~/.local/bin
tar -xzf secstant-linux-x64.tar.gz -C ~/.local/bin secstant
```

The macOS builds are not signed with an Apple Developer ID or notarized. macOS may block a copy that was downloaded in a browser.

### Update and remove

Update with `secstant update`. Remove with `secstant uninstall`.

## Quick start

### CLI

```sh
secstant login
secstant estimate create owner/repo --wait
```

The estimate prints the cost and the `secstant scan start` command. Run that command to start the scan. It is charged to the account and asks for no confirmation.

```sh
secstant scan list
secstant scan show <scan-id> --wait
secstant scan findings <scan-id>
```

A scan whose expected cost exceeds its estimate is paused until you answer the revised estimate. `scan show` prints both prices, and `--wait` ends there with exit code 4:

```sh
secstant scan accept <scan-id>
secstant scan decline <scan-id>
```

Accepting resumes the scan and charges it up to the revised estimate. Declining stops it without a charge.

A private repository needs a GitHub token in `SECSTANT_GITHUB_TOKEN`. `secstant --help` lists every command, and `secstant <command> --help` lists its options.

Sign-in is the only authentication. For CI and automation, use the Secstant API.

### MCP

| Client | Setup |
| --- | --- |
| Claude Desktop | Open [`secstant.mcpb`](https://github.com/sigp/secstant-cli-mcp/releases/latest/download/secstant.mcpb). The CLI is not needed |
| Claude Code, Codex, VS Code, Antigravity | `secstant mcp install` |
| Other clients | Add the configuration that `secstant mcp install` prints |

In a terminal, `secstant mcp install` lists the clients and marks the ones it detects. Type numbers to change the marks, then press Enter to install. To skip the question, name the clients or choose all of them:

```sh
secstant mcp install --client codex,antigravity
secstant mcp install --all
```

The client names are `claude-code`, `codex`, `vscode` and `antigravity`. Without a terminal or these options, the command adds Claude Code and prints the setup of the others. An existing `secstant` entry with different settings is kept and reported as an error.

`secstant mcp uninstall` takes the same options and removes only entries that start this executable. `secstant uninstall` removes them from all four clients.

Then ask the agent:

```text
How much would a Secstant scan of owner/repo cost?
```

Review the cost, then confirm:

```text
Start the scan.
```

The scan is charged to the account. If its expected cost exceeds the estimate, the agent shows the revised estimate and asks whether to accept or decline it. When the scan ends:

```text
Show the most severe findings of that scan.
```

### Guidance

Optional: give the review context that the code does not show, such as documentation, invariants and the threat model.

In the CLI, pass a text file of up to 16 KB:

```sh
secstant estimate create owner/repo --guidance-file guidance.md --wait
```

The printed `secstant scan start` command includes the file.

With MCP, tell the agent what to use:

```text
Scan owner/repo with Secstant. Use docs/threat-model.md as guidance.
```

The review treats guidance as true. Findings reachable only through an interface it marks as trusted get a lower severity. Guidance does not change the estimate's cost. Do not include secrets.

## Security

See [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
