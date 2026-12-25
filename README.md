# Juriscan

A local TypeScript tool that flags selected patterns in source files and shows the evidence for each finding. Developers can review a report in the terminal or connect a coding assistant through the Model Context Protocol (MCP), a standard interface for calling tools.

![Select → Inspect → Review](docs/workflow.svg)

## Run locally

Use Linux, Node.js 24.19.0 and pnpm 12.14.0. The included examples run without a model, cloud service or API key.

```bash
git clone https://github.com/Sam4d/Juriscan.git
cd Juriscan
pnpm install --frozen-lockfile
pnpm build
node dist/cli.js scan --root fixtures/secure --format json
pnpm check
pnpm smoke
```

The sample should return zero observations for the covered patterns. A clean report cannot establish that an application is secure or legally compliant. The project ships no legally reviewed rulepacks.

## How it works

The [scanner](src/scanner.ts) reads files in the chosen directory. [Rules](src/rules.ts) describe what to check. The [report writer](src/reports.ts) formats observations for people or automated checks.

For assistant integration, configure the [MCP server](src/mcp.ts) with an explicit allowed directory. See [permissions and privacy](docs/permissions-and-privacy.md) before connecting a client.

[Getting started](docs/getting-started.md) · [CLI reference](docs/cli-reference.md) · [Limitations](docs/limitations.md) · [Full guide](GUIDE.md) · [License](LICENSE)
