# <img src="docs/climax.svg" width="56" alt=""> CLImax

**Give AI agents controlled access to your own Linux hosts.**

CLImax is for developers and operators who want an agent to run real commands on a machine they manage. You decide who can connect, which commands they can run and what resources they can use. The host checks those permissions before starting work.

[Download v0.2.0](https://github.com/repla73/climax/releases/tag/v0.2.0) · [Get started](OPERATOR.md#choose-a-package) · [Website](https://cli-max.uk/) · [Build from source](BUILD.md) · [Apache-2.0](LICENSE)

## How it works

```text
Local CLI or connected agent
             │
             ▼
   Host authorization ──► Native command or script
                                   │
                                   ▼
                       Operation ID, owner and output
```

- **Reconnect to the same job.** If the connection drops, use the operation ID to check progress and collect stdout, stderr and the exit status. The host keeps the original owner.
- **Choose the connection.** Run locally or install the OpenAI tunnel client, Cloudflare tunnel client or both. Installing a client grants no access. Each connection needs its own approval.
- **Move settings safely.** Export preferences as JSON and back up supported credentials separately with encryption. Review permissions on the new host. Workspaces and historical operation records stay on the original machine.

## Try a local command

[Install and configure CLImax](OPERATOR.md#install) first. Once local execution is ready and your policy allows shell commands, run this as the operator.

```sh
climax status
climax run --shell 'printf hello'
```

Save the operation ID and replace `ID` below. If you reconnect, continue here without submitting the command again.

```sh
climax operation status ID
climax operation collect ID
```

The command writes `hello` to stdout. See the [operator guide](OPERATOR.md) for collection through EOF, [configuration and backups](OPERATOR.md#configure-and-back-up), [updates and recovery](OPERATOR.md#update-and-recover) and [tested scope](OPERATOR.md#tested-scope).

## Release scope

[Releases](https://github.com/repla73/climax/releases) include Linux ARM64 and x86-64 packages. Local execution was tested on selected Ubuntu 24.04 and 26.04 installations. Live provider connections were outside that testing.

## Roadmap

**Planned** · Modernize the Pi SDK and Durable integration. Build a remote MCP connector for Claude and adapt CLImax for Gemini and Grok. For each integration, first check client and provider compatibility, then test authorization, command execution and recovery end to end before declaring support.

**Under consideration** · More agent integrations, simpler setup and broader installation testing. These are possibilities, without a committed schedule.

## License

CLImax is licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and [third-party terms](THIRD_PARTY.md).
