# CLImax

Run commands on a Linux host under a policy you review. CLImax records the owner and result of each operation so you can reconnect and collect output without starting the command twice.

## Choose a package

Use `uname -m` to identify your machine. Download the matching installer and `SHA256SUMS` from the release. Python and Node are included. Tailscale, if needed, is managed separately.

| What you need | Filename suffix |
| --- | --- |
| Local commands only | `-glibc-local.run` |
| Local commands and OpenAI | `-glibc-openai.run` |
| Local commands and Cloudflare | `-glibc-cloudflare.run` |
| Local commands and both clients | `-glibc.run` |

Choose `aarch64` for ARM64 or `x86_64` for x86-64. The matching `.tar.gz` is the update archive. A bundled client does not grant access to a service.

Use Ubuntu with sudo, systemd, cgroups, loop devices and ext4 fs-verity. System installation directories, including `/opt` and `/usr/local/bin`, must be root-owned and protected against group and other writes. Ask the administrator to resolve unsafe permissions before installing.

## Install

Log in as the account that will operate CLImax. Obtain the installer digest through a trusted channel independent of the download. Confirm the release, architecture and clients. Stop if you cannot establish trust. The checksum list can detect download errors.

From the download directory, set `installer_sha256` to the approved digest. This example selects local execution. Adjust the filename for your clients.

```sh
installer="climax-linux-$(uname -m)-glibc-local.run"
printf '%s  %s\n' "$installer_sha256" "$installer" | sha256sum --check - &&
  staging=$(sudo mktemp -d /var/tmp/climax.XXXXXXXX) &&
  sudo install -m 0500 -- "$installer" "$staging/installer" &&
  printf '%s  %s\n' "$installer_sha256" "$staging/installer" | sudo sha256sum --check - &&
  sudo "$staging/installer" &&
  climax status
```

Review enrollment, allowed commands and resource limits before agreeing. For an import, add `--skip-setup` to the installer invocation. This leaves execution disabled until configuration is complete. If group membership changes, log in again.

After successful completion, remove only the temporary copy from the original shell with `sudo rm -- "${staging:?}/installer" && sudo rmdir -- "${staging:?}"`. Keep the original download and trusted digest. If setup pauses, keep the temporary copy too.

## Run and collect

Check `climax status`. Once execution is ready, run a small local command.

```sh
climax run --shell 'printf "ready\\n"'
```

Replace `ID` below with the returned operation ID.

```sh
climax operation status ID
climax operation collect ID
```

Keep that ID if a connection drops or completion is uncertain. Query the original operation instead of resubmitting. For JSON collection, follow the returned cursor until EOF.

## Configure and back up

Use `sudo climax configure execution` to enable deferred local execution. Use `sudo climax configure` to review connections and `sudo climax configure status` to check progress. Approve access separately for each intended connection.

Export preferences as JSON. For supported credentials, create a separate encrypted backup with GnuPG and keep the passphrase separately.

```sh
private=$(sudo mktemp -d /var/tmp/climax.XXXXXXXX) &&
  sudo climax configure export "$private/settings.json" &&
  sudo climax configure validate "$private/settings.json" &&
  sudo climax backup create "$private/backup.gpg" &&
  sudo climax backup verify "$private/backup.gpg"
```

Move the chosen file securely to protected storage on the destination. On a deferred installation set `file` to its absolute path. Preview the choices before applying them.

```sh
sudo climax configure import "$file" --plan
sudo climax configure import "$file"
```

For encrypted material add `--encrypted` to both commands for a hidden prompt. Review the new host identity, permissions and connection associations. An import does not move workspaces, historical receipts or ownership of pending commands. Retain the original records. If import pauses, continue with the same input and key.

## Update and recover

Complete any pending setup first. Keep a verified backup and the original installation records. For a compatible existing installation, repeat the verification steps above with the new installer, retaining every client in use. Replace the fresh installation command with the preview below. Review it before running the second command.

```sh
sudo "$staging/installer" --repair --plan
sudo "$staging/installer" --repair
climax status
```

For interrupted setup, inspect `sudo climax setup status --json`, then use `sudo climax setup resume`. If the command is unavailable, use the same protected installer with `resume`. For an interrupted update use `sudo climax update --resume`. If the old controller remains selected, continue with the same verified update installer. There is no automatic rollback.

Use `sudo climax uninstall` to remove active services while keeping user data and `sudo climax reinstall` to restore them.

## Tested scope

The preceding build was tested for local behavior on Ubuntu 24.04 and 26.04 across ARM64 and x86-64. Tests included selected fresh installs and retaining updates. Coverage does not extend to every installer on every platform or to live provider access.

See [Build and test](BUILD.md) and [third-party notices](THIRD_PARTY.md).

## License

CLImax is available under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [third-party terms](THIRD_PARTY.md).
