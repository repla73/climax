## CLImax v0.2.0 for Linux

This build improves configuration transfer and recovery after interrupted setup. It retains existing command and configuration formats.

### Choose your download

Run `uname -m`. Pick the matching `aarch64` or `x86_64` installer. Choose `-local.run` for local execution, `-openai.run` or `-cloudflare.run` for one client, or the unsuffixed `-glibc.run` for both. The matching `.tar.gz` is for updates. Preserve all clients your installation uses.

Verify the installer against an independently trusted SHA-256 before running it. The checksum list helps detect transfer errors. Use a protected root-owned copy and review the proposed access before activation. Back up configuration before updating.

### Tested scope

The preceding build was tested for local execution on Ubuntu 24.04 and 26.04, ARM64 and x86-64, across selected fresh installations and retaining updates. Installation requires protected system directories. Only selected variants were installed. Live provider connections were outside this qualification.

If setup pauses, check `sudo climax setup status --json` before resuming. For an uncertain command, keep the original ID and collect its result. Do not resubmit it.

CLImax is licensed under Apache-2.0. The source and packages include the license and third-party notices. Build instructions are in BUILD.md at tag v0.2.0.
