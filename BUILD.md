# Native Linux build

Build on the target architecture. Use a fresh, unprivileged Ubuntu 24.04 container with the checkout mounted read-only at /subject and a new private, empty volume at /work owned by the ubuntu account. Allow at least 30 GiB free. No credentials or host service sockets are needed. Do not mount the checkout's parent. Use the architecture-specific Ubuntu image digest.

| Architecture | Ubuntu image digest |
| --- | --- |
| x86_64 | sha256:2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a |
| aarch64 | sha256:90aa95dc2dc1c90f4757324b71c82f19bcafc69e46b22ac44fa3aeef7541a563 |

Inside the container, install the build prerequisites as root.

```sh
apt-get update
apt-get install -y --no-install-recommends gcc libc6-dev make git ca-certificates python3 xz-utils
```

As ubuntu, set SOURCE to the independently verified full release commit. Keep Git metadata in the checkout. The build downloads locked public dependencies and verifies the compiler, source and caches before assembly.

```sh
cd /work
export HOME=/home/ubuntu LANG=C.UTF-8 ARCH=$(uname -m)
export SOURCE
export SOURCE_TREE=$(git -c safe.directory=/subject -C /subject rev-parse "$SOURCE^{tree}")
python3 -IBu /subject/build/native.py
```

A different signed Ubuntu package revision or system library set can change the compiler lock. Stop on any mismatch. Review the measured input records against the signed package indexes and expected closure before proposing a new lock. Never copy a failed observation into the trusted inputs.

Each variant in /work/dist contains an installer, archive, manifest, checksums and identity. The build checks every archive member and the embedded installer payload. Local build outputs are unqualified.

## Focused offline checks

After assembly, use the same ubuntu account in the disposable builder.

```sh
cd /work/verified-source
export PATH=/work/rust/bin:/work/node/bin:/usr/bin:/bin CARGO_HOME=/work/cargo
export SQLITE3_LIB_DIR=/work/sqlite/lib SQLITE3_INCLUDE_DIR=/work/sqlite/include SQLITE3_STATIC=1
export CARGO_TARGET_DIR=/work/test-target TMPDIR=/work/tmp CLIMAX_TEST_ROOT=/work/tests
mkdir -m 700 "$TMPDIR" "$CLIMAX_TEST_ROOT"
export CLIMAX_FAULT_LIBRARY=/work/tests/sqlite-fault.so
cc -shared -fPIC -Wall -Wextra -Werror /subject/build/sqlite-fault.c -ldl -o "$CLIMAX_FAULT_LIBRARY"
cargo test --locked --offline -j 2 -p climax-contracts -p climax-broker --lib --test canonical --test native -- --test-threads=1
```

Use the same environment for the JavaScript checks after the assembly completes.

```sh
node tools/climax/generate-native-validators.mjs --check
npm test --offline --cache /work/npm
node --test packages/cloudflare/test/native.test.mjs packages/ingress/test/local-native.test.mjs
```

Historical sealed update integration tests need their original external witness. Installed and privileged tests require a separate disposable host. Neither is part of these offline checks.

The embedded Python distribution name, module paths and 0.10.0 component version are part of the installed reader contract. The installer omits Python console scripts. Use the packaged `climax` entry point.

## Distribution

For v0.2.0, use the commit at the verified v0.2.0 tag. Keep LICENSE, NOTICE and THIRD_PARTY.md with the source. Every installer embeds its matching update archive. Both include these files under licenses/ alongside the dependency notices.
