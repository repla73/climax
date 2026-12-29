# Third-party materials

Keep the notices with each distribution. Cargo.lock, package-lock.json and the runtime input locks identify the dependency versions. The release builder collects licenses for linked Rust dependencies from verified crate archives and checks the [upstream supplements](tools/climax/production/native-notices/README.md) for missing files. The ingress bundle carries Node and JavaScript notices. The Python runtime and installed distributions carry their respective licenses. See the package's licenses and provenance directories for the exact build.

The updater tests include TUF reference and expiry test data. These keys and metadata are test fixtures and convey no release authority. SQLite is built from the pinned upstream amalgamation. Third-party terms apply to their respective components.

The optional Cloudflare and OpenAI clients carry their own Apache-2.0 terms in runtime/licenses and runtime/openai respectively. The Python distribution includes unmodified autocommand 2.2.2 source under setuptools/_vendor, with LGPLv3 in its .dist-info directory. The accompanying GPLv3 text is in licenses/GPL-3.0.txt in packages and tools/climax/production/native-notices/GPL-3.0.txt in source. These terms apply to the respective components.
