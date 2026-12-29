# Exact upstream notice supplements

The offline collector normally copies notices from the checksum-verified Cargo
archive. A package's license declaration is required but is not a replacement
for notice bytes. This directory handles reviewed omissions without changing
that declaration, updating dependencies, downloading during a build, or treating
arbitrary README/AUTHORS files as licenses.

## asn1-rs-impl 0.2.0

The [published archive](https://static.crates.io/crates/asn1-rs-impl/asn1-rs-impl-0.2.0.crate)
has SHA256 `7b18050c2cd6fe86c3a76584ef5e0baf286d038cda203eb6223df2cc413565f7`,
matching Cargo.lock, and declares `MIT/Apache-2.0`. It contains no license files.
Its `.cargo_vcs_info.json` records repository commit
`a20e5f7319c896737ad0f2557037817b91ad854f`, subdirectory `impl`.
The archive's Cargo.toml.orig is byte-identical to the
[upstream component manifest](https://github.com/rusticata/asn1-rs/blob/a20e5f7319c896737ad0f2557037817b91ad854f/impl/Cargo.toml).
The two supplied files are unchanged originals from that same commit:

- [LICENSE-MIT](https://github.com/rusticata/asn1-rs/blob/a20e5f7319c896737ad0f2557037817b91ad854f/LICENSE-MIT)
- [LICENSE-APACHE](https://github.com/rusticata/asn1-rs/blob/a20e5f7319c896737ad0f2557037817b91ad854f/LICENSE-APACHE)

`supplements.json` pins the archive, original declaration, repository, commit,
subdirectory and every notice hash. A supplement is considered only if the
archive has no recognized notices. Missing or mismatched pins/assets fail the
build. Packaged `supplement.json` retains the complete provenance and supplement
manifest digest; the normal release inventory binds these files.

## Audit scope and future changes

The e94bcaef3238fec1d3f864cab5e7659ca98e8729 audit checked all 187 locked registry
archives and matched every archive checksum. Four lacked filenames accepted by
the existing collector: asn1-rs-impl 0.2.0, defmt-parser 1.0.0, r-efi 6.0.0 and
typed-path 0.9.3. This does not make all four shipping dependencies.

The actual aarch64 Linux Cargo metadata from that build, SHA256
`e56702eb458e3b55fa650cbf0a42b55c320a20a8faa37d744f398e886f93e913`, selects 128
registry packages through the existing broker/supervisor/coordinator/helper
normal-and-build traversal. Only asn1-rs-impl is among those four omissions.
The other three remain unsupplemented and fail closed if selected in the future;
this patch neither changes dependency selection nor claims their licensing is
resolved. In particular, r-efi has notice text in AUTHORS rather than a recognized
filename, while typed-path's pinned upstream tree also omits standalone license
files. Any future inclusion requires its own evidence-backed review.

The maintained builder runs the same frozen/offline, target-filtered metadata
command and notice collection before runtime assembly and native compilation.
The test suite covers omitted declarations, unknown packages, pin/byte drift,
path/symlink rejection, original archive notices, and early build failure with
and without an admitted Cargo cache. No installed host change is implied.
