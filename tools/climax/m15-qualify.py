"""Verify installed npm payloads against locked archives."""
import hashlib
import json
from pathlib import Path

def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def canonical_sha256(value: object) -> str:
    """Digest a complete, stable evidence object before it is bound to an artifact."""
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def verify_archive(archive: Path, digest: str, root: Path, prefix: str | None, algorithm: str) -> dict:
    """Verify archive bytes and each installed member without extracting anything."""
    import tarfile
    raw = archive.read_bytes()
    require(hashlib.new(algorithm, raw).hexdigest() == digest, "archive_integrity_mismatch")
    names = set()
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            if prefix is None:
                prefix = member.name.split("/", 1)[0]
                require(prefix not in {"", ".", ".."}, "archive_root_invalid")
            require(member.name.startswith(prefix + "/") or member.name == prefix, "archive_path_invalid:" + archive.name + ":" + member.name)
            relative = member.name.removeprefix(prefix + "/")
            require(not relative.startswith("/") and ".." not in Path(relative).parts, "archive_path_invalid:" + archive.name + ":" + member.name)
            if member.isdir():
                continue
            require(member.isfile(), "archive_nonregular_member")
            require(relative not in names, "archive_duplicate_member")
            names.add(relative)
            path = root / relative
            require(path.is_file() and not path.is_symlink(), "archive_member_missing")
            expected = tar.extractfile(member).read()
            require(path.read_bytes() == expected, "archive_payload_substitution:" + relative)
    return {"archive_digest": digest, "member_count": len(names), "members_sha256": canonical_sha256(sorted(names))}


