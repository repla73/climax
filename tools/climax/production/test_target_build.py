"""Pure build-input validation tests. No compiler download or target claim."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).parent))
import target_build as b


def archives():
    node=b.selected_node("linux-x86_64-glibc")
    return [{'family':family,'url':url,'sha256':node['sha256'] if family=='node' else 'a'*64} for family,url in [
        ('rust','https://static.rust-lang.org/dist/rustc-1.98.1-x86_64-unknown-linux-gnu.tar.xz'),
        ('node',node['url']),
        ('sqlite','https://www.sqlite.org/2026/sqlite-amalgamation-3530400.zip'),
        ('compiler','https://archive.ubuntu.com/ubuntu/pool/main/g/gcc-13/gcc-13-example.deb')]]


class TargetBuildTests(unittest.TestCase):
    def test_reviewed_archive_records_have_no_inventory_kind_field(self):
        # Archive origins and filesystem members deliberately use distinct schemas.
        b.validate_archives(archives())
        changed=archives();changed[0]['kind']='file'
        with self.assertRaisesRegex(ValueError,'target_archive_fields'):b.validate_archives(changed)

    def test_complete_official_origin_set_is_required(self):
        for family in ['rust','node','sqlite','compiler']:
            with self.subTest(family=family),self.assertRaisesRegex(ValueError,'target_archive_closure'):
                b.validate_archives([row for row in archives() if row['family']!=family])

    def test_lookalike_origins_credentials_and_mutable_queries_rejected(self):
        for url in ['http://nodejs.org/dist/node.tar.xz','https://nodejs.org.evil.invalid/node.tar.xz',
                    'https://user@nodejs.org/dist/node.tar.xz','https://nodejs.org:9443/dist/node.tar.xz',
                    'https://nodejs.org/dist/node.tar.xz?latest=true','https://nodejs.org/dist/node.tar.xz#fragment']:
            changed=archives();changed[1]['url']=url
            with self.subTest(url=url),self.assertRaisesRegex(ValueError,'target_archive_origin'):
                b.validate_archives(changed)

    def test_exact_official_historical_ubuntu_snapshots_are_compiler_inputs(self):
        for architecture in ['amd64','arm64']:
            rows=archives()
            rows[-1]['url']='https://snapshot.ubuntu.com/ubuntu/20260926T120000Z/pool/main/l/linux/linux-libc-dev_6.8.0-142.142_'+architecture+'.deb'
            b.validate_archives(rows)
            rows[-1]['family']='rust'
            with self.assertRaisesRegex(ValueError,'target_archive_origin'):b.validate_archives(rows)

    def test_snapshot_origin_rejects_mutable_escaped_and_foreign_paths(self):
        valid='https://snapshot.ubuntu.com/ubuntu/20260926T120000Z/pool/main/l/linux/header_1_amd64.deb'
        for url in [valid.replace('https:','http:'),valid.replace('snapshot.ubuntu.com','snapshot.ubuntu.com.evil.invalid'),
                    valid.replace('snapshot.ubuntu.com','user@snapshot.ubuntu.com'),valid+'?latest=true',valid+'#fragment',
                    valid.replace('20260926T120000Z','latest'),valid.replace('/ubuntu/','/arbitrary/'),
                    valid.replace('/main/','/unsupported/'),valid.replace('/l/linux/','/../linux/'),
                    valid.replace('/l/linux/','/%2e%2e/linux/'),valid.replace('.deb','.sh')]:
            rows=archives();rows[-1]['url']=url
            with self.subTest(url=url),self.assertRaisesRegex(ValueError,'target_archive_origin'):b.validate_archives(rows)

    def test_duplicate_archive_origin_and_invalid_digest_rejected(self):
        rows=archives();rows.append(copy.deepcopy(rows[0]))
        with self.assertRaisesRegex(ValueError,'target_duplicate_archive'):b.validate_archives(rows)
        rows=archives();rows[0]['sha256']='A'*64
        with self.assertRaisesRegex(ValueError,'target_archive_origin'):b.validate_archives(rows)

    def test_cache_bytes_must_match_reviewed_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows=archives()
            with self.assertRaisesRegex(ValueError,'target_archive_identity'):b.validate_archives(rows,Path(tmp))
            (Path(tmp)/('a'*64)).write_bytes(b'not approved archive')
            with self.assertRaisesRegex(ValueError,'target_archive_identity'):b.validate_archives(rows,Path(tmp))


if __name__=='__main__':unittest.main()
