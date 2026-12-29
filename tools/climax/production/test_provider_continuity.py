"""Real immutable pins/inherited flock. Fixture assembles already-measured pins;
root-owned installed constructor/UID-drop qualification remains separate.
"""
import fcntl
import os
from pathlib import Path
from test_install import secure_temporary_directory
import unittest
from unittest.mock import patch
from arch_gpt.connection_launch_policy import ProviderDeployment,PinnedFile,LaunchPolicyError,_STAT_FIELDS


class ProviderContinuityTests(unittest.TestCase):
    def setUp(self):
        self.temp=secure_temporary_directory()
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.pins=[]
        def pin(name,raw,mode=0o444,retain=True):
            path=self.root/name;path.write_bytes(raw);path.chmod(mode)
            result=PinnedFile(path,owner=os.getuid(),modes=(mode,),maximum=len(raw),retain_bytes=retain)
            self.pins.append(result);return result
        self.guard=ProviderDeployment.__new__(ProviderDeployment)
        g=self.guard;g.policy=pin('policy',b'policy');g.locator=pin('locator',b'locator')
        g.manifest=pin('manifest',b'manifest');g.assets=[pin('asset',b'x'*1048576,0o555,False)]
        g.runtime_pins=[pin('runtime',b'y'*65536,0o444,False)]
        private=self.root/'host-private';private.mkdir(mode=0o700)
        lock=private/'writer.lock';self.original=os.open(lock,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
        self.addCleanup(os.close,self.original);fcntl.flock(self.original,fcntl.LOCK_SH)
        g.lease_fd=os.dup(self.original);g.lease_path=str(lock)
        g.lease_stamp=tuple(getattr(os.fstat(self.original),k) for k in _STAT_FIELDS)
        g.handles=(g.policy.fd,self.original);g.runtime_api=None
        g._observation_active=True;g._observation_failed=False
        g._observation_identity=(os.getpid(),os.getuid(),os.geteuid());self.addCleanup(g.close)
    def test_unchanged_background_reads_only_mutable_bytes_and_held_lease(self):
        counts={p.fd:0 for p in self.pins};pread=os.pread
        def read(fd,size,offset):
            data=pread(fd,size,offset)
            if fd in counts:counts[fd]+=len(data)
            return data
        with patch.object(os,'pread',side_effect=read),patch.object(os,'open',side_effect=AssertionError('continuity reopened a path')):
            for _ in range(200):self.guard.background_continuity()
        self.assertGreater(counts[self.guard.policy.fd],0);self.assertGreater(counts[self.guard.locator.fd],0)
        for p in [self.guard.manifest,*self.guard.assets,*self.guard.runtime_pins]:self.assertEqual(counts[p.fd],0)
        with patch.object(os,'pread',side_effect=read):self.guard.admission_check()
        for p in self.pins:self.assertGreater(counts[p.fd],0)
    def test_shared_ancestor_names_checked_once_per_barrier_but_each_fd_retained(self):
        names={path for pin in self.pins for path,_,_ in pin.parents}
        reads={path:0 for path in names};original=Path.lstat
        def count(path,*args,**kwargs):
            if path in reads:reads[path]+=1
            return original(path,*args,**kwargs)
        with patch.object(Path,'lstat',count):self.guard.background_continuity()
        self.assertTrue(reads);self.assertEqual(set(reads.values()),{2})
        # Deduplication does not let an invalid duplicate held descriptor hide.
        fd=self.guard.assets[0].parents[-1][1];fstat=os.fstat
        def fail(selected):
            if selected==fd:raise OSError('closed ancestor')
            return fstat(selected)
        with patch.object(os,'fstat',side_effect=fail),self.assertRaises(OSError):
            self.guard.background_continuity()

    def test_duplicated_description_retains_lock_and_private_parent_is_not_reopened(self):
        probe=os.open(self.guard.lease_path,os.O_RDWR);self.addCleanup(os.close,probe)
        with self.assertRaises(BlockingIOError):fcntl.flock(probe,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.guard.background_continuity();self.assertEqual(os.readlink(f'/proc/self/fd/{self.guard.lease_fd}'),self.guard.lease_path)
    def test_payload_same_size_mutation_with_restored_mtime_latches_failure(self):
        p=self.guard.assets[0].path;before=p.stat();p.chmod(0o600);p.write_bytes(b'z'*before.st_size);p.chmod(0o555)
        os.utime(p,ns=(before.st_atime_ns,before.st_mtime_ns))
        with self.assertRaises(LaunchPolicyError):self.guard.background_continuity()
        with self.assertRaises(LaunchPolicyError):self.guard.check()
    def test_named_replacement_and_mutable_change_are_not_recached(self):
        p=self.guard.policy.path;replacement=p.with_name('replacement');replacement.write_bytes(b'policy');replacement.chmod(0o444)
        os.replace(replacement,p)
        with self.assertRaises(LaunchPolicyError):self.guard.background_continuity()
    def test_closed_scope_and_forked_identity_rejected(self):
        with patch.object(os,'getpid',return_value=os.getpid()+1),self.assertRaises(LaunchPolicyError):self.guard.background_continuity()
        with self.assertRaises(LaunchPolicyError):self.guard.background_continuity()
        self.guard.close()
        with self.assertRaises(LaunchPolicyError):self.guard.background_continuity()
    def test_inherited_lease_name_is_not_rebased(self):
        os.rename(self.guard.lease_path,self.guard.lease_path+'.old')
        with self.assertRaises(LaunchPolicyError):self.guard.background_continuity()

if __name__=='__main__':unittest.main()
