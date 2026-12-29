"""Off-host resource/fault models and kernel-observation parsers, not VM proof.

No mkfs, loop, mount, service or privilege-changing operation is run. The model
retains each observed external effect while reloading only durable checkpoints.
"""
import copy
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import material_volume as m


class Crash(Exception):
    pass


class Clock:
    def __init__(self, fail=None):
        self.fail = fail
        self.seen = []

    def point(self, name):
        self.seen.append(name)
        if len(self.seen) == self.fail:
            raise Crash(name)


class Journal:
    def __init__(self, clock):
        self.clock = clock
        self.state = {'schema': 'installer-fixture/1', 'journal_revision': 1,
                      'untouched_native_identity': {'owner': 'same', 'floor': 12},
                      'material_volume': m.plan(control_uid=1000, control_gid=999)}
        self.durable = copy.deepcopy(self.state)

    def save(self):
        self.clock.point('checkpoint.before')
        self.state['journal_revision'] += 1
        self.durable = copy.deepcopy(self.state)
        self.clock.point('checkpoint.after')

    def restart(self):
        self.state = copy.deepcopy(self.durable)


class Model:
    """Deliberately deterministic kernel model; never proof of ext4 durability."""
    def __init__(self, clock, journal):
        self.clock, self.journal = clock, journal
        self.directory = {'device': 99, 'inode': 7}
        self.image = None
        self.next_inode = 100
        self.size = 0
        self.formatted = False
        self.filesystem_uuid = None
        self.features = True
        self.clean = True
        self.link = None
        self.mounted = None
        self.owner = (0, 0)
        self.boot = '00000000-0000-4000-8000-000000000001'
        self.mount_id = 20
        self.busy = False
        self.space = True
        self.format_calls = 0
        self.events = []
        self.guard_ok = True

    def guard(self):
        if not self.guard_ok:
            raise m.VolumeError('native_active_work_busy')

    def r(self):
        return self.journal.state['material_volume']

    def durable(self):
        return self.journal.durable['material_volume']

    def effect(self, name, fn):
        self.clock.point(name + '.before')
        self.events.append(name)
        fn()
        self.clock.point(name + '.after')

    def identity(self, r):
        m._need(self.image is not None and self.image == r['image_identity'], 'image_identity')

    def unmounted_directory(self, r):
        m._need(self.mounted is None, 'mount_already_present')
        m._need(r['mountpoint_identity'] in (None, self.directory), 'mountpoint_replaced')
        return copy.deepcopy(self.directory)

    def check_budget(self, r):
        m._need(self.space, 'insufficient_image_space')

    def create_image(self, r, remember):
        m._need(self.durable()['pending'] == 'create', 'test_missing_create_intent')
        if self.image is not None:
            self.identity(r)
            m._need(self.size == 0, 'unallocated_image_changed')
            return
        inode = {'device': 99, 'inode': self.next_inode}
        self.next_inode += 1
        remember(inode)
        self.effect('publish', lambda: setattr(self, 'image', inode))

    def allocate(self, r):
        self.identity(r)
        m._need(not self.formatted and self.durable()['pending'] == 'allocate', 'test_allocate')
        if not self.space:
            raise OSError(errno.ENOSPC, 'allocation full')
        self.effect('allocate', lambda: setattr(self, 'size', r['capacity_bytes']))

    def pre_format(self, r):
        self.identity(r)
        m._need(not self.formatted and self.link is None and self.mounted is None
                and self.size == r['capacity_bytes'], 'unformatted_bytes_changed')

    def format(self, r):
        m._need(self.durable()['pending'] == 'format', 'test_missing_format_intent')
        self.pre_format(r)
        def change():
            self.format_calls += 1
            self.formatted = True
            self.filesystem_uuid = r['filesystem_uuid']
        self.effect('format', change)

    def check_formatted(self, r):
        self.identity(r)
        m._need(self.formatted and self.clean and self.features
                and self.filesystem_uuid == r['filesystem_uuid'], 'format_recovery_ambiguous_preserved')

    def attach(self, r, *, readonly):
        self.identity(r)
        m._need(self.formatted and self.features and self.filesystem_uuid == r['filesystem_uuid'], 'filesystem_uuid')
        if self.link is not None:
            m._need(self.link['image'] == self.image, 'loop_mapping_changed')
            return
        self.effect('attach', lambda: setattr(self, 'link', {'number': 8, 'image': copy.deepcopy(self.image), 'readonly': readonly}))

    def mount(self, r, *, readonly):
        if self.link is None:
            self.attach(r, readonly=readonly)
        if self.mounted is not None:
            self.observe(r, readonly=readonly, owner=False)
            return
        self.unmounted_directory(r)
        def mount():
            self.mount_id += 1
            self.mounted = {'number': self.link['number'], 'readonly': readonly}
        self.effect('mount', mount)

    def resume_preparation_mount(self, r):
        if self.mounted is None:
            self.mount(r, readonly=False)
        self.observe(r, readonly=False, owner=r['phase'] == 'writable')

    def set_content_owner(self, r):
        self.observe(r, readonly=False, owner=False)
        m._need(self.owner in ((0, 0), (r['control_uid'], r['control_gid'])), 'content_custody')
        self.effect('custody', lambda: setattr(self, 'owner', (r['control_uid'], r['control_gid'])))

    def observe(self, r, *, readonly, owner=True):
        self.identity(r)
        m._need(self.features and self.filesystem_uuid == r['filesystem_uuid'], 'filesystem_uuid')
        m._need(self.link is not None and self.link['image'] == self.image, 'loop_mapping_changed')
        m._need(self.mounted is not None and self.mounted['number'] == self.link['number'], 'mount_identity')
        m._need(self.mounted['readonly'] == readonly, 'readonly')
        if owner:
            m._need(self.owner == (r['control_uid'], r['control_gid']), 'content_custody')
        return dict(boot_id=self.boot, loop='/dev/loop' + str(self.link['number']),
                    device='7:' + str(self.link['number']), mount_id=self.mount_id, mount_root_inode=2)

    def seal(self, r):
        m._need(self.durable()['pending'] == 'seal', 'test_missing_seal_intent')
        if self.mounted is None:
            self.resume_preparation_mount(r)
        self.observe(r, readonly=self.mounted['readonly'])
        self.effect('sync', lambda: None)
        self.effect('seal', lambda: self.mounted.update(readonly=True))
        self.effect('sealed_sync', lambda: None)

    def acquire_writable(self, r):
        m._need(self.durable()['pending'] == 'maintenance', 'test_missing_maintenance_intent')
        self.identity(r)
        if self.mounted is not None and not self.mounted['readonly']:
            self.observe(r, readonly=False)
            return
        self.unmount(r)
        self.detach(r)
        self.attach(r, readonly=False)
        self.mount(r, readonly=False)

    def unmount(self, r):
        self.identity(r)
        if self.mounted is not None:
            self.observe(r, readonly=self.mounted['readonly'])
            if self.busy:
                raise OSError(errno.EBUSY, 'busy preserved')
            self.effect('unmount', lambda: setattr(self, 'mounted', None))
        self.unmounted_directory(r)

    def detach(self, r):
        if self.link is not None:
            m._need(self.mounted is None and self.link['image'] == self.image, 'loop_mapping_changed')
            if self.busy:
                raise OSError(errno.EBUSY, 'busy preserved')
            self.effect('detach', lambda: setattr(self, 'link', None))

    def retain(self, r):
        m._need(self.durable()['pending'] == 'retain', 'test_missing_retain_intent')
        self.unmount(r)
        self.detach(r)

    def verify_retained(self, r):
        self.check_formatted(r)
        m._need(self.link is None and self.mounted is None, 'retained_volume_attached')

    def boot_source(self, r):
        self.check_formatted(r)
        if self.mounted is not None:
            self.observe(r, readonly=True)
        else:
            self.unmounted_directory(r)
            m._need(self.link is None or self.link['readonly'], 'boot_writable_loop')

    def reboot(self):
        self.boot = '00000000-0000-4000-8000-000000000002'
        self.mounted = self.link = None

    def systemd_mount(self, r):
        self.link = {'number': 11, 'image': copy.deepcopy(self.image), 'readonly': True}
        self.mount_id += 4
        self.mounted = {'number': 11, 'readonly': True}


class VolumeTests(unittest.TestCase):
    def fixture(self, fail=None):
        clock = Clock(fail)
        journal = Journal(clock)
        system = Model(clock, journal)
        return clock, journal, system

    def provision(self, j, s):
        return m.provision(j.state, j.save, s, quiescent=s.guard)

    def seal(self, j, s):
        return m.seal(j.state, j.save, s, quiescent=s.guard)

    def ready(self):
        c, j, s = self.fixture()
        self.provision(j, s)
        self.seal(j, s)
        return c, j, s

    def test_plan_fixed_paths_capacity_uuid_and_external_floors(self):
        r = m.plan(control_uid=1000, control_gid=999)
        self.assertEqual(r['capacity_bytes'], 256 * m.MIB)
        self.assertFalse(Path(r['image']).is_relative_to(r['mountpoint']))
        for name in ('control', 'checkpoint'):
            self.assertFalse(Path(r[name]).is_relative_to(r['mountpoint']))
        self.assertEqual(m.directories(), [(m.MOUNT, 0, 0, 0o700)])
        for bad in (True, 0, 127*m.MIB, 128*m.MIB+1, 16*1024*m.MIB+1, '256MiB'):
            with self.subTest(capacity=bad), self.assertRaises(m.VolumeError):
                m.plan(bad, control_uid=1000, control_gid=999)
        for allowed in (m.MIN_CAPACITY, m.DEFAULT_CAPACITY, m.MAX_CAPACITY):
            m.plan(allowed, control_uid=1000, control_gid=999)
        with self.assertRaises(m.VolumeError):
            m.plan(control_uid=0, control_gid=999)

    def test_complete_preparation_seal_repeat_code_update_preserves_identity(self):
        c, j, s = self.ready()
        receipt = m.verify(j.state, s)
        identity = copy.deepcopy(j.state['material_volume'])
        events = list(s.events)
        self.assertTrue(self.provision(j, s)['readonly'])
        self.assertTrue(self.seal(j, s)['readonly'])
        j.state['code_release'] = 'different-code-only'
        self.assertEqual(receipt, m.verify(j.state, s))
        self.assertEqual(identity, j.state['material_volume'])
        self.assertEqual(events, s.events)
        self.assertEqual(s.format_calls, 1)
        self.assertEqual(j.state['untouched_native_identity'], {'owner': 'same', 'floor': 12})

    def test_all_fresh_durable_and_effect_boundaries_reconcile_or_block_without_reformat(self):
        c, j, s = self.fixture()
        self.provision(j, s)
        total = len(c.seen)
        recovered = blocked = 0
        for ordinal in range(1, total+1):
            with self.subTest(boundary=ordinal, name=c.seen[ordinal-1]):
                clock, journal, system = self.fixture(ordinal)
                with self.assertRaises(Crash):
                    self.provision(journal, system)
                journal.restart()
                clock.fail = None
                if (journal.state['material_volume']['pending'] == 'format' and not system.formatted):
                    calls = system.format_calls
                    with self.assertRaisesRegex(m.VolumeError, 'format_recovery_ambiguous'):
                        self.provision(journal, system)
                    self.assertEqual(system.format_calls, calls)
                    blocked += 1
                else:
                    self.assertFalse(self.provision(journal, system)['readonly'])
                    self.assertFalse(self.provision(journal, system)['readonly'])
                    self.assertEqual(system.format_calls, 1)
                    recovered += 1
        self.assertGreater(recovered, 25)
        self.assertEqual(blocked, 2)  # durable intent before mkfs; syscall pre-effect

    def test_all_seal_boundaries_are_replayed_without_format_or_rw_reopen(self):
        c, j, s = self.fixture()
        self.provision(j, s)
        c.seen.clear()
        self.seal(j, s)
        labels = list(c.seen)
        for ordinal in range(1, len(labels)+1):
            with self.subTest(boundary=labels[ordinal-1]):
                clock, journal, system = self.fixture()
                self.provision(journal, system)
                clock.seen.clear()
                clock.fail = ordinal
                with self.assertRaises(Crash):
                    self.seal(journal, system)
                journal.restart()
                clock.fail = None
                self.assertTrue(self.seal(journal, system)['readonly'])
                self.assertEqual(system.format_calls, 1)

    def test_uninstall_retain_every_boundary_preserves_image_and_native_references(self):
        c, j, s = self.ready()
        c.seen.clear()
        m.retain(j.state, j.save, s, quiescent=s.guard)
        labels = list(c.seen)
        for ordinal in range(1, len(labels)+1):
            with self.subTest(boundary=labels[ordinal-1]):
                clock, journal, system = self.ready()
                image, native = copy.deepcopy(system.image), copy.deepcopy(journal.state['untouched_native_identity'])
                clock.seen.clear()
                clock.fail = ordinal
                with self.assertRaises(Crash):
                    m.retain(journal.state, journal.save, system, quiescent=system.guard)
                journal.restart()
                clock.fail = None
                result = m.retain(journal.state, journal.save, system, quiescent=system.guard)
                self.assertTrue(result['retained'])
                self.assertEqual(image, system.image)
                self.assertEqual(native, journal.state['untouched_native_identity'])
                self.assertTrue(m.retain(journal.state, journal.save, system, quiescent=system.guard)['retained'])
                with self.assertRaises(m.VolumeError):
                    self.provision(journal, system)

    def test_explicit_maintenance_every_boundary_then_same_uuid_seal(self):
        c, j, s = self.ready()
        c.seen.clear()
        m.acquire_writable(j.state, j.save, s, quiescent=s.guard)
        labels = list(c.seen)
        for ordinal in range(1, len(labels)+1):
            with self.subTest(boundary=labels[ordinal-1]):
                clock, journal, system = self.ready()
                identity = (copy.deepcopy(system.image), system.filesystem_uuid)
                clock.seen.clear()
                clock.fail = ordinal
                with self.assertRaises(Crash):
                    m.acquire_writable(journal.state, journal.save, system, quiescent=system.guard)
                journal.restart()
                clock.fail = None
                self.assertFalse(m.acquire_writable(journal.state, journal.save, system, quiescent=system.guard)['readonly'])
                self.assertTrue(self.seal(journal, system)['readonly'])
                self.assertEqual(identity, (system.image, system.filesystem_uuid))
                self.assertEqual(system.format_calls, 1)

    def test_reboot_rebinds_loop_number_only_after_exact_preflight_and_ro_postcheck(self):
        c, j, s = self.ready()
        before = copy.deepcopy(j.durable)
        s.reboot()
        source = m.verify_boot_source(j.state, s)
        self.assertEqual(source['mount_options'], 'loop,ro,noload,nosuid,nodev,noatime')
        s.systemd_mount(s.r())
        result = m.verify(j.state, s)
        self.assertEqual(result['observation']['loop'], '/dev/loop11')
        self.assertEqual(before, j.durable)
        self.assertTrue(self.provision(j, s)['readonly'])
        self.assertEqual(s.format_calls, 1)

    def test_pending_seal_after_reboot_closes_same_volume_before_any_admission(self):
        c, j, s = self.fixture()
        self.provision(j, s)
        j.state['material_volume']['pending'] = 'seal'
        j.save()
        s.reboot()
        with self.assertRaises(m.VolumeError):
            m.verify_boot_source(j.state, s)
        result = self.seal(j, s)
        self.assertTrue(result['readonly'])
        self.assertEqual(s.format_calls, 1)

    def test_boot_never_acquires_rw_or_accepts_incomplete_or_dirty_filesystem(self):
        c, j, s = self.fixture()
        self.provision(j, s)
        s.reboot()
        for pending in (None, 'seal', 'maintenance'):
            j.state['material_volume']['pending'] = pending
            with self.assertRaises(m.VolumeError):
                m.verify_boot_source(j.state, s)
        c, j, s = self.ready()
        s.reboot()
        s.clean = False
        with self.assertRaises(m.VolumeError):
            m.verify_boot_source(j.state, s)
        self.assertIsNone(s.link)

    def test_explicit_initial_preparation_resume_after_reboot_each_recorded_phase(self):
        c, j, s = self.fixture()
        self.provision(j, s)
        labels = list(c.seen)
        for ordinal, label in enumerate(labels, 1):
            clock, journal, system = self.fixture(ordinal)
            try:
                self.provision(journal, system)
            except Crash:
                pass
            journal.restart()
            phase = journal.state['material_volume']['phase']
            if phase not in ('attached', 'mounted', 'writable'):
                continue
            with self.subTest(phase=phase, boundary=label):
                system.reboot()
                clock.fail = None
                result = self.provision(journal, system)
                self.assertFalse(result['readonly'])
                self.assertEqual(result['observation']['boot_id'], system.boot)
                self.assertEqual(system.format_calls, 1)

    def test_foreign_image_loop_mount_uuid_custody_and_mount_replacement_are_denied(self):
        changes = {
            'image': lambda s: s.image.update(inode=999),
            'uuid': lambda s: setattr(s, 'filesystem_uuid', 'f'*32),
            'verity': lambda s: setattr(s, 'features', False),
            'loop': lambda s: s.link['image'].update(inode=999),
            'mount': lambda s: s.mounted.update(number=77),
            'rw': lambda s: s.mounted.update(readonly=False),
            'owner': lambda s: setattr(s, 'owner', (55, 99)),
            'same-boot-replace': lambda s: setattr(s, 'mount_id', 500),
        }
        for name, change in changes.items():
            with self.subTest(change=name):
                c, j, s = self.ready()
                change(s)
                events = list(s.events)
                with self.assertRaises(m.VolumeError):
                    m.verify(j.state, s)
                self.assertEqual(events, s.events)

    def test_unrecorded_named_file_is_not_adopted_or_deleted(self):
        c, j, s = self.fixture()
        s.image = {'device': 99, 'inode': 666}
        with self.assertRaisesRegex(m.VolumeError, 'image_identity'):
            self.provision(j, s)
        self.assertEqual(s.image['inode'], 666)
        self.assertEqual(s.format_calls, 0)

    def test_pending_mkfs_never_reformats_partial_or_foreign_bytes(self):
        c, j, s = self.fixture()
        self.provision(j, s)
        s.mounted = s.link = None
        j.state['material_volume'].update(phase='allocated', pending='format')
        j.save()
        for broken in ('missing', 'uuid', 'features', 'unclean'):
            old = (s.formatted, s.filesystem_uuid, s.features, s.clean)
            if broken == 'missing': s.formatted = False
            if broken == 'uuid': s.filesystem_uuid = '0'*32
            if broken == 'features': s.features = False
            if broken == 'unclean': s.clean = False
            with self.subTest(broken=broken), self.assertRaises(m.VolumeError):
                self.provision(j, s)
            self.assertEqual(s.format_calls, 1)
            s.formatted, s.filesystem_uuid, s.features, s.clean = old

    def test_disk_full_before_create_and_mid_allocation_preserves_original_intent(self):
        c, j, s = self.fixture()
        s.space = False
        with self.assertRaisesRegex(m.VolumeError, 'insufficient_image_space'):
            self.provision(j, s)
        self.assertIsNone(s.image)
        s.space = True
        allocate = s.allocate
        def full(r):
            s.space = False
            allocate(r)
        s.allocate = full
        with self.assertRaises(OSError) as error:
            self.provision(j, s)
        self.assertEqual(error.exception.errno, errno.ENOSPC)
        identity = copy.deepcopy(s.image)
        self.assertEqual(j.durable['material_volume']['pending'], 'allocate')
        s.space = True
        s.allocate = allocate
        j.restart()
        self.provision(j, s)
        self.assertEqual(identity, s.image)

    def test_busy_drain_and_busy_unmount_never_cancel_force_or_delete(self):
        c, j, s = self.ready()
        previous = list(s.events)
        s.guard_ok = False
        with self.assertRaisesRegex(m.VolumeError, 'native_active_work_busy'):
            m.acquire_writable(j.state, j.save, s, quiescent=s.guard)
        self.assertEqual(previous, s.events)
        s.guard_ok = True
        s.busy = True
        image = copy.deepcopy(s.image)
        with self.assertRaises(OSError) as error:
            m.retain(j.state, j.save, s, quiescent=s.guard)
        self.assertEqual(error.exception.errno, errno.EBUSY)
        self.assertEqual(image, s.image)
        self.assertIsNotNone(s.mounted)
        self.assertEqual(j.durable['material_volume']['pending'], 'retain')

    def test_changed_paths_capacity_and_required_guard_rejected(self):
        for key, value in [('image', '/dev/sda'), ('mountpoint', '/tmp/other'),
                           ('checkpoint', m.MOUNT+'/checkpoint'), ('control_uid', 0),
                           ('capacity_bytes', True), ('host_reserve_bytes', 0)]:
            c, j, s = self.fixture()
            j.state['material_volume'][key] = value
            with self.subTest(key=key), self.assertRaises(m.VolumeError):
                self.provision(j, s)
            self.assertEqual(s.events, [])
        c, j, s = self.fixture()
        with self.assertRaisesRegex(m.VolumeError, 'stopped_lifecycle_guard'):
            m.provision(j.state, j.save, s, quiescent=None)


class ParserTests(unittest.TestCase):
    def superblock(self, r):
        data = bytearray(1024)
        for offset, value in [(4, r['capacity_bytes']//4096), (0x18, 2), (0x1c, 2),
                              (0x5c, 4), (0x60, 0x40), (0x64, 0x8000)]:
            struct.pack_into('<I', data, offset, value)
        struct.pack_into('<HH', data, 0x38, 0xef53, 1)
        data[0x68:0x78] = bytes.fromhex(r['filesystem_uuid'])
        return data

    def test_superblock_requires_exact_uuid_geometry_verity_internal_journal_clean(self):
        r = m.plan(control_uid=1000, control_gid=999)
        raw = self.superblock(r)
        m._superblock(raw, r, clean=True)
        mutations = [(0x68, 'B', 12), (0x38, 'H', 0), (0x18, 'I', 0),
                     (0x1c, 'I', 3), (4, 'I', 7), (0x5c, 'I', 0),
                     (0x60, 'I', 0x48), (0x64, 'I', 0), (0x3a, 'H', 0),
                     (0x60, 'I', 0x44), (0xe8, 'I', 99)]
        for offset, kind, value in mutations:
            with self.subTest(offset=offset, value=value):
                changed = bytearray(raw)
                struct.pack_into('<'+kind, changed, offset, value)
                with self.assertRaises(m.VolumeError):
                    m._superblock(changed, r, clean=True)
        with self.assertRaises(m.VolumeError):
            m._superblock(raw[:99], r)

    def test_mountinfo_exact_parsing_and_no_source_name_as_identity(self):
        rows = m._mount_rows('91 22 7:3 / /var/lib/climax/materials ro,nosuid,nodev,noatime shared:1 - ext4 /dev/loop3 ro,noload\n'
                             '92 22 7:4 /sub\\040dir /other rw - ext4 /dev/loop4 rw\n')
        self.assertEqual(rows[0]['mount_id'], 91)
        self.assertEqual(rows[0]['device'], '7:3')
        self.assertEqual(rows[1]['root'], '/sub dir')
        for bad in ('missing separator', '91 22 7:x / /foo rw - ext4 /dev/loop3 rw',
                    '91 22 7:3 / /foo rw - ext4 /dev/loop3 rw extra'):
            with self.assertRaises(m.VolumeError):
                m._mount_rows(bad)

    def test_loop_uapi_size_status_mapping_and_unbound_result(self):
        self.assertEqual(m._LOOP_INFO.size, 232)
        system = object.__new__(m.LinuxSystem)
        raw = m._LOOP_INFO.pack(99, 123, 0, 0, 0, 8, 0, 0, 1, b'', b'', b'', 0, 0)
        def ioctl(fd, code, target, mutate):
            self.assertEqual(code, m._LOOP_GET_STATUS64)
            target[:] = raw
        with patch.object(m.fcntl, 'ioctl', side_effect=ioctl):
            row = system._loop_status(9)
        self.assertEqual(row['device'], 99)
        self.assertEqual(row['inode'], 123)
        self.assertEqual(row['number'], 8)
        self.assertEqual(row['flags'], 1)
        with patch.object(m.fcntl, 'ioctl', side_effect=OSError(errno.ENXIO, 'unbound')):
            self.assertIsNone(system._loop_status(9))
        with patch.object(m.fcntl, 'ioctl', side_effect=OSError(errno.EPERM, 'denied')):
            with self.assertRaises(OSError):
                system._loop_status(9)


class LinuxObservationTests(unittest.TestCase):
    """Exercise the real observation implementation with UAPI responses mocked."""
    def fixture(self):
        r = m.plan(control_uid=1000, control_gid=999)
        r.update(image_identity={'device': 99, 'inode': 8}, mountpoint_identity={'device': 99, 'inode': 7})
        system = object.__new__(m.LinuxSystem)
        @contextmanager
        def descriptor(*args, **kwargs):
            yield 77
        system._image = system._content = descriptor
        system._filesystem = lambda *args, **kwargs: None
        system._loop = lambda r: {'number': 8}
        mount = dict(mount_id=45, device='7:8', root='/', target=m.MOUNT,
                     filesystem='ext4', options={'ro', 'nosuid', 'nodev', 'noatime'},
                     super_options={'ro'}, source='arbitrary-cosmetic-source-name')
        system._mounts = lambda: ([mount], mount)
        info = SimpleNamespace(st_dev=os.makedev(7, 8), st_ino=2, st_uid=1000,
                               st_gid=999, st_mode=0o40700)
        fs = SimpleNamespace(f_flag=os.ST_RDONLY)
        output = bytearray([16]) + bytearray.fromhex(r['filesystem_uuid'])
        def ioctl(fd, operation, out, mutate):
            self.assertEqual(operation, m._FS_IOC_GETFSUUID)
            out[:] = output
        return r, system, mount, info, fs, output, ioctl

    def observe(self, fixture):
        r, system, mount, info, fs, output, ioctl = fixture
        with patch.object(m.os, 'fstat', return_value=info), patch.object(m.os, 'fstatvfs', return_value=fs), \
             patch.object(m.fcntl, 'ioctl', side_effect=ioctl), \
             patch.object(m, '_mount_id', return_value=45), \
             patch.object(m, '_read_identity_marker'), \
             patch.object(m.Path, 'read_text', return_value='00000000-0000-4000-8000-000000000001\n'):
            return system.observe(r, readonly=True)

    def test_marker_absence_allowed_only_for_fresh_rw_pre_custody(self):
        # Real _observe branching, with only kernel/backing adapters modeled.
        for phase, pending, readonly, owner, permitted in (
            ('attached', 'mount', False, False, True),
            ('mounted', None, False, False, True),
            ('mounted', 'custody', False, False, True),
            ('mounted', 'custody', False, True, False),
            ('writable', None, False, False, False),
            ('sealed', None, True, False, False),
            ('sealed', 'maintenance', False, False, False),
            ('retained', 'reactivate', True, False, False),
            ('writable', 'retain', False, False, False),
            ('attached', 'mount', True, False, False),
        ):
            with self.subTest(phase=phase,pending=pending,readonly=readonly,owner=owner):
                r,system,mount,info,fs,*_=self.fixture()
                r.update(phase=phase,pending=pending)
                fs.f_flag=os.ST_RDONLY if readonly else 0
                if not readonly:mount['options'].remove('ro');mount['options'].add('rw')
                with patch.object(m.os,'fstat',return_value=info),patch.object(m.os,'fstatvfs',return_value=fs), \
                     patch.object(m,'_mount_id',return_value=45),patch.object(m,'_kernel_uuid',return_value=None), \
                     patch.object(m,'_read_identity_marker',side_effect=FileNotFoundError('identity marker missing')) as marker, \
                     patch.object(m.Path,'read_text',return_value='00000000-0000-4000-8000-000000000001\n'):
                    if permitted:
                        system._observe(r,readonly=readonly,owner=owner);marker.assert_not_called()
                    else:
                        with self.assertRaises(FileNotFoundError):system._observe(r,readonly=readonly,owner=owner)
                        marker.assert_called_once()

    def test_held_fd_mount_must_match_the_selected_mountinfo(self):
        fixture=self.fixture()
        with patch.object(m,'_mount_id',return_value=46):
            r,system,mount,info,fs,*_=fixture
            with patch.object(m.os,'fstat',return_value=info):
                with self.assertRaisesRegex(m.VolumeError,'mounted_root_identity'):
                    system.observe(r,readonly=True)

    def test_actual_observer_binds_uuid_device_mount_root_mode_and_st_rdonly(self):
        self.assertEqual(self.observe(self.fixture())['mount_id'], 45)
        changes = {
            'wrong source device': lambda f: f[2].update(device='7:9'),
            'subdirectory bind': lambda f: f[2].update(root='/foreign'),
            'foreign filesystem': lambda f: f[2].update(filesystem='xfs'),
            'missing nodev': lambda f: f[2]['options'].remove('nodev'),
            'missing nosuid': lambda f: f[2]['options'].remove('nosuid'),
            'missing noatime': lambda f: f[2]['options'].remove('noatime'),
            'noexec': lambda f: f[2]['options'].add('noexec'),
            'mountinfo readonly mismatch': lambda f: f[2]['options'].remove('ro'),
            'statvfs writable': lambda f: setattr(f[4], 'f_flag', 0),
            'wrong mounted stdev': lambda f: setattr(f[3], 'st_dev', os.makedev(7, 9)),
            'wrong root inode': lambda f: setattr(f[3], 'st_ino', 44),
            'wrong content owner': lambda f: setattr(f[3], 'st_uid', 500),
            'wrong content group': lambda f: setattr(f[3], 'st_gid', 500),
            'wrong content mode': lambda f: setattr(f[3], 'st_mode', 0o40755),
            'wrong UUID': lambda f: f[5].__setitem__(1, (f[5][1]+1) % 256),
        }
        for name, change in changes.items():
            with self.subTest(change=name):
                fixture = self.fixture()
                change(fixture)
                with self.assertRaises(m.VolumeError):
                    self.observe(fixture)

    def test_actual_observer_rejects_second_mount_of_same_loop(self):
        fixture = self.fixture()
        r, system, mount, *rest = fixture
        system._mounts = lambda: ([mount, dict(mount, target='/foreign')], mount)
        with self.assertRaisesRegex(m.VolumeError, 'mount_identity'):
            self.observe(fixture)

    def test_actual_loop_inventory_rejects_duplicate_partial_encrypted_and_wrong_flags(self):
        r = m.plan(control_uid=1000, control_gid=999)
        r['image_identity'] = {'device': 99, 'inode': 77}
        system = object.__new__(m.LinuxSystem)
        @contextmanager
        def descriptor(number):
            yield number
        system._loop_fd = descriptor
        loop = dict(device=99, inode=77, offset=0, size_limit=0, number=8,
                    encryption=0, key_size=0, flags=1)
        system._loop_status = lambda fd: dict(loop, number=fd)
        with patch.object(m.os, 'listdir', return_value=['loop8']):
            self.assertEqual(system._loops(r), [loop])
            for key, value in [('offset', 4096), ('size_limit', 4096), ('encryption', 1), ('key_size', 1), ('flags', 8)]:
                with self.subTest(key=key):
                    previous = loop[key]
                    loop[key] = value
                    with self.assertRaisesRegex(m.VolumeError, 'loop_mapping_changed'):
                        system._loops(r)
                    loop[key] = previous
        with patch.object(m.os, 'listdir', return_value=['loop8', 'loop9']):
            with self.assertRaisesRegex(m.VolumeError, 'duplicate_loop'):
                system._loops(r)


if __name__ == '__main__':
    unittest.main()
