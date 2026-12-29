"""Restore the original sealed materials volume of a stopped guided setup."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from contextlib import contextmanager
import sys


def require(condition, code):
    if not condition:
        raise RuntimeError(code)


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def exact(path, expected, *, writable=False):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
            and info.st_uid == 0 and info.st_nlink == 1 and not info.st_mode & 0o022
            and (writable or not info.st_mode & 0o222)
            and sha(path) == expected, "setup_continuation_changed")
    return info


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def scratch_properties(uid, gid):
    require(type(uid) is int and uid > 0 and type(gid) is int and gid > 0,
            "setup_continuation_owner")
    return [
        "--property=TemporaryFileSystem=/tmp:rw,nodev,nosuid,noexec,size=64M,nr_inodes=4096,mode=0700,uid="
        + str(uid) + ",gid=" + str(gid),
        "--property=PrivateMounts=yes",
    ]


def verified_release(epoch, recovery_sha, dispatch_sha):
    require(re.fullmatch("[0-9a-f]{32}", epoch) is not None, "setup_continuation_epoch")
    controller = Path(__file__).resolve(strict=True).parent
    root = controller.parent
    require(controller.name == "controller" and root.parent == Path("/tmp")
            and re.fullmatch("climax-migration-root-[0-9a-f]{32}", root.name),
            "setup_continuation_root")
    dispatch_path = controller / "recovery-dispatch.py"
    exact(dispatch_path, dispatch_sha)
    d = module(dispatch_path, "climax_setup_continuation_dispatch")
    recovery_path = controller / "s0-recovery.json"
    exact(recovery_path, recovery_sha)
    recovery = d._controller_s0_recovery_record(d._controller_json(recovery_path.read_bytes()))
    epoch_record = d._controller_json((controller / ("epoch-" + epoch + ".json")).read_bytes())
    require(epoch_record["recovery_sha256"] == recovery_sha
            and epoch_record["request_sha256"] == recovery["request_sha256"],
            "setup_continuation_original_epoch")
    original = controller / "s0-input.json"
    exact(original, recovery["input_sha256"])
    descriptor = d._controller_json(original.read_bytes())
    isolation = d._controller_json((controller / ("isolation-" + epoch + ".json")).read_bytes())
    require(isolation["epoch"] == epoch and isolation["execution_authority"] == descriptor["execution_authority"],
            "setup_continuation_isolation")
    d._controller_isolation(isolation, root, d._controller_device_programs())
    budget = descriptor["observation_budget"]
    launch = {"subject": descriptor["test_source"],
              "limits": {"minimum_free_bytes": budget["minimum_free_bytes"],
                         "maximum_growth_bytes": budget["maximum_owned_bytes"]}}

    def check_mount():
        d._controller_observation_budget(launch, descriptor, root, isolation)

    check_mount()
    release_sha = descriptor["legacy"]["package"]["sha256"]
    release = Path("/opt/climax/releases") / release_sha
    raw = (release / "manifest.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == release_sha, "setup_continuation_release")
    # Check membership, root custody, modes and digest before installed imports.
    assembly_path = controller / "controller_observation_assembly.py"
    prepared = d._controller_json((controller / "prepared.json").read_bytes())
    exact(assembly_path, prepared["driver"]["tools/climax/production/controller_observation_assembly.py"])
    assembly = module(assembly_path, "climax_setup_continuation_assembly")
    for path in (release, *release.rglob("*")):
        info = path.lstat()
        require(info.st_uid == 0 and not stat.S_ISLNK(info.st_mode) and not info.st_mode & 0o022,
                "setup_continuation_release_custody")
    assembly.verify_inventory(release, d._controller_json(raw), raw)
    sys.path.insert(0, str(release))
    return controller, recovery, release_sha, check_mount


def restore(epoch, recovery_sha, dispatch_sha, journal_sha, image_sha, genesis_sha, intent_sha, plan_sha,
            owner_sha=None, capacity_sha=None):
    controller, recovery, release_sha, check_mount = verified_release(epoch, recovery_sha, dispatch_sha)
    import install
    import material_volume
    import setup

    image = Path(material_volume.IMAGE)
    journal = Path("/etc/climax/install-state.sqlite3")
    auth = Path("/var/lib/climax/authority-owner")
    genesis = auth / "native/GENESIS"
    intent = auth / "native/SETUP-INTENT"
    image_info = exact(image, image_sha, writable=True)
    require((image_info.st_dev, image_info.st_ino, image_info.st_size) ==
            tuple(recovery["image"][key] for key in ("dev", "ino", "bytes")),
            "setup_continuation_image")
    # The Authority records are owned by the existing dedicated operator,
    # while the enclosing placement and installation journal are root-owned.
    def original_authority():
        records = [(genesis, genesis_sha), (intent, intent_sha)]
        if owner_sha is not None:
            records.append((auth / "bootstrap-owner.json", owner_sha))
        for path, expected in records:
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and (info.st_uid, info.st_gid) == owner and stat.S_IMODE(info.st_mode) == 0o600
                    and sha(path) == expected, "setup_continuation_authority_changed")

    system = install.System()
    with system.lease():
        exact(journal, journal_sha, writable=True)
        state = setup.load_state(system)
        saved = state["setup"]
        plan_path = controller / "s0-setup-plan.json"
        exact(plan_path, plan_sha)
        planned = json.loads(plan_path.read_bytes())
        if owner_sha is None:
            require(state["phase"] == "awaiting_native_enrollment" and saved["phase"] == "owner_initialize"
                    and "owner_initialize" not in saved["completed"]
                    and saved["last_error"]["code"] == "snapshot_inconclusive"
                    and not (auth / "bootstrap-owner.json").exists(), "setup_continuation_owner_already_initialized")
        elif capacity_sha is None:
            # Preserve the completed owner receipt, enrollment and cohort.
            require(state["phase"] == "services_published" and saved["phase"] == "native_genesis"
                    and {"owner_initialize", "host_accept", "initializing"} <= saved["completed"].keys()
                    and "native_genesis" not in saved["completed"]
                    and saved["last_error"]["code"] == "host_custody_unit",
                    "setup_continuation_native_genesis_state")
        else:
            import completion_storage
            require(state["phase"] == "services_published" and saved["phase"] == "management_start"
                    and {"native_genesis", "recovery_only", "management"} <= saved["completed"].keys()
                    and saved["waiting"]["kind"] == "completion_capacity",
                    "setup_continuation_funded_start_state")
            exact(completion_storage.RUNTIME, capacity_sha)
            locator, binding, installed, manifest = install.installed_inputs(system)
            require(installed.name == release_sha, "setup_continuation_release")
            completion_storage.setup_runtime(system, locator, binding, installed, manifest)
        require(planned["input"]["sha256"] == recovery["input_sha256"]
                and planned["planned"]["plan"] == saved["intent"]
                and "material_activate" in saved["completed"], "setup_continuation_original_installation")
        owner = state["plan"]["accounts"]["operator"]["uid"], state["plan"]["native_group"]["gid"]
        original_authority()
        volume = state["material_volume"]
        completed = saved["completed"]["material_seal"]
        observation = volume["observation"]
        require(volume["phase"] == "sealed" and volume["pending"] is None and observation is not None
                and all(volume[key] == completed[key] for key in ("image_identity", "filesystem_uuid")),
                "setup_continuation_material_state")
        def stopped():
            if capacity_sha is None:
                setup.fresh_quiescent(state, system)
            else:
                import host
                for unit in install.OWNED_UNITS:
                    host._stopped_unit(unit)
                exact(completion_storage.RUNTIME, capacity_sha)
            original_authority()

        def checkpoint():
            setup.checkpoint(state, system)

        stopped()
        adapter = material_volume.LinuxSystem()
        adapter.verify_retained(volume)
        material_volume.retain(state, checkpoint, system=adapter, quiescent=stopped)
        restored = material_volume.reactivate(state, checkpoint, system=adapter, quiescent=stopped)
        require(restored == material_volume.verify(state, system=adapter),
                "setup_continuation_mount_changed")
        require(exact(image, image_sha, writable=True).st_ino == image_info.st_ino,
                "setup_continuation_image_changed")
        check_mount()
    return {"original_mount": observation, "restored_mount": restored["observation"],
            "readonly": restored["readonly"], "filesystem_uuid": restored["filesystem_uuid"],
            "intent_sha256": saved["intent_sha256"], "release_sha256": release_sha,
            "scratch": scratch_properties(*owner), "native_genesis_unchanged": True}


PRIMARY_BUS = Path("/run/dbus/system_bus_socket")
OWNER_BUS = Path("/run/dbus/climax-setup-owner.sock")
BUS_RUNTIME = Path("/run/climax-setup-bus")
BUS_SOCKET_UNIT = Path("/run/systemd/system/climax-setup-owner-bus.socket")
BUS_DROPIN = Path("/run/systemd/system/dbus.service.d/80-climax-setup-owner.conf")


def owner_bus_policy(original, operator):
    require(re.fullmatch("[a-z_][a-z0-9_-]{0,31}", operator) is not None
            and original.count('<allow user="root"/>') == 1 and original.endswith("</busconfig>\n"),
            "setup_continuation_bus_policy")
    allowed = []
    for destination, interface, methods in (
        ("org.freedesktop.DBus", "org.freedesktop.DBus", ("Hello", "GetNameOwner", "NameHasOwner")),
        ("org.freedesktop.systemd1", "org.freedesktop.systemd1.Manager", ("GetUnit", "LoadUnit")),
        ("org.freedesktop.systemd1", "org.freedesktop.DBus.Properties", ("Get", "GetAll")),
    ):
        for method in methods:
            allowed.append(f'<allow send_destination="{destination}" send_interface="{interface}" send_member="{method}"/>')
    for sender in ("org.freedesktop.DBus", "org.freedesktop.systemd1"):
        allowed.append(f'<allow receive_sender="{sender}" receive_requested_reply="true"/>')
    prefix = original.removesuffix("</busconfig>\n")
    prefix = prefix.replace('<allow user="root"/>', f'<allow user="root"/><allow user="{operator}"/>')
    return prefix + f'<policy user="{operator}">' + "".join(allowed) + "</policy></busconfig>\n"


def socket_identity(path, uid, gid):
    info = path.lstat()
    require(stat.S_ISSOCK(info.st_mode) and (info.st_uid, info.st_gid) == (uid, gid)
            and stat.S_IMODE(info.st_mode) == 0o600, "setup_continuation_bus_socket")
    return info.st_dev, info.st_ino


def private_bus(action, epoch, recovery_sha, dispatch_sha):
    _, _, _, check_mount = verified_release(epoch, recovery_sha, dispatch_sha)
    import install
    import setup

    system = install.System()
    with setup.setup_state_observation(system) as state:
        role = state["plan"]["accounts"]["operator"]
        uid, gid = role["uid"], state["plan"]["native_group"]["gid"]
        require((uid, gid) == (1000, 997), "setup_continuation_bus_owner")
        if action in ("enable", "activate-prepared"):
            require(state["setup"]["phase"] in ("native_genesis", "management_start")
                    and all(system.inactive(unit, allow_missing=True) for unit in install.OWNED_UNITS),
                    "setup_continuation_bus_phase")
    primary = socket_identity(PRIMARY_BUS, 0, 0)
    config = BUS_RUNTIME / "owner-bus.conf"
    policy = owner_bus_policy(Path("/etc/dbus-1/fixture-system.conf").read_text(), role["name"])
    socket_unit = ("[Unit]\nDefaultDependencies=no\n[Socket]\n"
                   f"ListenStream={OWNER_BUS}\nService=dbus.service\nSocketMode=0600\n"
                   f"SocketUser={uid}\nSocketGroup={gid}\n")
    dropin = ("[Service]\nExecStart=\n"
              "ExecStart=/usr/bin/dbus-daemon --nofork --nopidfile --systemd-activation "
              f"--address=systemd: --config-file={config}\n")
    files = {config: policy, BUS_SOCKET_UNIT: socket_unit, BUS_DROPIN: dropin}

    def systemctl(*args):
        subprocess.run(["/usr/bin/systemctl", *args], check=True, timeout=15,
                       env={"PATH": "/usr/bin:/bin", "LANG": "C"})

    if action == "enable":
        require(not any(path.exists() or path.is_symlink() for path in (*files, OWNER_BUS)),
                "setup_continuation_bus_already_present")
        BUS_RUNTIME.mkdir(mode=0o700)
        BUS_DROPIN.parent.mkdir(mode=0o755)
        for path, content in files.items():
            with path.open("x") as stream:
                stream.write(content)
            path.chmod(0o444)
        systemctl("daemon-reload")
    else:
        require(action in ("activate-prepared", "disable"), "setup_continuation_bus_action")
        for path, content in files.items():
            exact(path, hashlib.sha256(content.encode()).hexdigest())

    if action == "disable":
        secondary = socket_identity(OWNER_BUS, uid, gid)
        systemctl("stop", "dbus.service")
        systemctl("stop", BUS_SOCKET_UNIT.name)
        if OWNER_BUS.exists():
            require(socket_identity(OWNER_BUS, uid, gid) == secondary, "setup_continuation_bus_replaced")
            OWNER_BUS.unlink()
        for path in files:
            path.unlink()
        BUS_RUNTIME.rmdir()
        BUS_DROPIN.parent.rmdir()
        systemctl("daemon-reload")
        systemctl("start", "dbus.service")
        require(not OWNER_BUS.exists() and not OWNER_BUS.is_symlink(), "setup_continuation_bus_still_present")
    else:
        require(not OWNER_BUS.exists() and not OWNER_BUS.is_symlink(), "setup_continuation_bus_already_present")
        # The fixture daemon must be down when a second activation socket is
        # started. The original socket stays bound with its root-only custody.
        systemctl("stop", "dbus.service")
        require(socket_identity(PRIMARY_BUS, 0, 0) == primary, "setup_continuation_primary_bus_changed")
        systemctl("start", BUS_SOCKET_UNIT.name)
        systemctl("start", "dbus.service")
        socket_identity(OWNER_BUS, uid, gid)
    require(socket_identity(PRIMARY_BUS, 0, 0) == primary, "setup_continuation_primary_bus_changed")
    check_mount()
    return {"action": action, "epoch": epoch, "owner": [uid, gid],
            "policy_sha256": hashlib.sha256(policy.encode()).hexdigest(), "primary_unchanged": True}


def protect_fixture_tmp(epoch, recovery_sha, dispatch_sha):
    _, _, _, check_mount = verified_release(epoch, recovery_sha, dispatch_sha)
    root = Path("/run/systemd/system")
    require(root.resolve(strict=True) == root and root.stat().st_uid == 0
            and not root.stat().st_mode & 0o022, "setup_continuation_runtime_unit_root")
    import install
    system = install.System()
    require(all(system.inactive(name, allow_missing=True) for name in install.OWNED_UNITS),
            "setup_continuation_fixture_owner_live")
    # The guest's default /tmp mount would cover the fixture's authenticated
    # control mount. Its tmpfiles setup would also alter the anchor directory
    # after that mount is suppressed. Both masks are private and epoch-local.
    names = ("tmp.mount", "systemd-tmpfiles-setup.service")
    for name in names:
        path = root / name
        require(not path.exists() and not path.is_symlink(), "setup_continuation_runtime_unit_changed")
        path.symlink_to("/dev/null")
    subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=True, timeout=15)
    for name in names:
        result = subprocess.run(["/usr/bin/systemctl", "show", name, "--property=LoadState"],
                                check=True, capture_output=True, text=True, timeout=10)
        require(result.stdout == "LoadState=masked\n", "setup_continuation_runtime_mask_failed")
    check_mount()
    return {"epoch": epoch, "fixture_runtime_masks": list(names)}


def service_scratch(epoch, recovery_sha, dispatch_sha):
    """Give the private manager a bounded scratch path for its native services."""
    _, _, _, check_mount = verified_release(epoch, recovery_sha, dispatch_sha)
    import install
    import setup

    system = install.System()
    with setup.setup_state_observation(system) as state:
        role = state["plan"]["accounts"]["operator"]
        uid, gid = role["uid"], state["plan"]["native_group"]["gid"]
        require(state["setup"]["phase"] == "management_start"
                and (uid, gid) == (1000, 997)
                and all(system.inactive(name, allow_missing=True) for name in install.OWNED_UNITS),
                "setup_service_scratch_phase")

    # The controller already mounts a private 64 MiB tmpfs here. Use it
    # without introducing another mount into the authenticated fixture tree.
    root = Path("/dev/shm")
    scratch = root / "climax-setup-scratch"
    info = root.lstat()
    stats = os.statvfs(root)
    mounts = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()
              if line.split()[4] == str(root)]
    require(root.resolve(strict=True) == root and (info.st_uid, info.st_gid) == (0, 0)
            and stat.S_IMODE(info.st_mode) == 0o1777 and len(mounts) == 1
            and mounts[0][mounts[0].index("-")+1:mounts[0].index("-")+3] == ["tmpfs", "tmpfs"]
            and {"nodev", "nosuid"} <= set(mounts[0][5].split(","))
            and 0 < stats.f_blocks * stats.f_frsize <= 64 * 1024 * 1024 and stats.f_files > 0,
            "setup_service_scratch_custody")

    def manager(*args):
        return subprocess.run(["/usr/bin/systemctl", *args], check=True, capture_output=True,
                              text=True, timeout=15).stdout

    require(not any(line.startswith("TMPDIR=") for line in manager("show-environment").splitlines()),
            "setup_service_scratch_environment_exists")
    scratch.mkdir(mode=0o700)
    selected = False
    try:
        os.chown(scratch, uid, gid, follow_symlinks=False)
        leaf = scratch.lstat()
        require(scratch.resolve(strict=True) == scratch and leaf.st_dev == info.st_dev
                and (leaf.st_uid, leaf.st_gid, stat.S_IMODE(leaf.st_mode)) == (uid, gid, 0o700),
                "setup_service_scratch_owner")
        manager("set-environment", f"TMPDIR={scratch}")
        selected = True
        require(f"TMPDIR={scratch}" in manager("show-environment").splitlines(),
                "setup_service_scratch_environment")
        check_mount()
    except BaseException:
        if selected:
            manager("unset-environment", f"TMPDIR={scratch}")
        scratch.rmdir()
        raise
    return {"epoch": epoch, "scratch": str(scratch), "owner": [uid, gid],
            "max_bytes": stats.f_blocks * stats.f_frsize, "mount_id": mounts[0][0]}


def cache_identity_refresh(before, after):
    """Permit a receipt change only for the authenticated cache's file identity."""
    from runtime_host import CACHE

    def stable_fields(receipt):
        rows = receipt["dependencies"]
        caches = [row for row in rows if row["path"] == CACHE]
        require(len(caches) == 1, "setup_runtime_refresh_cache_identity")
        closure = [{k: v for k, v in row.items() if k != "identity" or row["path"] != CACHE} for row in rows]
        return (dict(receipt, dependencies=closure), caches[0]["identity"])

    old_fields, old_identity = stable_fields(before)
    new_fields, new_identity = stable_fields(after)
    require(old_fields == new_fields and old_identity != new_identity, "setup_runtime_refresh_dependencies_changed")


def refresh_management_runtime(system, state, check_mount, expected_activation, expected_capacity):
    """Refresh the stopped management cohort using the installed native publisher."""
    import completion_storage as capacity
    import host
    import install as i
    import installer_state_adapter as journal
    from runtime_host import validate

    setup = state["setup"]
    require(type(state) is journal.SelectedState and setup["phase"] == "management_start"
            and setup["waiting"] == {"kind": "completion_capacity", "phase": "management_start"}
            and "management_start" not in setup["completed"] and state["pending"] is None,
            "setup_runtime_refresh_phase")
    locator, binding, release, manifest = i.installed_inputs(system)
    require(binding["release"] == setup["intent"]["release_sha256"]
            and binding["purpose"] == "qualification", "setup_runtime_refresh_release")
    root = Path(locator["layout"]["host_root"])
    uid = locator["accounts"]["host"]["uid"]
    i.require_no_admin_rebind(system, root)
    path = i.CONFIG / "install-transaction.json"
    saved = state["cohort_switch"]
    marker = setup.get("runtime_refresh")
    transaction = "setup-runtime-refresh-" + expected_activation[:32]

    def stopped():
        system.installer_lease_check()
        check_mount()
        require(all(system.inactive(name, allow_missing=True) for name in i.OWNED_UNITS)
                and i.file_bytes(i.CONFIG / "installation.json", system, mode=0o644) == i.canonical(locator),
                "setup_runtime_refresh_custody")

    def funding(selected):
        proof = capacity.setup_runtime(system, locator, selected, release, manifest)
        value = json.loads(bytes.fromhex(proof["before_hex"]))
        book = Path(value["book"]["path"])
        result = book.with_name(book.name.removesuffix(".book.json") + ".result.json")
        require(sha(result) == expected_capacity, "setup_runtime_refresh_funding")
        return proof

    stopped()
    if marker is None:
        active = json.loads(i.file_bytes(root / "lifecycle/activation.json", system, uid=uid, mode=0o600))
        origin = i.setup_successor_origin(state, locator, binding, active)
        require(origin["activation_sha256"] == expected_activation, "setup_runtime_refresh_origin")
        status = system.current_status(release, manifest, locator, maintenance=True)
        require(status["activation_digest"] == expected_activation and status["current_bound"]
                and status["deployment"]["features"] == ["core"]
                and status["runtime_host"] == saved["runtime_host"] == setup["runtime_host"],
                "setup_runtime_refresh_origin")
        measured = system.capture_runtime(release, manifest, locator, ["core"], stopped)
        cache_identity_refresh(status["runtime_host"], measured)
        funded = funding(binding)
        request = dict(saved["request"], transaction_id=transaction,
                       expected_binding=origin["binding_sha256"], expected_activation=expected_activation)
        # Management projects only path and hash for runtime dependencies. The
        # cache bytes and every other input are identical, so leave its files in place.
        files, publication = i.setup_cohort_files(state, "management", system, locator, binding, release,
            manifest, dict(request, runtime_host=measured), None)
        require(publication is None and all(row["before_sha256"] == row["after_sha256"] for row in files),
                "setup_runtime_refresh_projection")
        journal.finish_completion(system, state, saved)
        if "storage_completion" in state:
            require(state["storage_completion"]["released"], "setup_runtime_refresh_prior_reserve")
            state.pop("storage_completion")
        journal.stage_setup_successor_original(state, origin["management_transaction"], origin["management_cohort_sha256"])
        marker = {"origin": origin, "capacity_sha256": expected_capacity, "transaction": transaction}
        setup["runtime_refresh"] = marker
        cohort_sha = i.digest(i.canonical(i.cohort_description([], binding["release"], transaction)))
        state["cohort_switch"] = saved = dict(setup_phase="runtime_refresh", transaction=transaction,
            request=request, deployment=saved["deployment"], evidence=saved["evidence"], files=[], completed=[],
            phase="prepared", old=binding, locator=locator, runtime_host=measured, completion_runtime=funded,
            cohort_sha256=cohort_sha, stop_scope_sha256=cohort_sha)
        i.checkpoint(path, state, system)
    else:
        origin = marker["origin"]
        require(marker["transaction"] == transaction == saved["transaction"]
                and marker["capacity_sha256"] == expected_capacity
                and origin["activation_sha256"] == expected_activation and saved["locator"] == locator,
                "setup_runtime_refresh_original_required")

    original = journal.setup_successor_original(state, origin["management_transaction"],
                                                 origin["management_cohort_sha256"])
    measured = saved["runtime_host"]
    cache_identity_refresh(original["runtime_host"], measured)
    validate(release, manifest, measured, features=["core"])
    require(saved["request"] == dict(original["request"], transaction_id=transaction,
                        expected_binding=origin["binding_sha256"], expected_activation=expected_activation)
            and i.digest(i.canonical(saved["old"])) == origin["binding_sha256"]
            and saved["deployment"] == original["deployment"] and saved["files"] == []
            and saved["cohort_sha256"] == i.digest(i.canonical(i.cohort_description([], binding["release"], transaction))),
            "setup_runtime_refresh_request")
    coupled = dict(saved["request"], runtime_host=measured,
        cohort={"schema": "climax.root-cohort/1", "sha256": saved["cohort_sha256"], "deployment": saved["deployment"]})

    def inspect(final=False):
        for row in original["files"]:
            raw = i.file_bytes(Path(row["path"]), system, uid=row["uid"], mode=row["mode"])
            require(i.digest(raw) == row["after_sha256"], "setup_runtime_refresh_projection")

    def verify():
        locator_now, selected, release_now, manifest_now = i.installed_inputs(system)
        require((locator_now, release_now, manifest_now) == (locator, release, manifest),
                "setup_runtime_refresh_selection")
        status = system.current_status(release, manifest, locator)
        require(status["activation_digest"] == saved["activation_digest"]
                and status["current_bound"] and status["runtime_host"] == measured
                and status["deployment"]["stage"] == "management", "setup_runtime_refresh_publication")
        _, after = capacity.setup_handoff_bytes(saved["completion_runtime"], status["activation_digest"])
        require(bytes.fromhex(funding(selected)["before_hex"]) == after, "setup_runtime_refresh_funding")
        return status["activation_digest"]

    inspect()
    if saved["phase"] != "complete":
        bound = capacity.setup_handoff_bound(host.activation_api().publication_capacity_bound(), saved)
        if journal.admit_completion(system, state, saved, bound) is not None:
            i.checkpoint(path, state, system)
        exchange = i.cohort_exchange(system, state, path, locator, saved, coupled, stopped, inspect)
        exchange = capacity.setup_runtime_handoff(system, saved, exchange, stopped)
        journal.consume_native_publication(system, state)
        result = system.cohort_transition(release, manifest, locator, coupled, exchange)
        require(result["release"] == binding["release"] and result["activation_digest"] == verify(),
                "setup_runtime_refresh_publication")
        # Retain the bootstrap receipt in the archived original cohort. The
        # execution cohort previews capacity using the new verified observation.
        require(setup["runtime_host"] == original["runtime_host"], "setup_runtime_refresh_origin")
        setup["runtime_host"] = measured
        saved["phase"] = "complete"
        state["service_publication"]["activation_digest"] = result["activation_digest"]
        i.checkpoint(path, state, system)
    active = verify()
    journal.finish_completion(system, state, saved)
    stopped()
    return {"transaction": transaction, "previous_activation": expected_activation, "activation": active,
            "capacity_receipt": expected_capacity, "native_capacity_reused": True}


def resume(epoch, recovery_sha, dispatch_sha, plan_sha, *approvals, runtime_refresh=None):
    controller, recovery, release_sha, check_mount = verified_release(epoch, recovery_sha, dispatch_sha)
    import host
    import install
    import material_volume
    import setup

    if runtime_refresh is not None:
        package = Path("/opt/climax/releases") / release_sha
        manifest = json.loads((package / "manifest.json").read_bytes())
        require(Path(sys.executable).resolve(strict=True)
                == (package / manifest["runtime_python"]["path"]).resolve(strict=True),
                "setup_runtime_refresh_packaged_interpreter_required")

    answer = {}
    for approval in approvals:
        step, sep, token = approval.partition("=")
        require(sep and step in ("host", "configuration", "local_access") and step not in answer
                and re.fullmatch("[0-9a-f]{64}", token), "setup_continuation_approval")
        answer[step] = token
    this_source = Path(__file__).read_text()

    class SetupSystem(install.System):
        native_child = 0

        @contextmanager
        def lifecycle_owner_transport(self, release, manifest, locator):
            # Keep each original call's UID, GID and FD handoff. The child
            # selects the restricted bus only for the packaged custody query.
            original = install.subprocess
            role = locator["accounts"]["host"]
            gid = locator["native_group"]["gid"]
            interpreter = str(release / manifest["runtime_python"]["path"])

            class Launcher:
                def __getattr__(self, attr):
                    return getattr(original, attr)

                def Popen(self, argv, **kwargs):
                    require(argv[:3] == [interpreter, "-I", "-B"]
                            and argv[3] in ("-c", str(release / "host.py"))
                            and (argv[3] == "-c" or argv[4] == "activate-cohort")
                            and kwargs["user"] == role["uid"] and kwargs["group"] == gid
                            and kwargs["extra_groups"] == []
                            and kwargs["pass_fds"], "setup_continuation_lifecycle_owner")
                    command = [*argv[:3], "-c", this_source, "lifecycle-owner", str(release), *argv[3:]]
                    return original.Popen(command, **kwargs)

            install.subprocess = Launcher()
            try:
                yield
            finally:
                install.subprocess = original

        def capture_runtime(self, release, manifest, locator, features, stopped):
            with self.lifecycle_owner_transport(release, manifest, locator):
                return super().capture_runtime(release, manifest, locator, features, stopped)

        def cohort_transition(self, release, manifest, locator, request, exchange, *, migration=None):
            require(migration is None, "setup_continuation_setup_only")
            with self.lifecycle_owner_transport(release, manifest, locator):
                return super().cohort_transition(release, manifest, locator, request, exchange)

        def _setup_owner_call(self, release, manifest, locator, step, body, *, timeout):
            # The root lifecycle caller stays in PID1's mount namespace. Only
            # the installed owner process receives the bounded scratch mount.
            require(step in setup.OWNER_STEPS and type(timeout) in (int, float) and 0 < timeout <= 180,
                    "setup_continuation_owner_step")
            require(release.name == release_sha, "setup_continuation_release_changed")
            role = locator["accounts"]["operator"]
            gid = locator["native_group"]["gid"]
            socket_identity(OWNER_BUS, role["uid"], gid)
            bus_mount = "--property=BindReadOnlyPaths=" + str(OWNER_BUS) + ":" + str(PRIMARY_BUS)
            self.native_child += 1
            name = f"climax-setup-owner-{os.getpid()}-{self.native_child}"
            command = [
                "/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--unit=" + name,
                "--service-type=exec", "--property=DefaultDependencies=no", "--property=Restart=no",
                "--property=KillMode=control-group", "--property=RuntimeMaxSec=" + str(timeout + 5),
                *scratch_properties(role["uid"], gid), bus_mount,
                str(release / manifest["runtime_python"]["path"]), "-I", "-B", "-c", this_source,
                "owner", str(release), step, str(timeout),
            ]
            child = subprocess.run(command, input=install.canonical(body), capture_output=True,
                                   timeout=timeout + 10, check=False)
            require(len(child.stdout) <= 262144 and len(child.stderr) <= 8192,
                    "setup_continuation_owner_response")
            if child.returncode:
                raise RuntimeError("setup_continuation_owner_worker_failed")
            result = json.loads(child.stdout)
            if set(result) == {"diagnostic"}:
                diagnostic = host.validate_cohort_diagnostic(result["diagnostic"], root_controller=True)
                raise host.StartupFailure(diagnostic, "setup_native_" + step.replace("-", "_") + "_incomplete")
            require(set(result) == {"result"} and isinstance(result["result"], dict),
                    "setup_continuation_owner_response")
            return result["result"]

    system = SetupSystem()
    with system.lease():
        state = setup.load_state(system)
        path = controller / "s0-setup-plan.json"
        exact(path, plan_sha)
        planned = json.loads(path.read_bytes())
        require(planned["input"]["sha256"] == recovery["input_sha256"]
                and state["setup"]["intent"] == planned["planned"]["plan"]
                and "resources" in state["setup"]["completed"],
                "setup_continuation_original_installation")
        material_volume.verify(state)
        try:
            if runtime_refresh is not None:
                require(all(re.fullmatch("[0-9a-f]{64}", value) for value in runtime_refresh),
                        "setup_runtime_refresh_arguments")
                return refresh_management_runtime(system, state, check_mount, *runtime_refresh)
            return setup.run_setup(system, interactive=False, output_fn=lambda _: None, approvals=answer)
        except ValueError as error:
            # The installed public logger intentionally collapses unknown codes.
            # Preserve a bounded validation label from this private setup only.
            code = str(error)
            print(json.dumps({"phase": setup.status(system)["phase"],
                              "validation": code if re.fullmatch("[a-z0-9_]+", code) else "validation_failed"}),
                  file=sys.stderr, flush=True)
            raise
        finally:
            check_mount()


def owner(release, step, timeout):
    release = Path(release)
    require(release.parent == Path("/opt/climax/releases")
            and re.fullmatch("[0-9a-f]{64}", release.name)
            and release.resolve(strict=True) == release,
            "setup_continuation_release")
    exact(release / "manifest.json", release.name)
    for name in ("host.py", "install.py"):
        expected = next(row["sha256"] for row in json.loads((release / "manifest.json").read_bytes())["files"]
                        if row["path"] == name)
        exact(release / name, expected)
    sys.path.insert(0, str(release))
    import host
    import install

    system = install.System()
    locator, _, current, manifest = install.installed_inputs(system)
    role = locator["accounts"]["operator"]
    tmp = Path("/tmp")
    info = tmp.stat()
    usage = os.statvfs(tmp)
    require(current == release and (info.st_uid, info.st_gid) == (role["uid"], locator["native_group"]["gid"])
            and stat.S_IMODE(info.st_mode) == 0o700 and usage.f_blocks * usage.f_frsize <= 64 * 1024**2
            and usage.f_files <= 4096, "setup_continuation_scratch_custody")
    body = json.loads(sys.stdin.buffer.read(262145))
    try:
        result = system._setup_owner_call(release, manifest, locator, step, body, timeout=float(timeout))
    except host.StartupFailure as error:
        return {"diagnostic": host.cohort_diagnostic(error)}
    return {"result": result}


def lifecycle_owner(release, *argv):
    release = Path(release)
    require(release.parent == Path("/opt/climax/releases") and re.fullmatch("[0-9a-f]{64}", release.name)
            and release.resolve(strict=True) == release and (os.geteuid(), os.getegid()) == (1000, 997),
            "setup_continuation_lifecycle_owner")
    socket_identity(OWNER_BUS, 1000, 997)
    exact(release / "manifest.json", release.name)
    manifest = json.loads((release / "manifest.json").read_bytes())
    host_path = release / "host.py"
    exact(host_path, next(row["sha256"] for row in manifest["files"] if row["path"] == "host.py"))
    sys.path.insert(0, str(release))
    import host

    fixed_units = {"climax-authority.service", "climax-host.service", "climax-connections.service"}
    fields = ",".join(host._TREE_FIELDS)

    class UnitStatusTransport:
        def __getattr__(self, attr):
            return getattr(subprocess, attr)

        def run(self, command, *args, **kwargs):
            if (len(command) == 5 and command[:2] == ["/usr/bin/systemctl", "show"]
                    and command[2] in fixed_units and command[3:] == ["--all", "--property=" + fields]):
                kwargs["env"] = dict(kwargs["env"], DBUS_SYSTEM_BUS_ADDRESS=f"unix:path={OWNER_BUS}")
            return subprocess.run(command, *args, **kwargs)

    host.subprocess = UnitStatusTransport()
    if argv[0] == "-c":
        require(len(argv) == 5 and argv[2] == str(release) and argv[4].isdigit(),
                "setup_continuation_capture_request")
        sys.argv = ["-c", *argv[2:]]
        exec(compile(argv[1], "<installed runtime capture>", "exec"), {"__name__": "__main__"})
    else:
        require(argv[:2] == (str(host_path), "activate-cohort"), "setup_continuation_cohort_request")
        sys.argv = list(argv)
        try:
            host.main()
        except Exception as error:
            print("CLImax composition unavailable: " + host.canonical(host.cohort_diagnostic(error)).decode(),
                  file=sys.stderr)
            sys.exit(1)


def refresh(epoch, recovery_sha, dispatch_sha, plan_sha, activation_sha, capacity_sha):
    return resume(epoch, recovery_sha, dispatch_sha, plan_sha, runtime_refresh=(activation_sha, capacity_sha))


if __name__ == "__main__":
    action, *args = sys.argv[1:]
    if action == "lifecycle-owner":
        lifecycle_owner(*args)
        sys.exit(0)
    print(json.dumps({"restore": restore, "resume": resume, "owner": owner, "bus": private_bus, "protect-tmp": protect_fixture_tmp, "refresh-runtime": refresh, "service-scratch": service_scratch}[action](*args), sort_keys=True))
