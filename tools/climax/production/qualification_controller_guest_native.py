"""Whole-guest Incus S0 qualification, not a nested manager or VM provisioner.

The local native owner must attest a fresh Incus query and guest identity before
staging the request. Root in this disposable VM is trusted for test purposes;
this is not a hostile-root security boundary. Never create/stop an Incus VM here.
"""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat

SCHEMA = "climax.controller-environment/2"
BOUNDARY = "incus-guest-native/1"
ROOT = Path("/var/lib/climax-qualification")
PACKAGE_ROOT = Path("/var/lib/climax-qualification-packages")
OWNER_SCHEMA = "climax.incus-owner-observation/1"
OWNER_MANAGED_SCHEMA = "climax.incus-owner-observation/2"
WITNESS_SCHEMA = "climax.incus-guest-boundary/1"
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
INSTALLED = ("/etc/climax", "/opt/climax", "/var/lib/climax", "/run/climax",
             "/usr/local/bin/climax", "/usr/libexec/climax")


def active(value):
    return type(value) is dict and value.get("schema") == SCHEMA


def root(value):
    return ROOT / ("controller-" + value["id"])


def shape(value, path_value, need, old_uuid):
    need(value.get("boundary") == BOUNDARY and set(value.get("target", {})) ==
         {"product_uuid", "machine_id", "boot_id", "instance_uuid", "instance_generation"},
         "guest_request_boundary")
    target = value["target"]
    need(all(type(target[k]) is str and re.fullmatch(UUID, target[k]) for k in
             ("product_uuid", "boot_id", "instance_uuid", "instance_generation"))
         and type(target["machine_id"]) is str
         and re.fullmatch("[0-9a-f]{32}", target["machine_id"])
         and target["product_uuid"] != old_uuid and target["instance_uuid"] != old_uuid,
         "guest_persistent_target_refused")
    ref = value.get("owner_observation")
    need(type(ref) is dict and set(ref) == {"path", "sha256"}
         and type(ref["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", ref["sha256"])
         and path_value(ref["path"]) == root(value) / "owner-observation.json",
         "guest_owner_observation_path")
    need(value["limits"]["memory_max_bytes"] <= 3 * 1024**3,
         "guest_os_memory_reserve")


def validate_observation(value, row, need):
    fields = {"schema", "host", "project", "name", "instance_uuid", "instance_generation",
              "type", "ephemeral", "profiles", "pool", "architecture",
              "image_fingerprint", "expanded_devices", "expanded_config",
              "root_disk", "guest", "host_state", "limits"}
    managed = type(row) is dict and row.get("schema") == OWNER_MANAGED_SCHEMA
    if managed:
        fields.add("managed_networks")
    need(type(row) is dict and set(row) == fields
         and row["schema"] in (OWNER_SCHEMA, OWNER_MANAGED_SCHEMA)
         and row["host"] == "ubuntu" and row["project"] == "user-1000"
         and row["type"] == "virtual-machine" and row["ephemeral"] is True
         and row["host_state"] == "running" and row["profiles"] == ["agent"]
         and row["pool"] == "ssd-ci" and row["architecture"] == "x86_64"
         and type(row["name"]) is str
         and (re.fullmatch(r"climax-migration-[a-z0-9-]{4,40}", row["name"])
              or managed and row["name"] == "migration-native")
         and type(row["image_fingerprint"]) is str
         and re.fullmatch("[0-9a-f]{64}", row["image_fingerprint"])
         and row["instance_uuid"] == value["target"]["instance_uuid"]
         and row["instance_generation"] == value["target"]["instance_generation"]
         and row["guest"] == {k: value["target"][k]
                             for k in ("product_uuid", "machine_id", "boot_id")},
         "guest_incus_identity")
    disk = row["root_disk"]
    need(type(disk) is dict and set(disk) == {"type", "path", "pool", "size_bytes"}
         and (disk["type"], disk["path"], disk["pool"]) == ("disk", "/", "ssd-ci")
         and type(disk["size_bytes"]) is int
         and 24 * 1024**3 <= disk["size_bytes"] <= 32 * 1024**3,
         "guest_root_disk")
    need(row["limits"] == {"cpus": 4, "memory_bytes": 4 * 1024**3},
         "guest_resource_ceiling")
    devices = row["expanded_devices"]
    need(type(devices) is dict and type(row["expanded_config"]) is dict,
         "guest_expanded_devices")
    disks = 0
    for name, device in devices.items():
        need(type(name) is str and type(device) is dict, "guest_expanded_devices")
        if device.get("type") == "disk":
            need(set(device) <= {"type", "path", "pool", "size", "size.state"}
                 and device.get("path") == "/" and device.get("pool") == "ssd-ci",
                 "guest_passthrough_device")
            disks += 1
        elif device.get("type") == "nic":
            if managed:
                networks = row["managed_networks"]
                need(type(networks) is dict and set(networks) == {"incusbr-1000"}
                     and networks["incusbr-1000"] == {
                         "name": "incusbr-1000", "type": "bridge", "managed": True,
                         "project": "default", "status": "Created"}
                     and name == "eth0"
                     and device == {"name": "eth0", "network": "incusbr-1000", "type": "nic"},
                     "guest_passthrough_device")
            else:
                need(device.get("nictype") in ("bridged", "ovn")
                     and not any(key in device for key in ("host_name", "physical", "pci", "source")),
                     "guest_passthrough_device")
        else:
            raise RuntimeError("guest_passthrough_device")
    need(disks == 1 and (not managed or
         sum(device.get("type") == "nic" for device in devices.values()) == 1)
         and all(not k.startswith(("raw.", "security.", "user.unsafe"))
                 for k in row["expanded_config"]), "guest_passthrough_device")
    return row


def target(E, value):
    need = E["need"]
    need(os.getuid() == os.geteuid() == 0 and os.uname().machine == "x86_64",
         "guest_native_root")
    base = root(value)
    E["directory"](ROOT, 0o700)
    E["directory"](base, 0o700)
    _, raw = E["dispatch"]._controller_read(value["owner_observation"], root_owned=True)
    need(E["canonical"](E["decode"](raw)) == raw, "guest_owner_canonical")
    row = validate_observation(value, E["decode"](raw), need)
    t = value["target"]
    need(Path("/sys/class/dmi/id/product_uuid").read_text().strip().lower() == t["product_uuid"]
         and Path("/etc/machine-id").read_text().strip() == t["machine_id"]
         and Path("/proc/sys/kernel/random/boot_id").read_text().strip().lower() == t["boot_id"],
         "guest_live_identity_changed")
    need(Path("/proc/1/comm").read_text().strip() == "systemd"
         and Path("/run/systemd/system").is_dir()
         and stat.S_ISSOCK(Path("/run/systemd/private").stat().st_mode)
         and stat.S_ISSOCK(Path("/run/dbus/system_bus_socket").stat().st_mode)
         and Path("/sys/fs/cgroup/cgroup.controllers").is_file(),
         "guest_normal_systemd_required")
    for kind in E["NAMESPACES"]:
        need(os.stat("/proc/self/ns/" + kind).st_ino == os.stat("/proc/1/ns/" + kind).st_ino,
             "guest_namespace_changed")
    dev = os.stat("/").st_dev
    for p in ("/etc", "/opt", "/var/lib", "/usr/local", "/usr/libexec"):
        if Path(p).exists():
            need(os.stat(p).st_dev == dev, "guest_foreign_mount")
    need(os.stat(base).st_dev == dev and E["backing_geometry"](base)["filesystem"] in ("ext4", "xfs"),
         "guest_root_backing")
    return {"instance": {k: row[k] for k in ("host", "project", "name", "instance_uuid",
                   "instance_generation", "pool", "image_fingerprint")},
            "boot_id": t["boot_id"], "machine_id": t["machine_id"],
            "product_uuid": t["product_uuid"], "namespaces": E["namespaces"](),
            "root_device": dev, "owner_observation": value["owner_observation"]}


def empty_guest(need):
    for path in INSTALLED:
        p = Path(path)
        need(not p.exists() and not p.is_symlink(), "guest_preexisting_installation")


def bus(E):
    result = E["command"](["/usr/bin/busctl", "--system", "call",
        "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
        "org.freedesktop.DBus.Peer", "Ping"], timeout=5, check=False)
    E["need"](result.returncode == 0, "guest_system_bus_unavailable")


def prepare(E, value, digest):
    need = E["need"]
    outside = target(E, value)
    base = root(value)
    with E["locks"](value):
        owner = E["source_check"](value)
        existing = base / "prepare-intent.json"
        if not existing.exists():
            empty_guest(need)
        bus(E)
        inventories = {name: E["package_inventory"](item)
                       for name, item in value["packages"].items()}
        total = sum(item["bytes"] for _, rows, _ in inventories.values() for item in rows)
        free = os.statvfs(base).f_bavail * os.statvfs(base).f_frsize
        need(total * 2 + value["s0"]["choices"]["material_capacity_bytes"] + 1024**3
             <= value["limits"]["maximum_growth_bytes"]
             and free >= value["limits"]["minimum_free_bytes"] + value["limits"]["maximum_growth_bytes"],
             "guest_capacity")
        intent = {"request_sha256": digest, "outside": outside,
                  "owner": owner, "original_installation_absent": True}
        if existing.exists():
            need(E["decode"](existing.read_bytes()) == intent, "guest_original_changed")
        else:
            E["saved"](existing, intent)
        E["mkdirs"](base / "controller", base, 0o700)
        # The private fixture retains operation evidence. Only authenticated
        # package bytes are published in this separate, root-owned location.
        for directory in (PACKAGE_ROOT, PACKAGE_ROOT / base.name,
                          PACKAGE_ROOT / base.name / "packages"):
            E["directory"](directory, 0o755, create=not os.path.lexists(directory))
            need(directory.stat().st_dev == os.stat("/").st_dev,
                 "guest_package_foreign_mount")
        package_base = PACKAGE_ROOT / base.name / "packages"
        E["saved"](base / "request.json", value)
        E["stage_packages"](inventories, base, package_base)
        for relative in (E["SOURCE_PATH"], E["DISPATCH_PATH"], E["GUEST_PATH"]):
            original = Path(value["source"]["path"]) / relative
            E["copy_member"](original, base / "controller" / Path(relative).name,
                      {"bytes": original.stat().st_size, "mode": 0o444,
                       "sha256": E["sha"](original)})
        witness = {"schema": WITNESS_SCHEMA, "root": str(base),
                   "execution_authority": value["execution_authority"],
                   "request_sha256": digest, "loop": value["loop"],
                   "original_installation_absent": True, **outside}
        wref = E["saved"](base / "controller/guest-boundary.json", witness)
        package_subject, _ = E["dispatch"]._controller_package_binding(True)
        descriptor = dict(schema="climax.broker-controller-s0/3",
            test_source={k: value["source"][k] for k in ("head", "tree")},
            source=package_subject["head"], tree=package_subject["tree"],
            source_repository=value["source"]["path"], workspace=value["workspace"], git=value["git"],
            outside_namespaces={k: outside["namespaces"][k] for k in ("mnt", "pid", "cgroup")},
            execution_authority=value["execution_authority"], guest=wref, **value["s0"])
        for name, item in value["packages"].items():
            descriptor[name] = {"package": {"path": str(package_base / name),
                                             "sha256": item["sha256"]},
                "build_complete": {"path": str(E["staged_completion"](base, item)),
                                   "sha256": item["build_complete"]["sha256"]}}
        E["saved"](base / "controller/s0-input.json", descriptor)
        record = {"request_sha256": digest, "outside": outside, "owner": owner,
                  "witness": wref, "driver": {relative: E["sha"](Path(value["source"]["path"]) / relative)
                        for relative in (E["SOURCE_PATH"], E["DISPATCH_PATH"], E["GUEST_PATH"])}}
        E["saved"](base / "prepared.json", record)
        E["saved"](base / "controller/prepared.json", record)
        E["saved"](base / "controller/environment.json", value)
        return record


def status(E, value, epoch):
    observed = target(E, value)
    base = root(value)
    record = E["epoch_record"](value, epoch)
    E["need"](record["outside"] == observed and record["request_sha256"] ==
              E["sha"](base / "request.json"), "guest_epoch_changed")
    E["dispatch"]._controller_read(record["witness"], root_owned=True)
    return {"epoch": epoch, "boundary": BOUNDARY, "target": observed["instance"],
            "boot_id": observed["boot_id"], "originals_retained": True,
            "cleaned": (base / ("cleaned-" + epoch + ".json")).exists()}


def start(E, value, digest, epoch, previous=None):
    outside = target(E, value)
    base = root(value)
    with E["locks"](value):
        prepared = E["decode"]((base / "prepared.json").read_bytes())
        E["need"](prepared["request_sha256"] == digest and prepared["outside"] == outside,
                  "guest_original_changed")
        E["source_check"](value)
        for name, wanted in prepared["driver"].items():
            E["need"](E["sha"](Path(value["source"]["path"]) / name) == wanted, "guest_driver_changed")
        original = base / ("epoch-" + epoch + ".json")
        if original.exists():
            return status(E, value, epoch)
        epochs = sorted(base.glob("epoch-*.json"))
        if previous is None:
            E["need"](not epochs, "guest_previous_epoch_unsettled")
            empty_guest(E["need"])
        else:
            E["need"](epochs and all((base / ("cleaned-" + p.stem[6:] + ".json")).exists()
                        for p in epochs) and (base / ("cleaned-" + previous + ".json")).exists(),
                        "guest_previous_cleanup_required")
        loops = E["loop_catalog"]()
        free = [int(n) for n, row in loops.items() if not row["mapped"]]
        E["need"](str(value["loop"]) in loops and free and min(free) == value["loop"],
                  "guest_first_free_loop_required")
        bus(E)
        record = {"epoch": epoch, "request_sha256": digest, "outside": outside,
                  "loop_catalog": loops, "witness": prepared["witness"], "previous": previous}
        E["saved"](original, record)
        return status(E, value, epoch)


# Narrow compatibility proof for the one original pre-intent query failure.
# These are immutable original records, not an inferred terminal action receipt.
_LEGACY_QUERY_FAILURE = {
    "request": "4ad9f2a19c23cf05cd6da714376eebf717760cc2ef745095bd0750d685701e98",
    "epoch": "4601e55cfdae4912a8ba2b0e4a93ca43",
    "attempt": "efac77a4ce534de0aa5919a1b1becd07",
    "files": {
        "prepared.json": "71144036c9786f58c596e9a5f9ea303a342f04c04111d1c39705c0c728837109",
        "epoch-4601e55cfdae4912a8ba2b0e4a93ca43.json": "c052dbeb7d4214f5c61ac44fe05bd73a9224cecb7e0832199731f41df513971b",
        "dispatch-efac77a4ce534de0aa5919a1b1becd07.json": "0fa4794ddc8051a29d045290be310facf609acfe9593ea888e858203ee35612e",
        "dispatched-efac77a4ce534de0aa5919a1b1becd07.json": "dcaf34c40b0afdd55f7f446c9633e6415dba01c875c7a7082c96e56ea4a28fb2",
        "step-efac77a4ce534de0aa5919a1b1becd07.log": "73a3e62647ecbe180df56e8cf9941d23bc542ebe9113673802c01a26b7b3e0f5",
        "controller/qualification_controller_dispatch.py": "6a40a316bcc83b289130f0a8843b0936118289cc36869639731f2674a74af216",
        "controller/archive_seal_fixture.py": "114819d3b722a962e59b572cfebda8376d6eca8440a2230dfb55ea05541c2891",
        "controller/launch-efac77a4ce534de0aa5919a1b1becd07.json": "7648e2b877a81ca63fb5ce4dd8affa504585c0a4697bb711a3be9d708dd03555",
        "controller/launcher-evidence/efac77a4ce534de0aa5919a1b1becd07.query-1794345856359421540.json": "d43c2d568d023ba6d0319b4d8cb1910ab8e35fcc420f69c215594e95ae0fd714",
        "controller/launcher-evidence/efac77a4ce534de0aa5919a1b1becd07.query-1794345856359421540.log": "b7509fe6ea70d833521fa8c6947b5e838fdbffe650332c639b7cf0ae19a849b3",
    },
}


def reconcile_initial_query_failure(E, value, digest, epoch, attempt, *, write):
    """Reconcile only the pinned original failed query; never create an action result."""
    proof = _LEGACY_QUERY_FAILURE
    need = E["need"]
    need((digest, epoch, attempt) == (proof["request"], proof["epoch"], proof["attempt"]),
         "guest_uncertain_original_retained")
    status(E, value, epoch)
    base = root(value)
    evidence = base / "controller/launcher-evidence"
    need(not os.path.lexists(evidence / (attempt + ".intent.json"))
         and not os.path.lexists(evidence / (attempt + ".result.json"))
         and not os.path.lexists(evidence / (attempt + ".log")),
         "guest_uncertain_original_retained")
    expected_queries = {Path(name).name for name in proof["files"]
                        if name.startswith("controller/launcher-evidence/")}
    need({p.name for p in evidence.glob(attempt + ".query-*")} == expected_queries,
         "guest_uncertain_original_retained")
    for relative, expected in proof["files"].items():
        E["dispatch"]._controller_read({"path": str(base / relative), "sha256": expected},
                                        root_owned=True)
    current = E["unit_state"]("climax-fixture-step-" + attempt + ".service")
    E["stopped_state"](current)
    need(not current.get("ControlGroup"), "guest_uncertain_original_retained")
    record = {"schema": "climax.initial-query-reconciliation/1", "request_sha256": digest,
              "epoch": epoch, "attempt": attempt, "outcome": "initial_query_failed_before_intent",
              "action_result": "not_created", "originals_retained": True,
              "evidence": proof["files"]}
    path = base / ("reconciliation-" + attempt + ".json")
    if write:
        E["saved"](path, record)
    else:
        need(path.is_file() and E["decode"](path.read_bytes()) == record,
             "guest_uncertain_original_retained")
    return record



# Exact pre-plan failure evidence, retained independently of the action result.
_PREPLAN_FAILURE = {
    "request": "4b61e9aaa9d04d9635e44239ec8db6e21677cdb1d79edb93008731218dec6d29",
    "epoch": "c19b7a9ab1d042a996cde5b6bf54a84f",
    "attempt": "96b5c7d9a5f34ee2a7f79391b9eaa869",
    "files": {
        "prepared.json": "1b1da8e5db9d19ef45fe0c0b716594c8fbd621b6d2cdd1a30600e6aebc68553e",
        "epoch-c19b7a9ab1d042a996cde5b6bf54a84f.json": "37a10112e70fe1c7ec064866a4b19c50033583d7d8f44621973377070222b934",
        "dispatch-96b5c7d9a5f34ee2a7f79391b9eaa869.json": "179a0aea2962f7482a95f49949bdb319c9cdc38bf13fea2eff161a79ecc60008",
        "dispatched-96b5c7d9a5f34ee2a7f79391b9eaa869.json": "b849c2f696da9e6ee0aea653a7ac8bbfaf21f69f4c47e4bd7473746bed220009",
        "step-96b5c7d9a5f34ee2a7f79391b9eaa869.log": "e014b9282faa278dba40d5eb72b178bc23ee2fbaedd332f45c6b875d8ffb39f6",
        "controller/qualification_controller_dispatch.py": "7c6870fb30812b78415c425471b8eda287c7648370b9258fb0e934ece00f5d64",
        "controller/archive_seal_fixture.py": "114819d3b722a962e59b572cfebda8376d6eca8440a2230dfb55ea05541c2891",
        "controller/s0-input.json": "340882d09a7f73d76663178410c09c9eee15da62208c27ed23cf8fff8194608b",
        "controller/launch-96b5c7d9a5f34ee2a7f79391b9eaa869.json": "70373d4a7a85cf3c90cbd7fc5ff5a4ba85b3ca8c75383b78c8d4ce6839990eda",
        "controller/launcher-evidence/96b5c7d9a5f34ee2a7f79391b9eaa869.query-1794347592831138670.json": "54b9d84559866aad1f2b70e049eaa07e2898711f439238e6c75db44d052be196",
        "controller/launcher-evidence/96b5c7d9a5f34ee2a7f79391b9eaa869.query-1794347592831138670.log": "8dd1ad450f1c82a9a95af16f0836e040e5e309f31ba2f85dffb3cece9840f5d1",
        "controller/launcher-evidence/96b5c7d9a5f34ee2a7f79391b9eaa869.intent.json": "2e8cf7e3bbd571fcbd2042a9c4b5cd932bc4f435a27b773da94a36e053f56c7b",
        "controller/launcher-evidence/96b5c7d9a5f34ee2a7f79391b9eaa869.result.json": "56fd37f83c90cfc3520a3b7f73cb675c7805ee695955970b2651d6832257f954",
        "controller/launcher-evidence/96b5c7d9a5f34ee2a7f79391b9eaa869.log": "a87858c3c43fa5c89480be70c1fa7e5974feee62a0f6ff90489b67559f4a0219",
    },
}


def reconcile_preplan_failure(E, value, digest, epoch, attempt, *, write):
    """Classify only this pinned terminal failure; preserve its original result."""
    proof = _PREPLAN_FAILURE
    need = E["need"]
    need((digest, epoch, attempt) == (proof["request"], proof["epoch"], proof["attempt"]),
         "guest_uncertain_original_retained")
    status(E, value, epoch)
    base = root(value)
    evidence = base / "controller/launcher-evidence"
    expected_queries = {Path(name).name for name in proof["files"]
                        if ".query-" in name}
    need({p.name for p in evidence.glob(attempt + ".query-*")} == expected_queries,
         "guest_uncertain_original_retained")
    for relative, expected in proof["files"].items():
        E["dispatch"]._controller_read({"path": str(base / relative), "sha256": expected},
                                        root_owned=True)
    result = E["decode"]((evidence / (attempt + ".result.json")).read_bytes())
    need(result.get("exit_code") == 101 and not result.get("timed_out")
         and not result.get("stop_reason"), "guest_uncertain_original_retained")
    current = E["unit_state"]("climax-fixture-step-" + attempt + ".service")
    E["stopped_state"](current)
    need(not current.get("ControlGroup"), "guest_uncertain_original_retained")
    need(not os.path.lexists(base / "controller/s0-setup-plan.json")
         and not list((base / "controller").glob("s0-approval-*.json")),
         "guest_uncertain_original_retained")
    empty_guest(need)
    fd = os.open("/run/climax-installer/lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o600, "guest_uncertain_original_retained")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record = {"schema": "climax.preplan-failure-reconciliation/1", "request_sha256": digest,
                  "epoch": epoch, "attempt": attempt, "outcome": "setup_preflight_failed_before_plan",
                  "action_result": "failed", "originals_retained": True, "evidence": proof["files"]}
        path = base / ("reconciliation-" + attempt + ".json")
        if write:
            E["saved"](path, record)
        else:
            need(path.is_file() and E["decode"](path.read_bytes()) == record,
                 "guest_uncertain_original_retained")
        return record
    finally:
        os.close(fd)


def stop(E, value, digest, epoch):
    status(E, value, epoch)
    base = root(value)
    original = E["epoch_record"](value, epoch)
    E["need"](original["request_sha256"] == digest, "guest_original_changed")
    cleaned = base / ("cleaned-" + epoch + ".json")
    if cleaned.exists():
        return {"original_cleanup": E["decode"](cleaned.read_bytes()), "action": "query_only"}
    for path in base.glob("dispatch-*.json"):
        attempt = path.stem[9:]
        unit = E["unit_state"]("climax-fixture-step-" + attempt + ".service")
        if unit["LoadState"] == "loaded":
            E["stopped_state"](unit)
        result_path = base / "controller/launcher-evidence" / (attempt + ".result.json")
        # A vanished unit or expired run deadline is not proof the original
        # finished. Preserve uncertain originals rather than detach their loop.
        if not result_path.exists():
            reconcile_initial_query_failure(E, value, digest, epoch, attempt, write=False)
            continue
        result = E["decode"](result_path.read_bytes())
        if attempt == _PREPLAN_FAILURE["attempt"] and result.get("exit_code") != 0:
            reconcile_preplan_failure(E, value, digest, epoch, attempt, write=False)
            continue
        E["need"](result.get("attempt") == attempt and result.get("exit_code") == 0
                  and not result.get("timed_out") and not result.get("stop_reason")
                  and "error" not in result, "guest_uncertain_original_retained")
    image = E["image_identity"](Path("/var/lib/climax/material-volume.ext4"))
    control = os.open("/dev/loop-control", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(control, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fd = E["loop_fd"](value["loop"])
        try:
            row = E["loop_status"](fd)
            E["owned_loop"](row, image, value["loop"])
            if row is not None:
                minor = "7:" + str(value["loop"])
                E["need"](not any(line.split()[2] == minor for line in
                                  Path("/proc/self/mountinfo").read_text().splitlines())
                          and not any(Path("/sys/block/loop" + str(value["loop"]) + "/holders").iterdir()),
                          "guest_loop_busy")
            intent_path = base / ("detach-intent-" + epoch + ".json")
            prior = E["decode"](intent_path.read_bytes()) if intent_path.exists() else None
            E["saved"](intent_path, E["detach_original"](prior, epoch, row, image, value["loop"]))
            if row is not None:
                fcntl.ioctl(fd, E["LOOP_CLEAR"])
        finally:
            os.close(fd)
        fd = E["loop_fd"](value["loop"])
        try:
            E["need"](E["loop_status"](fd) is None, "guest_detach_pending")
        finally:
            os.close(fd)
    finally:
        os.close(control)
    E["unchanged_foreign_loops"](original["loop_catalog"], E["loop_catalog"](), value["loop"])
    result = {"epoch": epoch, "guest_not_stopped": True, "owned_loop_detached": True,
              "originals_retained": True, "native_completion": "not_inferred",
              "evidence_exported": False, "instance_retired": False}
    E["saved"](cleaned, result)
    return result
