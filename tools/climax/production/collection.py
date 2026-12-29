"""Fixed installed entrypoint for the separately UID-scoped connection manager."""
import argparse
import hashlib
import os
from pathlib import Path
import sys

# Fixed package-relative modules only, never an operator-selected import path.
PACKAGE = Path(__file__).absolute().parent
sys.path.insert(0,str(PACKAGE))
from release_closure import verify_installed_code, require_runtime_closure
from release_compatibility import need


def run(expected, policy, desired):
    need(os.getuid()==os.geteuid()==0,'managed_collection_privilege_required')
    from install import System, CONFIG, file_bytes, require_continuity_publication
    import json
    import host
    system=System();locator=json.loads(file_bytes(CONFIG/'installation.json',system,mode=0o644))
    need(locator.get('schema')=='climax.installation-locator/1' and Path(policy)==Path(locator['layout']['launch_policy'])
         and Path(desired)==Path(locator['layout']['desired_view']),'collection_locator')
    manifest=verify_installed_code(PACKAGE,expected)
    pointer=manifest['runtime_python']
    need(Path(sys.executable).resolve()==PACKAGE/pointer['path'] and
         hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()==pointer['sha256'],
         'private_python_binding')
    from runtime_contract import runtime_share
    runtime_root=PACKAGE/runtime_share(manifest)
    from arch_gpt.connection_runtime import run_collection
    with host.activation_api().current_deployment(Path(locator['layout']['host_root']),expected,
            locator['accounts']['host']['uid'],Path(locator['layout']['release_store']),control_gid=locator['native_group']['gid']) as guard:
        need(guard.release==PACKAGE and guard.manifest==manifest,'collection_current_release')
        # The held current tuple supplies purpose and the exact qualification
        # envelope. The immutable first-install locator is discovery only and
        # must not reselect an obsolete sidecar after a code update.
        original_admission=guard.admission_check
        def admission():
            original_admission()
            # The authenticated current deployment binds this exact native host
            # UID. Recovery publication evidence lives beneath its protected
            # host root; the fresh collection reader otherwise admits root only.
            # Do not admit unrelated operator/backend/workload account owners.
            previous_owners=system.allowed_owners
            system.allowed_owners=frozenset({system.root_uid,locator['accounts']['host']['uid']})
            try:require_continuity_publication(system,locator,expected)
            finally:system.allowed_owners=previous_owners
        guard.admission_check=admission
        guard.admission_check()
        require_runtime_closure(PACKAGE,manifest)
        return run_collection(runtime_root,Path(desired),launch_policy=Path(policy),release_sha256=expected,
            deployment_guard=guard,verified_locator=locator,local_ready=host.notify_ready)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest-sha256',required=True);p.add_argument('--policy',required=True,type=Path);p.add_argument('--desired',required=True,type=Path)
    a=p.parse_args();raise SystemExit(run(a.manifest_sha256,a.policy,a.desired))


if __name__=='__main__':main()
