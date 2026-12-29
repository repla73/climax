"""Prompt-free application entrypoints over the existing lifecycle owners.

Root functions acquire the one installer lease. Selected-operator access calls
use guided_access's native receipt store. There is no dispatcher, new journal or
permission engine here. A future authenticated UI can call the same domain
functions without copying their state transitions or implicitly acquiring root.
"""
from __future__ import annotations
import copy
import uuid


def _system(system):
    import install
    return system or install.System()


def installation_plan(artifact, choices, system=None, *, startup_wait_seconds=None):
    import setup
    system=_system(system)
    return setup.make_plan(artifact,choices,system,startup_wait_seconds=startup_wait_seconds)


def installation_apply(plan, approval, system=None):
    import setup
    system=_system(system)
    with setup.lifecycle_lease(system,owner='setup'):
        setup.resources(plan,approval,system)
        return setup.run_setup(system,interactive=False,output_fn=lambda text:None)


def installation_resume(system=None, *, approvals=None):
    import setup
    system=_system(system)
    with setup.lifecycle_lease(system,owner='setup'):return setup.resume(system,interactive=False,approvals=approvals,output_fn=lambda text:None)


def installation_approve(approval,system=None):
    """Approve the exact currently waiting review; native IDs remain internal."""
    import setup
    from release_compatibility import need
    system=_system(system)
    with setup.lifecycle_lease(system,owner='setup'):
        saved=setup.load_state(system)['setup'];waiting=saved.get('waiting')
        need(isinstance(waiting,dict) and waiting.get('kind')=='approval','setup_no_review_waiting')
        need(approval==waiting['review']['approval_token'],'setup_approval_changed')
        return setup.run_setup(system,interactive=False,approvals={waiting['step']:approval},output_fn=lambda text:None)


def installation_replan_access(system=None):
    import setup
    system=_system(system)
    with setup.lifecycle_lease(system,owner='setup'):return setup.replan_setup_access(system)


def installation_status(system=None):
    import setup
    system=_system(system)
    return setup.status(system)


def retained_plan(system=None, *, artifact=None):
    import setup
    system=_system(system)
    return setup.reactivation_plan(system,artifact)


def retained_apply(plan, approval, system=None):
    import setup
    system=_system(system)
    with setup.lifecycle_lease(system,owner='guided_reactivation'):return setup.apply_reactivation(plan,approval,system)


def retained_resume(system=None):
    import setup
    from release_compatibility import need
    system=_system(system)
    with setup.lifecycle_lease(system,owner='guided_reactivation'):
        saved=setup.load_state(system).get('guided_reactivation');need(saved is not None,'guided_reactivation_missing')
        return setup.apply_reactivation(saved['plan'],saved['approval'],system)


def local_plan(enabled, system=None):
    import setup
    system=_system(system)
    return setup.local_control_plan(enabled,system)


def local_apply(plan, approval, system=None, *, access_approval=None):
    import setup
    system=_system(system)
    with setup.lifecycle_lease(system,owner='guided_local_control'):return setup.apply_local_control(plan,approval,system,access_approval=access_approval)


def local_resume(system=None, *, access_approval=None):
    import setup
    from release_compatibility import need
    system=_system(system)
    with setup.lifecycle_lease(system,owner='guided_local_control'):
        saved=setup.load_state(system).get('guided_local_control');need(saved is not None,'local_original_missing')
        return setup.apply_local_control(saved['plan'],saved['approval'],system,access_approval=access_approval)


def local_replan(system=None):
    import setup
    system=_system(system)
    with setup.lifecycle_lease(system,owner='guided_local_control'):return setup.replan_local_control(system)


def local_decline_access(system=None):
    import setup
    system=_system(system)
    with setup.lifecycle_lease(system,owner='guided_local_control'):return setup.decline_local_access(system)


def connection_plan(choices, system=None):
    from guided_connections import prepare_change
    return prepare_change(choices,_system(system))


def connection_apply(approval, system=None):
    from guided_connections import apply_review
    return apply_review(approval,_system(system))


def connection_resume(system=None):
    from guided_connections import resume_change
    return resume_change(_system(system))


def connection_status(system=None):
    from guided_connections import setup_continue
    return setup_continue(_system(system))  # Observation only, never resume.


def access_catalog():
    from local_cli import installed_authority_client
    from guided_access import catalog
    return catalog(installed_authority_client())


def access_plan(choices):
    from local_cli import installed_authority_client
    from guided_access import plan_change
    return plan_change(installed_authority_client(),choices)


def access_apply(plan,approval):
    from local_cli import installed_authority_client
    from guided_access import apply_change
    return apply_change(installed_authority_client(),plan,approval)


def access_status(request_id):
    from local_cli import installed_authority_client
    from guided_access import status_any
    return status_any(installed_authority_client(),request_id)


def access_resume(request_id,approval):
    from local_cli import installed_authority_client
    from guided_access import resume_change
    return resume_change(installed_authority_client(),request_id,approval)


def _pending(system):
    import setup
    from release_compatibility import need
    state=setup.load_state(system)
    need(state['setup']['phase']=='complete','guided_setup_resume_required')
    onboarding=state['setup'].get('onboarding',{'status':'not_selected','pending':None})
    return state,onboarding


def setup_connection_plan(choices, system=None):
    """Record a chosen setup continuation before crossing the owner's lease."""
    import setup
    import guided_connections as connections
    from release_compatibility import need
    system=_system(system);choices=connections.validate_choices(choices)
    with setup.lifecycle_lease(system,owner=('guided_configuration','setup')):
        state,onboarding=_pending(system)
        pending=onboarding.get('pending')
        if pending is not None:
            need(pending['choices']==choices,'setup_connection_resume_required')
        else:
            previous=state.get('guided_configuration')
            need(previous is None or previous['phase']=='complete','connection_resume_required')
            pending={'identity':uuid.uuid4().hex,'choices':copy.deepcopy(choices)}
            onboarding={'status':'pending','pending':pending}
            state['setup']['onboarding']=onboarding;setup.checkpoint(state,system)
    result=connections.setup_continue(system,choices=pending['choices'],continuation_id=pending['identity'])
    return _onboarding_result(system,pending,result)


def _onboarding_result(system,pending,result):
    import setup
    from release_compatibility import need
    with setup.lifecycle_lease(system,owner=('guided_configuration','setup')):
        state,onboarding=_pending(system)
        need(onboarding.get('pending')==pending,'setup_connection_changed')
        original=state.get('guided_configuration')
        need(original is not None and original['identity']==pending['identity'],'setup_connection_changed')
        onboarding=copy.deepcopy(onboarding)
        onboarding['status']='complete' if original['phase']=='complete' else 'pending'
        onboarding['last_result']=copy.deepcopy(result)
        if original['phase']=='complete':onboarding['pending']=None
        # Never checkpoint an old copy of B's cohort/resource/native journals.
        state['setup']['onboarding']=onboarding;setup.checkpoint(state,system)
    return result


def setup_connection_resume(system=None):
    import guided_connections as connections
    import setup
    from release_compatibility import need
    system=_system(system)
    with setup.lifecycle_lease(system,owner=('guided_configuration','setup')):
        _,onboarding=_pending(system);pending=copy.deepcopy(onboarding.get('pending'))
        need(pending is not None,'setup_connection_missing')
    # Exact identity+initial choices rediscover a completed inner transaction
    # after an outer checkpoint loss; they can never allocate another instance.
    result=connections.setup_continue(system,choices=pending['choices'],continuation_id=pending['identity'])
    return _onboarding_result(system,pending,result)


def setup_connection_apply(approval,system=None):
    import guided_connections as connections
    import setup
    from release_compatibility import need
    system=_system(system)
    with setup.lifecycle_lease(system,owner=('guided_configuration','setup')):
        state,onboarding=_pending(system);pending=copy.deepcopy(onboarding.get('pending'))
        need(pending is not None and state.get('guided_configuration',{}).get('identity')==pending['identity'],'setup_connection_changed')
    return _onboarding_result(system,pending,connections.apply_review(approval,system))


def setup_connection_skip(system=None):
    import setup
    from release_compatibility import need
    system=_system(system)
    with setup.lifecycle_lease(system,owner=('guided_configuration','setup')):
        state,onboarding=_pending(system)
        need(onboarding.get('pending') is None,'setup_connection_resume_required')
        state['setup']['onboarding']={'status':'skipped','pending':None};setup.checkpoint(state,system)
        return setup.status(system)


def onboarding_cli(system=None, *, input_fn=input, output_fn=print, interactive=True):
    """Thin prompt loop; every effect uses the same application functions above."""
    import setup
    import guided_connections as connections
    from setup_questions import confirm_review, SetupCancelled
    system=_system(system)
    with setup.lifecycle_lease(system,owner=('guided_configuration','setup')):
        state,onboarding=_pending(system)
        if onboarding.get('status') in ['complete','skipped']:return setup.status(system)
        pending=copy.deepcopy(onboarding.get('pending'))
    if not interactive:return installation_status(system)
    try:
        if pending is not None:result=setup_connection_resume(system)
        else:
            answer=input_fn('Set up a remote connection now? [y/N]: ').strip().lower()
            if answer not in ['y','yes']:return setup_connection_skip(system)
            choices=connections.collect_named_choices(connections.connection_catalog(system),input_fn=input_fn,output_fn=output_fn)
            result=setup_connection_plan(choices,system)
        while True:
            if result.get('status')=='review_required':
                token=confirm_review(result['review'],input_fn=input_fn,output_fn=output_fn,interactive=True)
                result=setup_connection_apply(token,system)
            elif result.get('status')=='input_required' and result.get('required_input',{}).get('kind')=='provider_enrollment':
                with setup.lifecycle_lease(system,owner=('guided_configuration','setup')):_,current=_pending(system);original=copy.deepcopy(current['pending'])
                result=connections.interact_enrollment(system,input_fn=input_fn,output_fn=output_fn)
                result=_onboarding_result(system,original,result)
            elif result.get('status')=='complete':
                answer=input_fn('Add another remote connection? [y/N]: ').strip().lower()
                if answer not in ['y','yes']:break
                choices=connections.collect_named_choices(connections.connection_catalog(system),input_fn=input_fn,output_fn=output_fn)
                result=setup_connection_plan(choices,system)
            else:
                action=result.get('required_input',{})
                output_fn(result.get('guidance',action.get('guidance','Connection setup is pending; use sudo climax setup resume.')))
                if action.get('url'):output_fn(action['url'])
                break
    except (SetupCancelled,EOFError,KeyboardInterrupt):pass
    return installation_status(system)


def configuration_main(arguments=None):
    """Normal root menu, with explicit domain routing rather than command input."""
    import sys
    import setup
    args=list(arguments or [])
    if args and args[0] in ('export','validate','import'):
        import portable_cli
        return portable_cli.main(args)
    if args and args[0]=='connections':
        import guided_connections
        return guided_connections.main(args[1:])
    if args and args[0]=='execution':return setup.main(['enable-execution',*args[1:]])
    if not args and setup.status().get('phase')=='installed':return setup.main(['enable-execution'])
    if args and args[0]=='local':return setup.local_main(args[1:])
    if not args and sys.stdin.isatty():
        print('1. Named provider connections\n2. Enable local command submission\n3. Disable local command submission\n4. People\n5. Access permissions\n6. Execution profiles and policies')
        answer=input('Choose [1]: ').strip() or '1'
        if answer in ['2','3']:return setup.local_main(['enable' if answer=='2' else 'disable'])
        if answer in ['4','5','6']:
            import install
            system=install.System()
            with system.lease():
                locator,_,release,manifest=install.installed_inputs(system)
                return system.access_menu(release,manifest,locator,{'4':'users','5':'access','6':'policy'}[answer])
        if answer!='1':raise ValueError('configuration_choice')
    from guided_connections import main
    return main(args)
