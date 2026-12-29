"""Local authenticated configuration CLI; the same client API is UI-callable."""
from pathlib import Path
import json
import uuid
import click
from arch_gpt.configuration import (ControlClient, ConfigurationError, decode, protected_export, stage,
    current_configuration, named_openai_connection, openai_connection, provider_connection, runtime_projection, publish_desired_view,
    installed_connection_slot, slot_connection_options, plan_tailscale_verifier)

@click.group()
@click.option('--socket', 'socket_path', type=click.Path(path_type=Path), help='Protected native operator socket (except stage).')
@click.pass_context
def main(ctx, socket_path):
    if ctx.invoked_subcommand not in ('stage','diagnostics','materials','certificate-plan','certificate-provision','workload-plan') and socket_path is None:
        raise click.UsageError('--socket is required')
    ctx.obj = ControlClient(socket_path) if socket_path else None


def emit(action):
    try:
        click.echo(json.dumps(action(), sort_keys=True))
    except ConfigurationError as exc:
        click.echo(json.dumps({'error': exc.code, 'request_id': exc.request_id,
            'guidance': 'Inspect the current configuration. For outcome_unknown, query the original management receipt; do not submit a replacement.'}), err=True)
        raise click.exceptions.Exit(2) from None
    except (KeyError, TypeError, ValueError, OSError):
        click.echo(json.dumps({'error':'invalid_configuration_input',
            'guidance':'Check the input schema and protected file ownership; no automatic retry was attempted.'}),err=True)
        raise click.exceptions.Exit(2) from None

@main.command('show')
@click.pass_obj
def show(client):
    """Show desired, applied and failed component revisions."""
    emit(client.inspect)

@main.command('import')
@click.argument('source', type=click.File('rb'))
@click.option('--revision', type=click.IntRange(min=0), required=True)
@click.option('--request-id', default=lambda: str(uuid.uuid4()))
@click.pass_obj
def import_configuration(client, source, revision, request_id):
    """Validate and persist one complete configuration atomically."""
    def run():
        configuration = decode(source.read(262145))
        configuration = current_configuration(configuration)
        return client.configure(configuration, revision, request_id)
    emit(run)

@main.command('export')
@click.argument('destination', type=click.Path(path_type=Path))
@click.pass_obj
def export_configuration(client, destination):
    """Export managed data and scoped references; never resolve secrets."""
    def run():
        current = client.inspect()
        if current['configuration'] is None:
            raise ConfigurationError('config_missing')
        protected_export(destination, current['configuration']['desired'])
        return {'exported': True, 'revision': current['revision']}
    emit(run)

@main.command('apply')
@click.argument('connection')
@click.option('--revision', type=click.IntRange(min=0), required=True)
@click.option('--request-id', default=lambda: str(uuid.uuid4()))
@click.pass_obj
def apply(client, connection, revision, request_id):
    """Verify the affected protected runtime projection and acknowledge it."""
    emit(lambda: client.apply(connection, revision, request_id))

@main.command('remove')
@click.argument('connection')
@click.option('--revision', type=click.IntRange(min=0), required=True)
@click.option('--request-id', default=lambda: str(uuid.uuid4()))
@click.pass_obj
def remove(client, connection, revision, request_id):
    """Remove one connection; native admissions are revoked, history retained."""
    def run():
        current = client.inspect()
        if current['revision'] != revision:
            raise ConfigurationError('config_conflict')
        configuration = current['configuration']['desired']
        if connection not in configuration['connections']:
            raise ConfigurationError('config_component')
        del configuration['connections'][connection]
        return client.configure(configuration, revision, request_id)
    emit(run)

@main.command('authorize')
@click.argument('connection')
@click.option('--revision', type=click.IntRange(min=0), required=True)
@click.option('--request-id', default=lambda: str(uuid.uuid4()))
@click.pass_obj
def authorize(client, connection, revision, request_id):
    """Explicitly grant configured normal-user rights using native mechanisms.

    Configured until_revoked rights need no recurring administrator regrant.
    This does not renew or override the host-owned Maximum.
    """
    emit(lambda: client.request({'command':'manage','request_id':request_id,
        'expected_revision':revision,'mutation':{'operation':'authorize_connection','connection':connection}}))

@main.command('setup')
@click.argument('connection')
@click.option('--carrier',required=True,type=click.File('rb'),help='Existing protected personal carrier settings.')
@click.option('--profile',required=True,type=click.File('rb'),help='ExecutionProfile JSON using the host-owned exact identity and ceilings.')
@click.option('--configuration-ref',required=True,type=click.Path(path_type=Path))
@click.option('--tunnel-credential-ref', type=click.Path(path_type=Path), help='Protected per-instance OpenAI tunnel credential.')
@click.option('--admission',required=True,help='New, unused native admission ID. Historical IDs are never reused.')
@click.option('--validity',type=click.Choice(['until_revoked','expires_at']),required=True)
@click.option('--expires-ms',type=click.IntRange(min=1))
@click.option('--revision',type=click.IntRange(min=0),required=True)
@click.option('--request-id',default=lambda:str(uuid.uuid4()))
@click.pass_obj
def setup(client,connection,carrier,profile,configuration_ref,admission,validity,expires_ms,revision,request_id,tunnel_credential_ref):
    """Import an existing connection; choose explicit validity. No grant implied."""
    def run():
        current=client.inspect()
        if current['revision']!=revision:raise ConfigurationError('config_conflict')
        if (validity=='expires_at')!=(expires_ms is not None):raise ConfigurationError('invalid_validity')
        desired=current['configuration']['desired'] if current['configuration'] else {
            'schema':'climax.configuration/3','connections':{},'profiles':{},
            'diagnostics':{'enabled':True,'max_events':1024,'retention_ms':604800000}}
        if connection in desired['connections']:raise ConfigurationError('config_connection_conflict')
        settings=decode(carrier.read(262145));execution=decode(profile.read(262145))
        if type(settings['native'].get('gid')) is not int:
            raise ConfigurationError('explicit_connection_identity_required')
        from arch_gpt.personal_chatgpt import connection_digest
        settings['boundary']['context_digest']=connection_digest(settings)
        lifetime={'kind':validity}
        if expires_ms is not None:lifetime['expires_ms']=expires_ms
        if connection in desired['profiles'] and desired['profiles'][connection] != execution:
            raise ConfigurationError('config_profile_conflict')
        desired['profiles'][connection]=execution
        row={'enabled':True,'transport':'openai_tunnel',
            'principal':settings['authentication']['owner_principal'],'application':settings['native']['application'],
            'application_generation':settings['native']['application_generation'],'peer_uid':settings['boundary']['uid'],
            'admission':admission,'profile':connection,'configuration_ref':str(configuration_ref),
            'settings':settings,'session_ms':settings['native']['session_ms'],'validity':lifetime}
        desired=current_configuration(desired)
        row=named_openai_connection(connection,row,execution,str(tunnel_credential_ref) if tunnel_credential_ref else '')
        desired['connections'][connection]=row
        return client.configure(desired,revision,request_id)
    emit(run)

@main.command('stage')
@click.argument('source', type=click.File('rb'))
@click.argument('connection')
def stage_configuration(source, connection):
    """Stage exported settings as the isolated backend OS user, then apply."""
    emit(lambda: stage(decode(source.read(262145)),connection))

@main.command('diagnostics')
@click.argument('path', type=click.Path(path_type=Path))
@click.option('--limit',type=click.IntRange(min=1,max=100),default=20)
@click.option('--correlation',default=None,help='Read only this exact request correlation; never an operation selector.')
@click.option('--lookback-ms',type=click.IntRange(min=1000,max=31536000000),default=None,
    help="Required with --correlation. Caller-requested lookback, not the writer's configured retention.")
def diagnostics(path,limit,correlation,lookback_ms):
    """Read bounded diagnostics as their owning backend OS user.

    Correlation reads require an explicit lookback because this CLI has no
    trusted writer-retention settings. Unfiltered reads retain legacy behavior.
    """
    if (correlation is None) != (lookback_ms is None):
        raise click.UsageError('--correlation and --lookback-ms must be supplied together; lookback is caller-requested, not configured retention.')
    def run():
        from arch_gpt.diagnostics import DiagnosticLog
        options={} if correlation is None else {'retention_ms':lookback_ms}
        result={'events':DiagnosticLog(path,**options).read(correlation=correlation,limit=limit)}
        if correlation is not None:
            result.update(lookback_ms=lookback_ms,lookback_source='caller_requested')
        return result
    emit(run)

@main.command('validate')
@click.argument('source', type=click.File('rb'))
@click.pass_obj
def validate_configuration(client, source):
    """Check complete input with native authority; no commit or provider contact."""
    emit(lambda: client.validate(decode(source.read(262145))))

@main.command('set-enabled')
@click.argument('connection')
@click.option('--enabled/--disabled', default=None, required=True)
@click.option('--revision', type=click.IntRange(min=0), required=True)
@click.option('--request-id', default=lambda: str(uuid.uuid4()))
@click.pass_obj
def set_enabled(client, connection, enabled, revision, request_id):
    """Fence or enable one desired instance; never cancel or resubmit work."""
    def run():
        current = client.inspect()
        if current['revision'] != revision: raise ConfigurationError('config_conflict')
        desired = current['configuration']['desired']
        if connection not in desired['connections']: raise ConfigurationError('config_component')
        desired['connections'][connection]['enabled'] = enabled
        return client.configure(desired, revision, request_id)
    emit(run)

@main.command('route')
@click.argument('connection')
@click.argument('route')
@click.pass_obj
def route(client, connection, route):
    """Resolve one explicit instance/route; no default, dispatch or failover."""
    def run():
        current = client.inspect()
        configuration = current['configuration']
        row = configuration['desired']['connections'].get(connection)
        if row is None or not row['enabled']: raise ConfigurationError('config_connection_denied')
        selected = row.get('instance', {}).get('routes', {}).get(route)
        if selected is None: raise ConfigurationError('config_route')
        return {'connection': connection, 'generation': row['instance']['generation'],
                'revision': current['revision'], 'route': selected,
                'component': configuration['components'][connection]}
    emit(run)

@main.command('setup-openai')
@click.argument('connection')
@click.option('--installed-slot', required=True, type=click.Path(path_type=Path))
@click.option('--profile', 'profile_id', required=True, help='Existing managed native execution profile ID.')
@click.option('--principal', required=True, help='Existing exact native principal ID.')
@click.option('--tunnel-id', required=True)
@click.option('--organization-id', 'organizations', multiple=True)
@click.option('--workspace-id', 'workspaces', multiple=True)
@click.option('--tenant-id', 'tenants', multiple=True)
@click.option('--metadata-ref', required=True, type=click.Path(path_type=Path))
@click.option('--tunnel-credential-ref', required=True, type=click.Path(path_type=Path))
@click.option('--session-ms', type=click.IntRange(min=1000, max=86400000), default=60000)
@click.option('--revision', type=click.IntRange(min=0), required=True)
@click.option('--request-id', default=lambda: str(uuid.uuid4()))
@click.pass_obj
def setup_openai(client, connection, installed_slot, profile_id, principal, tunnel_id,
        organizations, workspaces, tenants, metadata_ref, tunnel_credential_ref,
        session_ms, revision, request_id):
    """Add an installed OpenAI instance without a hand-built carrier document.

    Supply the exact approved tunnel associations. This grants nothing, reads no
    credentials and performs no provider registration or network verification.
    """
    def run():
        current = client.inspect()
        if current['revision'] != revision:raise ConfigurationError('config_conflict')
        if current['configuration'] is None:raise ConfigurationError('config_profile')
        desired = current_configuration(current['configuration']['desired'])
        if connection in desired['connections']:raise ConfigurationError('config_connection_conflict')
        profile = desired['profiles'].get(profile_id)
        if profile is None:raise ConfigurationError('config_profile')
        slot = installed_connection_slot(installed_slot, connection=connection,
            provider='openai_tunnel', target=profile['target'])
        refs = {'metadata':str(metadata_ref), 'tunnel':str(tunnel_credential_ref)}
        identity = slot_connection_options(slot, refs)
        desired['connections'][connection] = openai_connection(name=connection, principal=principal,
            profile_id=profile_id, profile=profile, **identity, session_ms=session_ms,
            associations={'id':tunnel_id, 'organization_ids':list(organizations),
                'workspace_ids':list(workspaces), 'tenant_ids':list(tenants)},
            metadata_ref=refs['metadata'], tunnel_ref=refs['tunnel'])
        return client.configure(desired, revision, request_id)
    emit(run)

@main.command('tailscale-verifier-plan')
@click.argument('connection')
@click.option('--installed-slot', required=True, type=click.Path(path_type=Path))
@click.option('--profile', 'profile_id', required=True, help='Existing managed execution profile ID.')
@click.option('--revision', type=click.IntRange(min=0), required=True)
@click.option('--local-api', type=click.Path(path_type=Path))
@click.option('--daemon-uid', type=click.IntRange(min=0, max=4294967295))
@click.option('--issuer', help='Explicit trusted tailnet issuer/context.')
@click.option('--client', 'client_id', help='Explicit trusted client/context.')
@click.option('--max-session-ms', type=click.IntRange(min=1000, max=300000))
@click.option('--remove', is_flag=True, help='Explicitly remove only this installed instance verifier.')
@click.option('--output', required=True, type=click.Path(path_type=Path), help='New review file in a private operator-owned directory.')
@click.pass_obj
def tailscale_verifier_plan(client, connection, installed_slot, profile_id, revision,
        local_api, daemon_uid, issuer, client_id, max_session_ms, remove, output):
    """Review Tailscale trust before explicit root publication and restart.

    Native provider-profile registration, configuration and grants remain
    separate. This reads no credential or LocalAPI data and changes no service.
    """
    def run():
        values = (local_api, daemon_uid, issuer, client_id, max_session_ms)
        if remove:
            if any(value is not None for value in values):
                raise ConfigurationError('tailscale_verifier_options')
            selection = None
        else:
            if any(value is None for value in values):
                raise ConfigurationError('tailscale_verifier_options')
            selection = {'socket_path': str(local_api), 'owner_uid': daemon_uid,
                'issuer': issuer, 'client': client_id, 'max_session_ms': max_session_ms}
        return plan_tailscale_verifier(client, connection=connection, installed_slot=installed_slot,
            profile_id=profile_id, expected_revision=revision, output=output,
            selection=selection, remove=remove)
    emit(run)


@main.command('setup-provider')
@click.argument('connection')
@click.option('--provider', type=click.Choice(['cloudflare_tunnel', 'tailscale']), required=True)
@click.option('--profile', 'profile_id', required=True, help='Existing managed native execution profile ID.')
@click.option('--auth-profile', 'auth_profile_id', required=True, help='Existing native provider verifier profile ID.')
@click.option('--principal', required=True, help='Existing exact native principal ID.')
@click.option('--installed-slot', type=click.Path(path_type=Path), help='Root-installed connection slot with dedicated OS identities.')
@click.option('--application')
@click.option('--application-generation', type=click.IntRange(min=1, max=9007199254740991))
@click.option('--native-uid', type=click.IntRange(min=0, max=4294967295))
@click.option('--native-gid', type=click.IntRange(min=0, max=4294967295))
@click.option('--peer-uid', type=click.IntRange(min=1, max=4294967295))
@click.option('--admission')
@click.option('--configuration-ref', type=click.Path(path_type=Path))
@click.option('--native-socket', type=click.Path(path_type=Path))
@click.option('--broker-socket', type=click.Path(path_type=Path))
@click.option('--broker-uid', type=click.IntRange(min=0, max=4294967295))
@click.option('--project-id')
@click.option('--endpoint', required=True)
@click.option('--listen-host', required=True, help='Cloudflare: 127.0.0.1; Tailscale: own private tailnet IP.')
@click.option('--listen-port', type=click.IntRange(min=1024, max=65535), required=True)
@click.option('--audit-path', type=click.Path(path_type=Path))
@click.option('--subject', 'subjects', multiple=True, required=True, help='Verified provider subject; not an email.')
@click.option('--node', 'nodes', multiple=True, help='Tailscale stable node ID.')
@click.option('--local-api', type=click.Path(path_type=Path))
@click.option('--daemon-uid', type=click.IntRange(min=0, max=4294967295))
@click.option('--tls-cert-ref', type=click.Path(path_type=Path))
@click.option('--tls-key-ref', type=click.Path(path_type=Path))
@click.option('--tunnel-id')
@click.option('--credential-ref', type=click.Path(path_type=Path))
@click.option('--session-ms', type=click.IntRange(min=1000, max=86400000), default=60000)
@click.option('--revision', type=click.IntRange(min=0), required=True)
@click.option('--request-id', default=lambda: str(uuid.uuid4()))
@click.pass_obj
def setup_provider(client, connection, provider, profile_id, auth_profile_id, principal, application,
        peer_uid, admission, configuration_ref, native_socket, broker_socket, broker_uid, project_id,
        endpoint, listen_host, listen_port, audit_path, subjects, nodes, local_api, daemon_uid,
        tls_cert_ref, tls_key_ref, tunnel_id, credential_ref,
        session_ms, revision, request_id, installed_slot, native_uid, native_gid, application_generation):
    """Add one provider using existing native profiles and protected references.

    No prebuilt carrier JSON, identity creation, provider registration or grant.
    Each provider may be added repeatedly under a distinct instance name/UID.
    """
    def run():
        current = client.inspect()
        if current['revision'] != revision: raise ConfigurationError('config_conflict')
        if current['configuration'] is None: raise ConfigurationError('config_profile')
        desired = current_configuration(current['configuration']['desired'])
        if connection in desired['connections']: raise ConfigurationError('config_connection_conflict')
        profile = desired['profiles'].get(profile_id)
        if profile is None: raise ConfigurationError('config_profile')
        manual = dict(application=application, application_generation=application_generation,
            peer_uid=peer_uid, admission=admission, configuration_ref=configuration_ref,
            native_socket=native_socket, native_uid=native_uid, native_gid=native_gid,
            broker_socket=broker_socket, broker_uid=broker_uid, project_id=project_id, audit_path=audit_path)
        slot = None
        if installed_slot is not None:
            if any(value is not None for value in manual.values()):
                raise ConfigurationError('installed_slot_conflict')
            slot = installed_connection_slot(installed_slot, connection=connection, provider=provider, target=profile['target'])
            identity = slot_connection_options(slot, {})
        else:
            manual['application_generation'] = manual['application_generation'] or 1
            if any(value is None for value in manual.values()):
                raise ConfigurationError('explicit_connection_identity_required')
            identity = {key: str(value) if isinstance(value, Path) else value for key, value in manual.items()}
        auth = client.provider_profile(auth_profile_id, revision)
        local = None
        if provider == 'tailscale':
            if not all((local_api, tls_cert_ref, tls_key_ref, nodes)) or daemon_uid is None:
                raise ConfigurationError('config_provider_options')
            if any((tunnel_id, credential_ref)):
                raise ConfigurationError('config_provider_options')
            refs = {'tls_cert': str(tls_cert_ref), 'tls_key': str(tls_key_ref)}
            local = {'socket_path': str(local_api), 'owner_uid': daemon_uid, 'issuer': auth['issuer'],
                     'client': auth['clients'][0], 'application': identity['application'],
                     'max_session_ms': auth['max_lifetime_ms']}
        else:
            if not all((tunnel_id, credential_ref)):
                raise ConfigurationError('config_provider_options')
            if any((nodes, local_api, tls_cert_ref, tls_key_ref)) or daemon_uid is not None:
                raise ConfigurationError('config_provider_options')
            refs = {'tunnel': str(credential_ref)}
        if slot is not None:
            identity = slot_connection_options(slot, refs)
        desired['connections'][connection] = provider_connection(name=connection, provider=provider,
            principal=principal, profile_id=profile_id, profile=profile, auth_profile=auth, **identity,
            endpoint=endpoint, listen_host=listen_host, listen_port=listen_port,
            subjects=list(subjects), secret_refs=refs, session_ms=session_ms, local_api=local,
            nodes=list(nodes), tunnel_id=tunnel_id)
        return client.configure(desired, revision, request_id)
    emit(run)

def _materials_api():
    try:
        from arch_gpt._climax_verity import provision
    except ImportError as exc:
        raise ConfigurationError('material_package_unavailable') from exc
    return provision


def fixed_code(action):
    """Expose only bounded native error codes, never raw path/command output."""
    try:
        return action()
    except ValueError as exc:
        code = str(exc)
        if not code.isascii() or not code.replace('_', '').isalnum() or len(code) > 80:
            code = 'request_failed'
        raise ConfigurationError(code) from None


@main.group('materials')
@click.option('--checkpoint', required=True, type=click.Path(path_type=Path),
              help='Protected external management checkpoint, outside both store roots.')
@click.pass_context
def materials(ctx, checkpoint):
    """Review, seal and activate explicitly selected executable materials."""
    ctx.obj = checkpoint


@materials.command('init')
@click.option('--root', required=True, type=click.Path(path_type=Path))
@click.option('--control', required=True, type=click.Path(path_type=Path))
@click.option('--store-id', required=True)
@click.pass_obj
def materials_init(checkpoint, root, control, store_id):
    """Initialize an already provisioned fs-verity mount; no OS or mount changes."""
    emit(lambda: fixed_code(lambda: _materials_api().initialize(checkpoint, root, control, store_id, separated=True)))


@materials.command('plan')
@click.option('--executable', 'executables', multiple=True, help='Explicit NAME=/absolute/path; no PATH search.')
@click.option('--interpreter', 'interpreters', multiple=True, help='Explicit NAME=/absolute/path.')
@click.option('--store-id', required=True)
@click.option('--generation', required=True)
@click.option('--candidate-sha256', required=True)
@click.argument('destination', type=click.Path(path_type=Path))
def materials_plan(executables, interpreters, store_id, generation, candidate_sha256, destination):
    """Write a reviewable bounded catalog. This does not enroll or execute it."""
    def run():
        entries = []
        for role, values in [('executable', executables), ('interpreter', interpreters)]:
            for value in values:
                name, separator, path = value.partition('=')
                if not separator or not name or not path.startswith('/'):
                    raise ConfigurationError('material_explicit_path')
                entries.append({'name': name, 'role': role, 'path': path})
        result = fixed_code(lambda: _materials_api().catalog(entries, store_id, generation, candidate_sha256))
        protected_export(destination, result)
        return {'exported': True, 'catalog_sha256': result['catalog_sha256'],
                'approval_required': True, 'generation': generation}
    emit(run)


@materials.command('prepare')
@click.option('--catalog', 'catalog_file', required=True, type=click.File('rb'))
@click.option('--approve-sha256', required=True, help='Exact reviewed catalog digest; explicit acquisition approval.')
@click.pass_obj
def materials_prepare(checkpoint, catalog_file, approve_sha256):
    """Prepare only the exact approved catalog; kernel fs-verity is mandatory."""
    def run():
        review = decode(catalog_file.read(262145))
        if review.get('catalog_sha256') != approve_sha256:
            raise ConfigurationError('material_approval_required')
        return fixed_code(lambda: _materials_api().prepare(checkpoint, review['plan'], approve_sha256))
    emit(run)


@materials.command('activate')
@click.argument('generation')
@click.pass_obj
def materials_activate(checkpoint, generation):
    """Activate the previously sealed generation under native store checks."""
    emit(lambda: fixed_code(lambda: _materials_api().activate(checkpoint, generation)))


@materials.command('inspect')
@click.pass_obj
def materials_inspect(checkpoint):
    emit(lambda: fixed_code(lambda: _materials_api().inspect(checkpoint)))


@materials.command('recover')
@click.option('--accept', is_flag=True, help='Explicitly accept the verified recorded recovery transition.')
@click.pass_obj
def materials_recover(checkpoint, accept):
    emit(lambda: fixed_code(lambda: _materials_api().recover(checkpoint, accept=accept)))


@materials.command('retain')
@click.argument('generation')
@click.argument('reference')
@click.pass_obj
def materials_retain(checkpoint, generation, reference):
    """Retain a generation for original operation/recovery references."""
    emit(lambda: fixed_code(lambda: _materials_api().retain(checkpoint, generation, reference)))


def _certificate_projection(source, connection):
    configuration = decode(source.read(262145))
    row = configuration.get('connections', {}).get(connection)
    if configuration.get('schema') != 'climax.configuration/3' or row is None or row.get('transport') != 'tailscale':
        raise ConfigurationError('config_component')
    return runtime_projection(row)


@main.command('certificate-plan')
@click.argument('source', type=click.File('rb'))
@click.argument('connection')
@click.option('--client', required=True, type=click.Path(path_type=Path))
@click.option('--client-sha256', required=True)
def certificate_plan(source, connection, client, client_sha256):
    """Review Tailnet TLS issuance, including public CT hostname disclosure."""
    def run():
        from arch_gpt.tailnet_certificate import certificate_plan as plan
        projection = _certificate_projection(source, connection)
        return fixed_code(lambda: plan(projection, client, client_sha256))
    emit(run)


@main.command('certificate-provision')
@click.argument('source', type=click.File('rb'))
@click.argument('connection')
@click.option('--client', required=True, type=click.Path(path_type=Path))
@click.option('--client-sha256', required=True)
@click.option('--confirm-hostname', required=True,
              help='Exact reviewed hostname. Authorizes publication to public certificate-transparency logs.')
def certificate_provision(source, connection, client, client_sha256, confirm_hostname):
    """Issue the reviewed TLS certificate; no Serve, Funnel or ACL changes."""
    def run():
        from arch_gpt.tailnet_certificate import provision_certificate
        projection = _certificate_projection(source, connection)
        return fixed_code(lambda: provision_certificate(projection, client, client_sha256,
                                                       confirmed_hostname=confirm_hostname))
    emit(run)



@main.command('workload-plan')
@click.option('--enrollment', 'enrollment_path', required=True, type=click.Path(path_type=Path))
@click.option('--release', 'release_root', required=True, type=click.Path(path_type=Path))
@click.option('--manifest-sha256', required=True)
@click.option('--workload-user', required=True)
@click.option('--workspace', required=True, type=click.Path(path_type=Path))
@click.option('--control-root', 'control_roots', multiple=True, type=click.Path(path_type=Path))
@click.option('--output', required=True, type=click.Path(path_type=Path))
@click.option('--installed', is_flag=True, help='Bind the root-installed control UID/API GID and require its actual OS group context.')
def workload_plan(enrollment_path, release_root, manifest_sha256, workload_user, workspace, control_roots, output, installed):
    """Review the measured separated-workload installation plan; apply nothing."""
    def run():
        import os
        import stat
        if not enrollment_path.is_absolute() or enrollment_path.resolve(strict=True) != enrollment_path:
            raise ConfigurationError('protected_path')
        fd = os.open(enrollment_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as source:
            meta = os.fstat(source.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
                raise ConfigurationError('protected_path')
            enrollment = decode(source.read(262145))
        review = fixed_code(lambda: _materials_api().workload_plan(enrollment, release_root,
            manifest_sha256, workload_user, workspace, extra_control_roots=control_roots,
            **({'installed': True} if installed else {})))
        protected_export(output, review)
        return {'planned': True, 'plan_sha256': review['plan_sha256'],
                'root_installation_required': True, 'applied': False}
    emit(run)


@main.command('publish-desired')
@click.argument('destination', type=click.Path(path_type=Path))
@click.option('--desired-revision', required=True, type=click.IntRange(min=0))
@click.pass_obj
def publish_desired(client, destination, desired_revision):
    """Refresh the installed collection service view from native desired truth."""
    emit(lambda: publish_desired_view(client, destination, desired_revision))


def _installed_source(path):
    import os
    import stat
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ConfigurationError('installed_source_custody')
    for ancestor in path.parents:
        meta = ancestor.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid not in (0, os.geteuid()) or meta.st_mode & 0o022:
            raise ConfigurationError('installed_source_custody')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_nlink != 1 or meta.st_mode & 0o022:
            raise ConfigurationError('installed_source_custody')
        return decode(stream.read(262145))


@main.command('enroll-profile')
@click.argument('source', type=click.Path(path_type=Path))
@click.argument('profile')
@click.option('--principal', required=True)
@click.option('--revision', required=True, type=click.IntRange(min=0))
@click.option('--request-id', default=lambda: str(uuid.uuid4()))
@click.pass_obj
def enroll_profile(client, source, profile, principal, revision, request_id):
    """Derive one managed profile from native-committed installer measurements."""
    emit(lambda: client.enroll_profile(_installed_source(source), profile, principal, revision, request_id))


if __name__ == '__main__':
    main()
