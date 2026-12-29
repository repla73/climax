"""Closed storage maintenance registration; all native authority stays native."""
import argparse


def main(arguments=None):
    parser=argparse.ArgumentParser(prog='climax storage')
    parser.add_argument('module',choices=('migration','legacy','capacity','history'))
    args,rest=parser.parse_known_args(arguments)
    if args.module=='migration':
        from broker_migration_controller import main as invoke
    elif args.module=='legacy':
        from legacy_storage_maintenance import main as invoke
    elif args.module=='history':
        from broker_history import main as invoke
    else:
        from completion_storage import main as invoke
    try:
        return invoke(rest)
    except ValueError as error:
        code=str(error)
        if (args.module not in ('legacy','capacity') or rest!=['status']
                or code not in ('capacity_admission_busy','legacy_storage_status_unavailable',
                                'legacy_storage_status_invalid')):
            raise
        import json
        print(json.dumps({'error':code,'retryable':code=='capacity_admission_busy'}))
        return 2
