"""Offline native candidate assembly in one retained development workspace.

Run with -E -s -B. Forward ordinary build-native input options; this entrypoint
owns --source/--scratch/--out. Never pass an installation or recovery tree as the
workspace. See DEVELOPMENT-WORKSPACE.md for admission and retirement rules.
"""
import argparse
from pathlib import Path
import signal
import sys

from development_workspace import Session
import release_builder


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--project-root', type=Path, required=True)
    parser.add_argument('--checkout-manifest', type=Path, required=True)
    parser.add_argument('--checkout-manifest-sha256', required=True)
    parser.add_argument('--reserve-bytes', type=int, required=True,
                        help='Conservative peak incremental-space estimate; not a quota.')
    parser.add_argument('--project-limit-bytes', type=int, required=True,
                        help='Explicit caller-approved project budget; no default or automatic increase.')
    parser.add_argument('--defer-project-accounting', action='store_true',
                        help='Explicit opt-in: report project allocation after successful assembly, without a project-limit gate; retain free-space reserve checks.')
    parser.add_argument('--project-accounting-known-incomplete', action='store_true',
                        help='With deferred accounting only: documented prior access denial; report unavailable without traversing project contents.')
    args, remainder = parser.parse_known_args()
    if args.project_accounting_known_incomplete and not args.defer_project_accounting:
        parser.error('--project-accounting-known-incomplete requires --defer-project-accounting')
    if any(word.split('=', 1)[0] in ('--scratch', '--out') for word in remainder):
        parser.error('--scratch and --out are fixed by --workspace')
    original = sys.argv
    def interrupted(signum, frame):
        raise KeyboardInterrupt('development build interrupted')
    handlers = {number: signal.signal(number, interrupted) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        with Session(args.workspace, args.source, args.project_root, args.reserve_bytes,
                     args.project_limit_bytes, checkout_manifest=args.checkout_manifest,
                     checkout_sha256=args.checkout_manifest_sha256,
                     defer_project_accounting=args.defer_project_accounting,
                     project_accounting_known_incomplete=args.project_accounting_known_incomplete) as session:
            sys.argv = [original[0], *remainder, '--source', str(session.source),
                        '--scratch', str(session.work), '--out', str(session.output)]
            release_builder.main(native=True, development=session)
    finally:
        sys.argv = original
        for number, handler in handlers.items(): signal.signal(number, handler)


if __name__ == '__main__':
    main()
