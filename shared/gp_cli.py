#!/usr/bin/env python3
"""JSON CLI bridge used by both GNOME Shell extension and KDE Plasma 6 Plasmoid."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gp_core  # noqa: E402


def _emit(payload: dict) -> int:
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if payload.get('ok', False) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description='GP VPN CLI bridge')
    sub = parser.add_subparsers(dest='cmd', required=True)

    sub.add_parser('status', help='Return current VPN status, profiles, and google-auth accounts')
    sub.add_parser('revision', help='Return current revision marker')

    con = sub.add_parser('connect', help='Connect using profile ID (or active profile)')
    con.add_argument('profile_id', nargs='?', default=None)

    sub.add_parser('disconnect', help='Disconnect active GlobalProtect VPN session')

    sel = sub.add_parser('select', help='Set active default profile ID')
    sel.add_argument('profile_id')

    sub.add_parser('logs', help='Return sanitized last connection log')

    args = parser.parse_args()

    try:
        if args.cmd == 'revision':
            return _emit({'ok': True, 'revision': gp_core.read_revision()})

        if args.cmd == 'status':
            return _emit(gp_core.get_vpn_status())

        if args.cmd == 'connect':
            return _emit(gp_core.connect_profile(args.profile_id))

        if args.cmd == 'disconnect':
            return _emit(gp_core.disconnect_vpn())

        if args.cmd == 'select':
            cfg = gp_core.load_config()
            if not any(p['id'] == args.profile_id for p in cfg['profiles']):
                return _emit({'ok': False, 'error': 'Profile not found'})
            cfg['activeProfileId'] = args.profile_id
            gp_core.save_config(cfg, touch=True)
            return _emit(gp_core.get_vpn_status())

        if args.cmd == 'logs':
            return _emit({'ok': True, 'log': gp_core.read_last_log()})

        return _emit({'ok': False, 'error': f'Unknown command: {args.cmd}'})
    except Exception as exc:
        return _emit({'ok': False, 'error': str(exc)})


if __name__ == '__main__':
    raise SystemExit(main())
