"""Core GlobalProtect VPN manager built on top of yuezk/GlobalProtect-openconnect (gpclient).

Features:
  - Cross-desktop FreeDesktop Secret Service storage (GNOME Keyring & KDE KWallet 6)
  - Direct integration with the google-auth vault for hands-free 2FA TOTP code generation
  - PTY automation for gpclient CLI password + 2FA prompts (plus SAML browser clipboard assist)
  - Split-tunnel CIDR conversion & clean DNS teardown via gp-vpnc-wrapper.sh
  - Daemon-free live VPN status detection (zero persistent background Python process)
"""

from __future__ import annotations

import base64
import errno
import hashlib
import hmac
import ipaddress
import json
import os
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

# Allow optional vendored deps (e.g. secretstorage)
_THIS_DIR = Path(__file__).resolve().parent
for _cand in (_THIS_DIR / 'vendor', _THIS_DIR.parent / 'helper' / 'vendor'):
    if _cand.is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))

# Secret Service schemas
GP_SECRET_SCHEMA = 'org.asier.gpvpn.credentials'
GAUTH_VAULT_SCHEMA = 'org.gnome.shell.extensions.google-authenticator.vault'
GAUTH_VAULT_ATTRS = {'vault': 'accounts-v1'}
GAUTH_VAULT_DBUS_ATTRS = {'xdg:schema': GAUTH_VAULT_SCHEMA, 'vault': 'accounts-v1'}

LOCK_FILE_DEFAULT = '/var/run/gpclient.lock'


def _xdg_config_dir() -> Path:
    return Path(os.environ.get('XDG_CONFIG_HOME') or (Path.home() / '.config')) / 'gp-vpn'


def _xdg_data_dir() -> Path:
    return Path(os.environ.get('XDG_DATA_HOME') or (Path.home() / '.local' / 'share')) / 'gp-vpn'


CONFIG_DIR = _xdg_config_dir()
CONFIG_PATH = CONFIG_DIR / 'config.json'
STATE_DIR = _xdg_data_dir()
STATE_PATH = STATE_DIR / 'state.json'
REVISION_PATH = STATE_DIR / 'revision'
LAST_LOG_PATH = STATE_DIR / 'last.log'
VPNC_ENV_PATH = STATE_DIR / 'vpnc.env'
ACTIVE_VPNC_STUB_PATH = STATE_DIR / 'active-vpnc-script.sh'
COOKIE_DIR = STATE_DIR / 'cookies'

HASH_FUNCS = {
    'SHA1': hashlib.sha1,
    'SHA256': hashlib.sha256,
    'SHA512': hashlib.sha512,
    'MD5': hashlib.md5,
}


# ---------------------------------------------------------------------------
# FreeDesktop Secret Service Helpers (GNOME Keyring / KDE KWallet 6)
# ---------------------------------------------------------------------------

def _try_libsecret():
    try:
        import gi

        gi.require_version('Secret', '1')
        from gi.repository import Secret

        return Secret
    except Exception:
        return None


def _secretstorage_collection():
    import secretstorage

    conn = secretstorage.dbus_init()
    col = secretstorage.get_default_collection(conn)
    if col.is_locked():
        col.unlock()
    return conn, col


def secret_lookup(schema_name: str, attrs: dict[str, str]) -> str | None:
    Secret = _try_libsecret()
    if Secret is not None:
        schema = Secret.Schema.new(
            schema_name,
            Secret.SchemaFlags.NONE,
            {k: Secret.SchemaAttributeType.STRING for k in attrs},
        )
        return Secret.password_lookup_sync(schema, attrs, None)

    conn, col = _secretstorage_collection()
    try:
        dbus_attrs = {'xdg:schema': schema_name, **attrs}
        items = list(col.search_items(dbus_attrs))
        if not items:
            return None
        item = items[0]
        if item.is_locked():
            item.unlock()
        return item.get_secret().decode('utf-8')
    finally:
        conn.close()


def secret_store(schema_name: str, attrs: dict[str, str], label: str, secret_value: str) -> None:
    Secret = _try_libsecret()
    if Secret is not None:
        schema = Secret.Schema.new(
            schema_name,
            Secret.SchemaFlags.NONE,
            {k: Secret.SchemaAttributeType.STRING for k in attrs},
        )
        ok = Secret.password_store_sync(
            schema,
            attrs,
            Secret.COLLECTION_DEFAULT,
            label,
            secret_value,
            None,
        )
        if not ok:
            raise RuntimeError('Failed to save secret to Secret Service')
        return

    conn, col = _secretstorage_collection()
    try:
        dbus_attrs = {'xdg:schema': schema_name, **attrs}
        col.create_item(label, dbus_attrs, secret_value.encode('utf-8'), replace=True)
    finally:
        conn.close()


def secret_delete(schema_name: str, attrs: dict[str, str]) -> None:
    Secret = _try_libsecret()
    if Secret is not None:
        schema = Secret.Schema.new(
            schema_name,
            Secret.SchemaFlags.NONE,
            {k: Secret.SchemaAttributeType.STRING for k in attrs},
        )
        Secret.password_clear_sync(schema, attrs, None)
        return

    conn, col = _secretstorage_collection()
    try:
        dbus_attrs = {'xdg:schema': schema_name, **attrs}
        for item in col.search_items(dbus_attrs):
            item.delete()
    finally:
        conn.close()


def get_profile_password(profile_id: str) -> str:
    return secret_lookup(GP_SECRET_SCHEMA, {'profile_id': profile_id}) or ''


def set_profile_password(profile_id: str, profile_name: str, password: str) -> None:
    if not password:
        secret_delete(GP_SECRET_SCHEMA, {'profile_id': profile_id})
        return
    secret_store(
        GP_SECRET_SCHEMA,
        {'profile_id': profile_id},
        f'GlobalProtect VPN Password ({profile_name})',
        password,
    )


def delete_profile_password(profile_id: str) -> None:
    try:
        secret_delete(GP_SECRET_SCHEMA, {'profile_id': profile_id})
    except Exception:
        pass


# ---------------------------------------------------------------------------
# google-auth Integration (Direct Secret Service Read + TOTP Generation)
# ---------------------------------------------------------------------------

def _base32_decode(text: str) -> bytes:
    cleaned = re.sub(r'[\s\-_]+', '', str(text or '').upper()).rstrip('=')
    if not cleaned:
        raise ValueError('Empty Base32 secret')
    pad = (-len(cleaned)) % 8
    return base64.b32decode(cleaned + ('=' * pad), casefold=True)


def generate_hotp(secret: str, counter: int, digits: int = 6, algorithm: str = 'SHA1') -> str:
    key = _base32_decode(secret)
    msg = struct.pack('>Q', max(0, int(counter)))
    hash_fn = HASH_FUNCS.get((algorithm or 'SHA1').upper(), hashlib.sha1)
    digest = hmac.new(key, msg, hash_fn).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def generate_totp(secret: str, period: int = 30, digits: int = 6, algorithm: str = 'SHA1', now_sec: float | None = None) -> tuple[str, int]:
    t = time.time() if now_sec is None else now_sec
    p = max(1, int(period or 30))
    counter = int(t // p)
    remaining = p - int(t % p)
    return generate_hotp(secret, counter, digits, algorithm), remaining


def list_google_auth_accounts(include_secrets: bool = False) -> list[dict[str, Any]]:
    """Read accounts directly from our google-auth Secret Service vault if installed."""
    try:
        raw = secret_lookup(GAUTH_VAULT_SCHEMA, GAUTH_VAULT_ATTRS)
        if not raw:
            return []
        parsed = json.loads(raw)
        items = parsed if isinstance(parsed, list) else parsed.get('accounts', [])
    except Exception:
        return []

    out = []
    for a in items:
        if not isinstance(a, dict) or not a.get('id') or not a.get('secret'):
            continue
        issuer = str(a.get('issuer', '') or '').strip()
        name = str(a.get('name', '') or '').strip()
        label = f'{issuer} ({name})' if issuer and name else (issuer or name or 'Account')
        entry = {
            'id': str(a['id']),
            'issuer': issuer,
            'name': name,
            'label': label,
            'type': str(a.get('type', 'totp')).lower(),
            'digits': int(a.get('digits', 6) or 6),
            'period': int(a.get('period', 30) or 30),
            'algorithm': str(a.get('algorithm', 'SHA1')).upper(),
            'counter': int(a.get('counter', 0) or 0),
        }
        if include_secrets:
            entry['secret'] = str(a['secret'])
        out.append(entry)
    return out


def get_google_auth_code(account_id: str, wait_if_expiring: bool = True, min_remaining_sec: int = 4) -> dict[str, Any]:
    """Generate a live OTP code from the linked google-auth account.

    When wait_if_expiring is True and <= min_remaining_sec remain in the current
    TOTP window, waits briefly for the next 30-second window so the code will not
    expire mid-VPN-handshake.
    """
    if not account_id:
        raise ValueError('No google-auth account linked')

    accounts = list_google_auth_accounts(include_secrets=True)
    acc = next((a for a in accounts if a['id'] == account_id), None)
    if not acc:
        raise ValueError('Linked google-auth account not found in keyring')

    if acc['type'] == 'hotp':
        code = generate_hotp(acc['secret'], acc['counter'], acc['digits'], acc['algorithm'])
        return {'code': code, 'remaining': 30, 'label': acc['label'], 'type': 'hotp'}

    code, remaining = generate_totp(acc['secret'], acc['period'], acc['digits'], acc['algorithm'])
    if wait_if_expiring and remaining <= min_remaining_sec:
        time.sleep(remaining + 0.6)
        code, remaining = generate_totp(acc['secret'], acc['period'], acc['digits'], acc['algorithm'])
    return {'code': code, 'remaining': remaining, 'label': acc['label'], 'type': 'totp'}


# ---------------------------------------------------------------------------
# Profiles & State Persistence
# ---------------------------------------------------------------------------

def _ensure_dirs() -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(CONFIG_DIR, 0o700)
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    COOKIE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(COOKIE_DIR, 0o700)


def touch_revision() -> str:
    _ensure_dirs()
    rev = f'{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}'
    REVISION_PATH.write_text(rev + '\n', encoding='utf-8')
    return rev


def read_revision() -> str:
    try:
        return REVISION_PATH.read_text(encoding='utf-8').strip()
    except Exception:
        return ''


def normalize_profile(raw: dict[str, Any]) -> dict[str, Any]:
    server = str(raw.get('server', '') or '').strip()
    server = re.sub(r'^https?://', '', server, flags=re.IGNORECASE).rstrip('/')
    if not server:
        raise ValueError('Portal server address is required (e.g. vpn.company.com)')
    if not re.match(r'^[a-zA-Z0-9._:/\[\]-]+$', server):
        raise ValueError('Portal server contains invalid characters')

    name = str(raw.get('name', '') or '').strip() or server
    gateway = str(raw.get('gateway', '') or '').strip()
    username = str(raw.get('username', '') or '').strip()

    auth_mode = str(raw.get('authMode', 'cli')).lower()
    if auth_mode not in ('cli', 'saml'):
        auth_mode = 'cli'

    otp_mode = str(raw.get('otpMode', 'prompt')).lower()
    if otp_mode not in ('prompt', 'append', 'clipboard'):
        otp_mode = 'prompt'

    otp_sep = str(raw.get('otpSeparator', '') or '')
    if len(otp_sep) > 2:
        otp_sep = otp_sep[:2]

    os_type = str(raw.get('osType', 'Linux') or 'Linux')
    if os_type not in ('Linux', 'Windows', 'Mac'):
        os_type = 'Linux'

    # Validate split subnets (CIDR list)
    raw_subnets = raw.get('splitSubnets', '')
    if isinstance(raw_subnets, list):
        raw_subnets = ', '.join(str(x) for x in raw_subnets)
    clean_subnets = parse_cidr_list(str(raw_subnets or ''))

    raw_domains = raw.get('splitDomains', '')
    if isinstance(raw_domains, list):
        raw_domains = ' '.join(str(x) for x in raw_domains)
    clean_domains = parse_domain_list(str(raw_domains or ''))

    return {
        'id': str(raw.get('id') or uuid.uuid4()),
        'name': name,
        'server': server,
        'gateway': gateway,
        'autoGateway': bool(raw.get('autoGateway', True)),
        'username': username,
        'authMode': auth_mode,
        'googleAuthAccountId': str(raw.get('googleAuthAccountId', '') or '').strip(),
        'otpMode': otp_mode,
        'otpSeparator': otp_sep,
        'splitTunnel': bool(raw.get('splitTunnel', False)),
        'splitSubnets': clean_subnets,
        'splitDomains': clean_domains,
        'cleanDnsTeardown': bool(raw.get('cleanDnsTeardown', True)),
        'cookieCache': bool(raw.get('cookieCache', True)),
        'hip': bool(raw.get('hip', False)),
        'noDtls': bool(raw.get('noDtls', False)),
        'ignoreTlsErrors': bool(raw.get('ignoreTlsErrors', False)),
        'osType': os_type,
    }


def parse_cidr_list(text: str) -> list[str]:
    """Parse comma/space/newline-separated IPv4 CIDRs or single IPs into normalized CIDRs."""
    out: list[str] = []
    for token in re.split(r'[\s,;]+', text.strip()):
        if not token:
            continue
        if '/' not in token:
            token = f'{token}/32'
        net = ipaddress.IPv4Network(token, strict=False)
        cidr = str(net)
        if cidr not in out:
            out.append(cidr)
    return out


def parse_domain_list(text: str) -> list[str]:
    out: list[str] = []
    for token in re.split(r'[\s,;]+', text.strip()):
        cleaned = token.strip().lstrip('~.')
        if not cleaned:
            continue
        if not re.match(r'^[a-zA-Z0-9.-]+$', cleaned):
            raise ValueError(f'Invalid domain name: {cleaned}')
        if cleaned not in out:
            out.append(cleaned)
    return out


def cidr_to_vpnc_tuple(cidr: str) -> tuple[str, str, int]:
    """Convert '10.20.0.0/16' -> ('10.20.0.0', '255.255.0.0', 16) for vpnc-script."""
    net = ipaddress.IPv4Network(cidr, strict=False)
    return str(net.network_address), str(net.netmask), int(net.prefixlen)


def load_config() -> dict[str, Any]:
    if not CONFIG_PATH.exists():
        return {'version': 1, 'activeProfileId': '', 'profiles': []}
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding='utf-8'))
    except Exception:
        return {'version': 1, 'activeProfileId': '', 'profiles': []}
    profiles = []
    for p in data.get('profiles', []):
        try:
            profiles.append(normalize_profile(p))
        except Exception:
            continue
    active = str(data.get('activeProfileId', '') or '')
    if active and not any(p['id'] == active for p in profiles):
        active = profiles[0]['id'] if profiles else ''
    elif not active and profiles:
        active = profiles[0]['id']
    return {'version': 1, 'activeProfileId': active, 'profiles': profiles}


def save_config(config: dict[str, Any], touch: bool = True) -> dict[str, Any]:
    _ensure_dirs()
    profiles = [normalize_profile(p) for p in config.get('profiles', [])]
    active = str(config.get('activeProfileId', '') or '')
    if active and not any(p['id'] == active for p in profiles):
        active = profiles[0]['id'] if profiles else ''
    elif not active and profiles:
        active = profiles[0]['id']
    payload = {'version': 1, 'activeProfileId': active, 'profiles': profiles}
    CONFIG_PATH.write_text(json.dumps(payload, indent=2) + '\n', encoding='utf-8')
    os.chmod(CONFIG_PATH, 0o600)
    if touch:
        touch_revision()
    return payload


def read_state() -> dict[str, Any]:
    if not STATE_PATH.exists():
        return {}
    try:
        return json.loads(STATE_PATH.read_text(encoding='utf-8'))
    except Exception:
        return {}


def write_state(state: dict[str, Any], touch: bool = True) -> None:
    _ensure_dirs()
    STATE_PATH.write_text(json.dumps(state, indent=2) + '\n', encoding='utf-8')
    if touch:
        touch_revision()


# ---------------------------------------------------------------------------
# Live VPN Status Detection (Daemon-Free)
# ---------------------------------------------------------------------------

def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    return Path(f'/proc/{pid}').exists()


def _find_gpclient_pid() -> int | None:
    lock = Path(LOCK_FILE_DEFAULT)
    if lock.exists():
        try:
            txt = lock.read_text(encoding='utf-8').strip()
            pid = int(txt.splitlines()[0].strip())
            if _pid_is_alive(pid):
                return pid
        except Exception:
            pass
    try:
        res = subprocess.run(
            ['pgrep', '-f', '/gpclient connect'],
            capture_output=True,
            text=True,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            line = line.strip()
            if line.isdigit():
                pid = int(line)
                if pid != os.getpid() and _pid_is_alive(pid):
                    return pid
    except Exception:
        pass
    return None


def _detect_tunnel_interface() -> dict[str, str] | None:
    """Detect active GlobalProtect tunnel interface (tun*/gpd*) and its IPv4 address."""
    try:
        res = subprocess.run(['ip', '-j', 'addr', 'show'], capture_output=True, text=True, timeout=2)
        if res.returncode != 0:
            return None
        ifaces = json.loads(res.stdout)
        for iface in ifaces:
            name = iface.get('ifname', '')
            if not (name.startswith('tun') or name.startswith('gpd')):
                continue
            for addr in iface.get('addr_info', []):
                if addr.get('family') == 'inet' and addr.get('local'):
                    return {'interface': name, 'ip': addr['local']}
    except Exception:
        pass
    return None


def get_vpn_status() -> dict[str, Any]:
    cfg = load_config()
    st = read_state()
    gp_pid = _find_gpclient_pid()
    tun = _detect_tunnel_interface()

    worker_pid = int(st.get('workerPid', 0) or 0)
    worker_alive = _pid_is_alive(worker_pid) if worker_pid else False

    if st.get('state') == 'connecting' and worker_alive and not tun:
        status = 'connecting'
    elif gp_pid is not None and (tun is not None or st.get('state') == 'connected'):
        status = 'connected'
    elif gp_pid is not None:
        status = 'connecting'
    else:
        status = 'disconnected'

    # Check if gpclient binary is available
    gpclient_path = shutil.which('gpclient') or ''
    gauth_accounts = list_google_auth_accounts(include_secrets=False)

    active_id = st.get('profileId') if status in ('connected', 'connecting') else cfg.get('activeProfileId', '')
    active_profile = next((p for p in cfg['profiles'] if p['id'] == active_id), None)
    if not active_profile and cfg['profiles']:
        active_profile = cfg['profiles'][0]

    # Attach live google-auth preview info if active profile links an account
    linked_gauth = None
    if active_profile and active_profile.get('googleAuthAccountId'):
        match = next((a for a in gauth_accounts if a['id'] == active_profile['googleAuthAccountId']), None)
        if match:
            linked_gauth = {'id': match['id'], 'label': match['label']}

    return {
        'ok': True,
        'status': status,
        'gpclientInstalled': bool(gpclient_path),
        'gpclientPath': gpclient_path,
        'gpPid': gp_pid,
        'interface': tun['interface'] if tun else '',
        'vpnIp': tun['ip'] if tun else '',
        'profileId': active_profile['id'] if active_profile else '',
        'profileName': st.get('profileName') if status != 'disconnected' else (active_profile['name'] if active_profile else ''),
        'server': st.get('server') if status != 'disconnected' else (active_profile['server'] if active_profile else ''),
        'splitTunnel': bool(st.get('splitTunnel', active_profile['splitTunnel'] if active_profile else False)),
        'connectedAt': int(st.get('connectedAt', 0) or 0) if status == 'connected' else 0,
        'lastError': str(st.get('lastError', '') or '') if status == 'disconnected' else '',
        'linkedGoogleAuth': linked_gauth,
        'googleAuthInstalled': len(gauth_accounts) > 0,
        'googleAuthAccounts': gauth_accounts,
        'profiles': cfg['profiles'],
        'activeProfileId': cfg['activeProfileId'],
        'revision': read_revision(),
    }


# ---------------------------------------------------------------------------
# Split-Tunnel VPNC Wrapper Preparation
# ---------------------------------------------------------------------------

def _find_wrapper_script() -> Path:
    for cand in (
        _THIS_DIR / 'gp-vpnc-wrapper.sh',
        _THIS_DIR.parent / 'shared' / 'gp-vpnc-wrapper.sh',
    ):
        if cand.is_file():
            return cand
    raise FileNotFoundError('gp-vpnc-wrapper.sh not found')


def prepare_vpnc_wrapper(profile: dict[str, Any]) -> Path:
    """Write a safe key=value env file and 2-line stub invoking gp-vpnc-wrapper.sh."""
    _ensure_dirs()
    wrapper = _find_wrapper_script()

    split_enabled = bool(profile.get('splitTunnel')) and len(profile.get('splitSubnets', [])) > 0
    lines = [
        f"GP_VPN_SPLIT_MODE={'1' if split_enabled else '0'}",
        f"GP_VPN_CLEAN_DNS={'1' if profile.get('cleanDnsTeardown', True) else '0'}",
        f"GP_VPN_SPLIT_SUBNETS={','.join(profile.get('splitSubnets', []))}",
        f"GP_VPN_SPLIT_DOMAINS={' '.join(profile.get('splitDomains', []))}",
    ]
    VPNC_ENV_PATH.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    os.chmod(VPNC_ENV_PATH, 0o644)

    stub = (
        '#!/usr/bin/env bash\n'
        f'export GP_VPN_ENV_FILE="{VPNC_ENV_PATH}"\n'
        f'exec "{wrapper}" "$@"\n'
    )
    ACTIVE_VPNC_STUB_PATH.write_text(stub, encoding='utf-8')
    os.chmod(ACTIVE_VPNC_STUB_PATH, 0o755)
    return ACTIVE_VPNC_STUB_PATH


# ---------------------------------------------------------------------------
# Automated PTY Connect & Graceful Disconnect
# ---------------------------------------------------------------------------

PROMPT_USERNAME_RE = re.compile(r'(?:^|\n)[^\n]*\b(?:username|user\s*name|login)\s*:\s*$', re.IGNORECASE)
PROMPT_PASSWORD_RE = re.compile(r'(?:^|\n)[^\n]*\b(?:password|passwd|passphrase)\s*:\s*$', re.IGNORECASE)
PROMPT_OTP_RE = re.compile(
    r'(?:^|\n)[^\n]*\b(?:challenge|otp|one[\s-]*time|passcode|verification\s*code|auth(?:entication)?\s*code|token|2fa|mfa|google\s*authenticator|security\s*code|pin)\b[^\n]*[:?>]\s*$',
    re.IGNORECASE,
)


def classify_prompt(buffer_tail: str) -> str | None:
    """Classify an interactive CLI prompt line from gpclient."""
    tail = buffer_tail[-300:]
    if PROMPT_OTP_RE.search(tail):
        return 'otp'
    if PROMPT_PASSWORD_RE.search(tail):
        return 'password'
    if PROMPT_USERNAME_RE.search(tail):
        return 'username'
    return None


def _copy_clipboard_best_effort(text: str) -> None:
    for cmd in (['wl-copy'], ['xclip', '-selection', 'clipboard'], ['xsel', '--clipboard', '--input']):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text, text=True, timeout=2, check=False)
                return
            except Exception:
                pass


def build_gpclient_connect_cmd(profile: dict[str, Any], vpnc_script: Path | None) -> list[str]:
    gpclient = shutil.which('gpclient') or '/usr/bin/gpclient'
    cmd = [gpclient]
    if profile.get('ignoreTlsErrors'):
        cmd.append('--ignore-tls-errors')

    cmd.extend(['connect', profile['server'], '--background'])

    if profile.get('username'):
        cmd.extend(['-u', profile['username']])

    if profile.get('gateway'):
        cmd.extend(['-g', profile['gateway']])
    elif profile.get('autoGateway', True):
        cmd.append('--auto-gateway')

    if profile.get('authMode') == 'saml':
        cmd.append('--browser')

    if profile.get('cookieCache', True):
        cookie_file = COOKIE_DIR / f"{profile['id']}.cookie"
        cmd.extend(['--cookie-cache', str(cookie_file)])

    if profile.get('hip'):
        cmd.append('--hip')

    if profile.get('noDtls'):
        cmd.append('--no-dtls')

    if profile.get('osType') and profile['osType'] != 'Linux':
        cmd.extend(['--os', profile['osType']])

    if vpnc_script is not None:
        cmd.extend(['--script', str(vpnc_script)])

    return cmd


def _sanitize_log(raw_text: str, secrets: list[str]) -> str:
    cleaned = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', raw_text)
    for sec in secrets:
        if sec and len(sec) >= 4:
            cleaned = cleaned.replace(sec, '******')
    return cleaned


def connect_profile(profile_id: str | None = None) -> dict[str, Any]:
    cfg = load_config()
    target_id = profile_id or cfg.get('activeProfileId', '')
    profile = next((p for p in cfg['profiles'] if p['id'] == target_id), None)
    if not profile:
        return {'ok': False, 'error': 'No VPN profile configured. Open Manage Profiles to add one.'}

    if not shutil.which('gpclient'):
        return {'ok': False, 'error': 'gpclient is not installed. Install globalprotect-openconnect first.'}

    # Remember as active profile
    if cfg.get('activeProfileId') != profile['id']:
        cfg['activeProfileId'] = profile['id']
        save_config(cfg, touch=False)

    # Disconnect any existing session cleanly first
    if _find_gpclient_pid() is not None:
        disconnect_vpn()

    password = get_profile_password(profile['id'])
    gauth_id = profile.get('googleAuthAccountId', '')
    otp_mode = profile.get('otpMode', 'prompt')
    otp_sep = profile.get('otpSeparator', '')

    # For SAML browser mode or clipboard OTP mode, pre-copy fresh 2FA code to clipboard
    secrets_to_mask: list[str] = [password] if password else []
    if gauth_id and (profile['authMode'] == 'saml' or otp_mode == 'clipboard'):
        try:
            otp_info = get_google_auth_code(gauth_id, wait_if_expiring=True)
            _copy_clipboard_best_effort(otp_info['code'])
            secrets_to_mask.append(otp_info['code'])
        except Exception:
            pass

    vpnc_script = None
    if profile.get('splitTunnel') or profile.get('cleanDnsTeardown', True):
        vpnc_script = prepare_vpnc_wrapper(profile)

    write_state({
        'state': 'connecting',
        'workerPid': os.getpid(),
        'profileId': profile['id'],
        'profileName': profile['name'],
        'server': profile['server'],
        'splitTunnel': bool(profile.get('splitTunnel') and profile.get('splitSubnets')),
        'connectedAt': 0,
        'lastError': '',
    })

    gp_cmd = build_gpclient_connect_cmd(profile, vpnc_script)
    pkexec = shutil.which('pkexec')
    full_cmd = ([pkexec] + gp_cmd) if (os.geteuid() != 0 and pkexec) else gp_cmd

    master_fd, slave_fd = pty.openpty()
    output_chunks: list[str] = []
    rolling_buf = ''
    sent_user = 0
    sent_pass = 0
    sent_otp = 0
    auth_error = ''

    try:
        proc = subprocess.Popen(
            full_cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
        )
        os.close(slave_fd)
        slave_fd = -1

        deadline = time.monotonic() + (180 if profile['authMode'] == 'saml' else 90)

        while True:
            if time.monotonic() > deadline:
                proc.terminate()
                auth_error = 'Connection timed out while waiting for VPN handshake.'
                break

            rlist, _, _ = select.select([master_fd], [], [], 0.25)
            if rlist:
                try:
                    data = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        data = b''
                    else:
                        raise
                if not data:
                    if proc.poll() is not None:
                        break
                    continue

                text = data.decode('utf-8', errors='replace')
                output_chunks.append(text)
                rolling_buf = (rolling_buf + text)[-600:]

                # Only auto-respond to CLI prompts in CLI auth mode
                if profile['authMode'] == 'cli':
                    prompt_kind = classify_prompt(rolling_buf)
                    if prompt_kind == 'username' and profile.get('username') and sent_user < 1:
                        sent_user += 1
                        os.write(master_fd, (profile['username'] + '\n').encode('utf-8'))
                        rolling_buf = ''
                    elif prompt_kind == 'password':
                        if not password:
                            auth_error = 'No VPN password saved for this profile. Open Manage Profiles to save it.'
                            proc.terminate()
                            break
                        if sent_pass >= 1:
                            auth_error = 'Authentication rejected (check username, password, or 2FA code).'
                            proc.terminate()
                            break
                        sent_pass += 1
                        to_send = password
                        if gauth_id and otp_mode == 'append':
                            otp_info = get_google_auth_code(gauth_id, wait_if_expiring=True)
                            secrets_to_mask.append(otp_info['code'])
                            to_send = f"{password}{otp_sep}{otp_info['code']}"
                        os.write(master_fd, (to_send + '\n').encode('utf-8'))
                        rolling_buf = ''
                    elif prompt_kind == 'otp':
                        if not gauth_id:
                            auth_error = 'VPN requested a 2FA code, but no google-auth account is linked to this profile.'
                            proc.terminate()
                            break
                        if sent_otp >= 1:
                            auth_error = '2FA verification code was rejected by the VPN server.'
                            proc.terminate()
                            break
                        sent_otp += 1
                        otp_info = get_google_auth_code(gauth_id, wait_if_expiring=True)
                        secrets_to_mask.append(otp_info['code'])
                        os.write(master_fd, (otp_info['code'] + '\n').encode('utf-8'))
                        rolling_buf = ''

            if proc.poll() is not None:
                # Drain any remaining bytes
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        tail = os.read(master_fd, 4096)
                        if not tail:
                            break
                        output_chunks.append(tail.decode('utf-8', errors='replace'))
                    except OSError:
                        break
                break

        rc = proc.wait(timeout=5)
    except Exception as exc:
        rc = 1
        auth_error = str(exc)
    finally:
        if slave_fd != -1:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        try:
            os.close(master_fd)
        except OSError:
            pass

    sanitized_log = _sanitize_log(''.join(output_chunks), secrets_to_mask)
    _ensure_dirs()
    LAST_LOG_PATH.write_text(sanitized_log[-12000:], encoding='utf-8')

    if rc == 0 and not auth_error:
        # Wait briefly for tunnel interface to come up
        for _ in range(15):
            if _detect_tunnel_interface() is not None:
                break
            time.sleep(0.2)

        write_state({
            'state': 'connected',
            'workerPid': 0,
            'profileId': profile['id'],
            'profileName': profile['name'],
            'server': profile['server'],
            'splitTunnel': bool(profile.get('splitTunnel') and profile.get('splitSubnets')),
            'connectedAt': int(time.time()),
            'lastError': '',
        })
        return get_vpn_status()

    # Extract concise human error message
    if not auth_error:
        if rc in (126, 127):
            auth_error = 'Administrator authorization cancelled.'
        else:
            lines = [ln.strip() for ln in sanitized_log.splitlines() if ln.strip()]
            auth_error = lines[-1] if lines else f'gpclient exited with status {rc}'

    write_state({
        'state': 'disconnected',
        'workerPid': 0,
        'profileId': profile['id'],
        'profileName': profile['name'],
        'server': profile['server'],
        'splitTunnel': False,
        'connectedAt': 0,
        'lastError': auth_error[:240],
    })
    return {'ok': False, 'error': auth_error, 'status': 'disconnected'}


def disconnect_vpn() -> dict[str, Any]:
    gpclient = shutil.which('gpclient') or '/usr/bin/gpclient'
    pkexec = shutil.which('pkexec')
    cmd = [gpclient, 'disconnect', '--wait', '10']
    full_cmd = ([pkexec] + cmd) if (os.geteuid() != 0 and pkexec) else cmd

    err = ''
    try:
        res = subprocess.run(full_cmd, capture_output=True, text=True, timeout=20)
        if res.returncode != 0:
            msg = (res.stderr or res.stdout or '').strip()
            # Ignore "not running" style messages
            if msg and 'not running' not in msg.lower() and 'no such file' not in msg.lower():
                err = msg.splitlines()[-1][:240]
    except Exception as exc:
        err = str(exc)

    st = read_state()
    write_state({
        'state': 'disconnected',
        'workerPid': 0,
        'profileId': st.get('profileId', ''),
        'profileName': st.get('profileName', ''),
        'server': st.get('server', ''),
        'splitTunnel': False,
        'connectedAt': 0,
        'lastError': err,
    })
    out = get_vpn_status()
    if err and _find_gpclient_pid() is not None:
        out['ok'] = False
        out['error'] = err
    return out


def read_last_log() -> str:
    try:
        return LAST_LOG_PATH.read_text(encoding='utf-8')
    except Exception:
        return ''
