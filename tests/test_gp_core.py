#!/usr/bin/env python3
"""Automated tests for gp-vpn core, Auto-SAML + google-auth TOTP, split-tunnel/keep-alive wrapper, and packaging."""

import base64
import json
import os
import py_compile
import shutil
import stat
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR / 'shared'))

import gp_core  # noqa: E402


def test_cidr_and_profile_normalization():
    cidrs = gp_core.parse_cidr_list('10.0.0.0/8, 172.16.5.4/12; 192.168.10.42')
    assert cidrs == ['10.0.0.0/8', '172.16.0.0/12', '192.168.10.42/32'], cidrs
    assert gp_core.cidr_to_vpnc_tuple('10.0.0.0/8') == ('10.0.0.0', '255.0.0.0', 8)
    assert gp_core.cidr_to_vpnc_tuple('172.16.0.0/12') == ('172.16.0.0', '255.240.0.0', 12)
    assert gp_core.cidr_to_vpnc_tuple('192.168.1.5/32') == ('192.168.1.5', '255.255.255.255', 32)

    prof = gp_core.normalize_profile({
        'name': 'Work',
        'server': 'https://vpn.example.com/',
        'username': 'asier',
        'splitTunnel': True,
        'splitSubnets': '10.0.0.0/8, 172.16.0.0/12',
        'splitDomains': 'corp.local, example.internal',
    })
    assert prof['server'] == 'vpn.example.com'
    assert prof['authMode'] == 'saml_auto'
    assert prof['keepExistingConnections'] is True
    assert prof['splitSubnets'] == ['10.0.0.0/8', '172.16.0.0/12']
    assert prof['splitDomains'] == ['corp.local', 'example.internal']
    print('PASS: CIDR parsing & profile normalization')


def test_prompt_classifier_and_log_sanitizer():
    assert gp_core.classify_prompt('Portal Username: ') == 'username'
    assert gp_core.classify_prompt('Password: ') == 'password'
    assert gp_core.classify_prompt('Enter your OTP passcode: ') == 'otp'
    assert gp_core.classify_prompt('Challenge (Google Authenticator): ') == 'otp'
    assert gp_core.classify_prompt('Verification code: ') == 'otp'
    assert gp_core.classify_prompt('Connected to gateway 1.2.3.4') is None

    masked = gp_core._sanitize_log('Password: SuperSecret123\nCode: 482910\n', ['SuperSecret123', '482910'])
    assert 'SuperSecret123' not in masked
    assert '482910' not in masked
    print('PASS: PTY prompt classification & secret log masking')


def test_totp_vectors_and_command_builder():
    # Official RFC 6238 SHA1 test vector at t=59
    code, rem = gp_core.generate_totp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', period=30, digits=8, algorithm='SHA1', now_sec=59)
    assert code == '94287082', code
    assert rem == 1, rem

    prof = gp_core.normalize_profile({
        'name': 'Work',
        'server': 'vpn.example.com',
        'username': 'asier',
        'authMode': 'cli',
        'autoGateway': True,
        'cookieCache': True,
        'hip': True,
        'noDtls': True,
        'osType': 'Windows',
    })
    cmd = gp_core.build_gpclient_connect_cmd(prof, Path('/tmp/mock-script.sh'))
    assert 'connect' in cmd and 'vpn.example.com' in cmd
    assert '--background' in cmd and '--auto-gateway' in cmd
    assert '--hip' in cmd and '--no-dtls' in cmd
    assert '--script' in cmd and '/tmp/mock-script.sh' in cmd

    cmd_stdin = gp_core.build_gpclient_connect_cmd(prof, Path('/tmp/mock-script.sh'), cookie_on_stdin=True)
    assert '--cookie-on-stdin' in cmd_stdin
    assert '--browser' not in cmd_stdin
    assert '-u' not in cmd_stdin
    assert '--cookie-cache' not in cmd_stdin
    print('PASS: TOTP RFC vector & gpclient CLI builder')


def test_saml_auto_form_parsing_and_extraction():
    # Realistic adAS SSO HTML form (username + password + OTP on one form)
    adas_html = """
    <html><body>
      <form action="https://sso.example.edu/SAML2/SSOService.php?SAMLRequest=abc" method="post" id="formulario1">
        <input type="hidden" name="adAS_mode" value="authn" />
        <input type="hidden" name="adAS_request_id" value="req-123" />
        <input type="text" name="adAS_username" id="edit-name" autocomplete="username" />
        <input type="password" name="adAS_password" id="edit-pass" autocomplete="current-password" />
        <input type="text" name="adAS_otp_code" id="edit-otp" autocomplete="one-time-code" />
        <input type="checkbox" name="adAS_otp_trusted_device" value="trusted_device" />
        <input type="submit" value="Iniciar sesión" name="adAS_submit" />
      </form>
      <form action="https://sso.example.edu/SAML2/SSOService.php?SAMLRequest=abc" method="post" id="AuthNForm">
        <input type="hidden" name="adAS_i18n_theme" value="es" />
        <input type="submit" value="Aceptar" name="adAS_submit" />
      </form>
    </body></html>
    """
    forms = gp_core.parse_html_forms(adas_html)
    assert len(forms) == 2
    sub = gp_core.pick_and_build_saml_form_submission(
        forms=forms,
        current_url='https://sso.example.edu/SAML2/SSOService.php',
        username='alice@example.edu',
        password='mock-password-123',
        otp_provider=lambda: '654321',
    )
    assert sub is not None
    assert sub['kind'] == 'login'
    assert sub['used_pass'] is True and sub['used_otp'] is True
    fmap = dict(sub['fields'])
    assert fmap['adAS_mode'] == 'authn'
    assert fmap['adAS_request_id'] == 'req-123'
    assert fmap['adAS_username'] == 'alice@example.edu'
    assert fmap['adAS_password'] == 'mock-password-123'
    assert fmap['adAS_otp_code'] == '654321'
    assert fmap['adAS_submit'] == 'Iniciar sesión'

    # Second submit on same login form must raise SamlAuthRejectedError (no infinite loop)
    try:
        gp_core.pick_and_build_saml_form_submission(
            forms=forms,
            current_url='https://sso.example.edu/SAML2/SSOService.php',
            username='alice@example.edu',
            password='mock-password-123',
            otp_provider=lambda: '654321',
            submitted_pass=True,
        )
        raise AssertionError('Expected SamlAuthRejectedError')
    except gp_core.SamlAuthRejectedError:
        pass

    # SAMLResponse auto-POST form to GlobalProtect ACS (even when page includes i18n error strings in <script>)
    saml_post_html = """
    <html><head><script>var textos = {"login_ko_label": "Los datos introducidos no son correctos"};</script></head>
    <body><form method="post" action="https://vpn.example.edu/SAML20/SP/ACS">
      <input type="hidden" name="SAMLResponse" value="PHNhbWw+b2s8L3NhbWw+" />
      <input type="hidden" name="RelayState" value="relay-1" />
      <input type="submit" value="Continue" />
    </form></body></html>
    """
    sub2 = gp_core.pick_and_build_saml_form_submission(
        forms=gp_core.parse_html_forms(saml_post_html),
        current_url='https://sso.example.edu/SAML2/SSOService.php',
        username='alice@example.edu',
        password='mock-password-123',
        otp_provider=None,
    )
    assert sub2 is not None and sub2['kind'] == 'saml_post'
    assert sub2['action'] == 'https://vpn.example.edu/SAML20/SP/ACS'
    assert dict(sub2['fields'])['SAMLResponse'] == 'PHNhbWw+b2s8L3NhbWw+'

    # ACS response XML comment extraction
    acs_html = (
        '<html><body><!-- <saml-auth-status>1</saml-auth-status>'
        '<saml-username>alice@example.edu</saml-username>'
        '<prelogin-cookie>cookie-value-123456</prelogin-cookie>'
        '<portal-userauthcookie>empty</portal-userauthcookie> --></body></html>'
    )
    auth = gp_core.extract_gp_saml_auth(acs_html, {}, host_id='host-xyz')
    assert auth == {
        'success': {
            'username': 'alice@example.edu',
            'preloginCookie': 'cookie-value-123456',
            'portalUserauthcookie': 'empty',
            'hostId': 'host-xyz',
        }
    }, auth

    # ACS response via HTTP headers
    auth_hdr = gp_core.extract_gp_saml_auth('', {
        'Saml-Auth-Status': '1',
        'Saml-Username': 'alice@example.edu',
        'Prelogin-Cookie': 'hdr-cookie-999999',
    })
    assert auth_hdr['success']['preloginCookie'] == 'hdr-cookie-999999'

    # globalprotectcallback: base64 XML extraction
    cb_b64 = base64.b64encode(acs_html.encode('utf-8')).decode('ascii')
    auth_cb = gp_core.parse_gp_callback_uri(f'globalprotectcallback:{cb_b64}', host_id='h1')
    assert auth_cb['success']['username'] == 'alice@example.edu'
    assert auth_cb['success']['preloginCookie'] == 'cookie-value-123456'

    # CAPTCHA detection triggers safe fallback (never attempts bypass)
    assert gp_core.CAPTCHA_RE.search('<div class="g-recaptcha" data-sitekey="x"></div>') is not None
    assert gp_core.CAPTCHA_RE.search(adas_html) is None
    print('PASS: Auto-SAML form parsing, ACS cookie extraction, and CAPTCHA fallback guard')


def test_vpnc_wrapper_split_tunnel():
    """Execute shared/gp-vpnc-wrapper.sh with a mock system vpnc-script to verify split-tunnel env vars."""
    wrapper = REPO_DIR / 'shared' / 'gp-vpnc-wrapper.sh'
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        env_file = tmp_path / 'vpnc.env'
        env_file.write_text(
            'GP_VPN_SPLIT_MODE=1\n'
            'GP_VPN_KEEP_EXISTING=1\n'
            'GP_VPN_CLEAN_DNS=1\n'
            'GP_VPN_SPLIT_SUBNETS=10.0.0.0/8,172.16.0.0/12,192.168.50.7/32\n'
            'GP_VPN_SPLIT_DOMAINS=corp.local company.com\n',
            encoding='utf-8',
        )
        out_json = tmp_path / 'captured.json'
        mock_vpnc = tmp_path / 'mock-vpnc-script'
        mock_vpnc.write_text(
            '#!/usr/bin/env python3\n'
            'import json, os, sys\n'
            f'open({str(out_json)!r}, "w").write(json.dumps(dict(os.environ)))\n',
            encoding='utf-8',
        )
        mock_vpnc.chmod(mock_vpnc.stat().st_mode | stat.S_IEXEC)

        patched = tmp_path / 'wrapper_test.sh'
        src = wrapper.read_text(encoding='utf-8')
        src = src.replace(
            'REAL_SCRIPT="$(find_system_vpnc_script || true)"',
            f'REAL_SCRIPT="{mock_vpnc}"',
        )
        patched.write_text(src, encoding='utf-8')
        patched.chmod(0o755)

        run_env = dict(os.environ)
        run_env.update({
            'GP_VPN_ENV_FILE': str(env_file),
            'reason': 'connect',
            'TUNDEV': 'tun0',
            'INTERNAL_IP4_ADDRESS': '10.99.0.5',
            'INTERNAL_IP4_DNS': '10.99.0.1',
            'CISCO_SPLIT_DNS': 'ignored.example.com',
            'CISCO_SPLIT_INC': '1',
            'CISCO_SPLIT_INC_0_ADDR': '0.0.0.0',
            'CISCO_SPLIT_INC_0_MASK': '0.0.0.0',
            'CISCO_SPLIT_INC_0_MASKLEN': '0',
        })
        subprocess.run([str(patched)], env=run_env, check=True)
        captured = json.loads(out_json.read_text(encoding='utf-8'))

        assert captured['CISCO_SPLIT_INC'] == '3', captured.get('CISCO_SPLIT_INC')
        assert captured['CISCO_SPLIT_INC_0_ADDR'] == '10.0.0.0'
        assert captured['CISCO_SPLIT_INC_0_MASK'] == '255.0.0.0'
        assert captured['CISCO_SPLIT_INC_0_MASKLEN'] == '8'
        assert captured['CISCO_SPLIT_INC_1_ADDR'] == '172.16.0.0'
        assert captured['CISCO_SPLIT_INC_1_MASK'] == '255.240.0.0'
        assert captured['CISCO_SPLIT_INC_1_MASKLEN'] == '12'
        assert captured['CISCO_SPLIT_INC_2_ADDR'] == '192.168.50.7'
        assert captured['CISCO_SPLIT_INC_2_MASK'] == '255.255.255.255'
        assert captured['CISCO_SPLIT_INC_2_MASKLEN'] == '32'
        assert captured['CISCO_DEF_DOMAIN'] == 'corp.local company.com'
        assert 'CISCO_SPLIT_DNS' not in captured
    print('PASS: gp-vpnc-wrapper.sh split-tunnel CIDR & domain overrides')


def test_packaging_syntax_and_cli():
    gmeta = json.loads((REPO_DIR / 'gnome/metadata.json').read_text(encoding='utf-8'))
    assert gmeta['uuid'] == 'gp-vpn@asier'
    kmeta = json.loads((REPO_DIR / 'kde/plasmoid/metadata.json').read_text(encoding='utf-8'))
    assert kmeta['KPackageStructure'] == 'Plasma/Applet'
    assert kmeta['X-Plasma-API-Minimum-Version'] == '6.0'
    assert kmeta['KPlugin']['Id'] == 'org.asier.gpvpn'

    ET.parse(REPO_DIR / 'gnome/schemas/org.gnome.shell.extensions.gp-vpn.gschema.xml')
    ET.parse(REPO_DIR / 'kde/plasmoid/contents/config/main.xml')

    for pyf in [
        REPO_DIR / 'shared/gp_core.py',
        REPO_DIR / 'shared/gp_cli.py',
        REPO_DIR / 'gnome/helper/gp_helper_gtk.py',
        REPO_DIR / 'kde/helper/gp_helper_qt.py',
    ]:
        py_compile.compile(str(pyf), doraise=True)

    for shf in [
        REPO_DIR / 'install.sh',
        REPO_DIR / 'gnome/install.sh',
        REPO_DIR / 'kde/install.sh',
        REPO_DIR / 'shared/gp-vpnc-wrapper.sh',
    ]:
        subprocess.run(['bash', '-n', str(shf)], check=True)

    if shutil.which('gjs'):
        for jsf in [
            REPO_DIR / 'gnome/extension.js',
            REPO_DIR / 'gnome/prefs.js',
            REPO_DIR / 'gnome/ui/vpnView.js',
        ]:
            res = subprocess.run(['gjs', '-m', str(jsf)], capture_output=True, text=True)
            out = (res.stdout or '') + (res.stderr or '')
            assert 'SyntaxError' not in out, f'SyntaxError in {jsf}:\n{out}'

    res = subprocess.run(
        [sys.executable, str(REPO_DIR / 'shared/gp_cli.py'), 'status'],
        capture_output=True,
        text=True,
        check=True,
    )
    st = json.loads(res.stdout)
    assert st['ok'] is True
    print(
        f"PASS: Packaging, syntax, and live CLI status (gpclient={st['gpclientPath'] or 'not installed'}, "
        f"google-auth accounts detected={len(st['googleAuthAccounts'])})"
    )


if __name__ == '__main__':
    test_cidr_and_profile_normalization()
    test_prompt_classifier_and_log_sanitizer()
    test_totp_vectors_and_command_builder()
    test_saml_auto_form_parsing_and_extraction()
    test_vpnc_wrapper_split_tunnel()
    test_packaging_syntax_and_cli()
    print('ALL GP-VPN TESTS PASSED!')
