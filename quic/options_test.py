"""Offline import checks. Run from the repository root after build-quic.sh."""
import base64
import pathlib
import subprocess
import tempfile

uid = '01000000-0000-0000-0000-000000000000'
with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    config = root / 'config.yaml'
    config.write_text('mode: global\nglobal: safe\nsubscription-file: nodes\n')

    def run(data):
        (root / 'nodes').write_bytes(data)
        result = subprocess.run(['./ripple-quic', config, '--list'], capture_output=True, text=True)
        for secret in ['SECRET', uid, 'node.test', '://']:
            assert secret not in result.stderr, result.stderr
        return result

    link = f'tuic://{uid}:SECRET@node.test:443'
    hy = 'hy2://SECRET@node.test:443'
    result = run(base64.b64encode(f"""{hy}?insecure=0#safe
{link}?allowInsecure=false#safe2
{hy}?insecure=1&insecure=0&obfs=bad#SECRET
{link}?allow_insecure=1&congestion_control=bad&udp_relay_mode=bad&alpn=h2#SECRET
{link}?allowInsecure=true&foo%0ASECRET=value#SECRET
{link}?sni=x&sni=y#SECRET
tuic://SECRET:SECRET@node.test:443#SECRET
""".encode()))
    assert result.returncode == 0 and result.stdout.splitlines() == ['hysteria2\tsafe', 'tuic\tsafe2'], result
    for reason in ['Hysteria2 (insecure', 'obfs requires', 'obfs-password missing',
                   'allow_insecure unsupported', 'congestion_control', 'udp_relay_mode',
                   'alpn requires', 'allowInsecure must', 'sni duplicate', 'uuid missing',
                   'Skipped 5']:
        assert reason in result.stderr, result.stderr
    print(result.stderr)
    result = run(b"""proxies:
  - {name: SECRET, type: hy2, server: node.test, port: 443, password: SECRET, skip-cert-verify: true}
  - {name: SECRET, type: tuic, server: node.test, port: 443, password: SECRET, token: SECRET}
""")
    assert result.returncode and 'Hysteria2 (skip-cert-verify must be false)' in result.stderr, result
    assert 'TUIC (token unsupported, uuid missing or invalid)' in result.stderr, result
    print('QUIC subscription checks passed')
