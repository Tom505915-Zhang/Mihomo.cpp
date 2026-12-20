import os, pathlib, socket, subprocess, sys, tempfile, time, base64
a,b = sys.argv[1:]
exe = os.path.abspath('../ripple-quic')
uid = '01000000-0000-0000-0000-000000000000'
with tempfile.TemporaryDirectory() as d:
    d = pathlib.Path(d)
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        port = s.getsockname()[1]
    (d/'nodes').write_bytes(base64.b64encode(f'''hy2://abc%3A123@{a}/?sni=localhost&fastopen=1&insecure=1#HY
tuic://{uid}:abc%3A123@{b}?sni=localhost&congestion_control=bbr&alpn=h3&allow_insecure=true#TUIC
hysteria2://abc%3A123@{a}?sni=wrong.test&insecure=true#BadCert
tuic://{uid}:abc%3A123@{b}?allow_insecure=1&sni=wrong.test#BadTUIC
hy2://PRIVATE_TEST_PASS@{a}?sni=localhost#BadAuth
vless://{uid}@{a}?security=reality#Reality
'''.encode()))
    path = d/'config.yaml'
    path.write_text(f'mixed-port: {port}\nmode: global\nglobal: HY\nsubscription-file: nodes\n')
    listing = subprocess.check_output([exe,path,'--list'])
    assert listing.splitlines()==[b'hysteria2\tBadAuth',b'hysteria2\tBadCert',b'tuic\tBadTUIC',b'hysteria2\tHY',b'tuic\tTUIC'],listing
    for name in ['HY','TUIC','BadAuth','BadCert','BadTUIC']:
        p = subprocess.Popen([exe,path,'--use',name],stderr=subprocess.PIPE,env=dict(os.environ,RIPPLE_QUIC_DEBUG="1"))
        try:
            for _ in range(100):
                assert p.poll() is None
                try:
                    link = socket.create_connection(('127.0.0.1',port),15)
                    break
                except OSError: time.sleep(.02)
            with link:
                link.sendall(b'CONNECT echo.test:443 HTTP/1.1\r\n\r\n')
                f=link.makefile('rb')
                status=f.readline()
                assert (b'502' if name.startswith('Bad') else b'200') in status,status
                while f.readline() not in (b'',b'\r\n'):pass
                if not name.startswith('Bad'):
                    data=os.urandom(262144)
                    link.sendall(data)
                    assert f.read(len(data))==data
                f.close()
                print('PASS',name)
        finally:
            p.terminate()
            log = p.communicate(timeout=10)[1]
            print(log.decode())
            assert b'PRIVATE_TEST_PASS' not in log and b'abc:123' not in log
            if name in ('HY','BadAuth'):
                assert b'DNS=ip-literal UDP=socket-connected QUIC=complete TLS=verified' in log,log
                assert (b'HTTP3-auth=accepted(233)' if name=='HY' else b'HTTP3-auth=rejected(') in log,log
            if name=='BadCert':
                assert b'TLS=hostname-mismatch HTTP3-auth=not-observed' in log,log
            if name in ('BadCert','BadTUIC'):
                assert b'certificate hostname mismatch' in log, log
