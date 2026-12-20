exec(open('tests.py').read().split('cfg=f')[0])
feed=f'''mixed-port: 1
tun: true
secret: should-never-print
proxies:
  - {{name: unsupported, type: vmess, server: dummy.example, port: 80}}
  - name: 本地
    type: socks5
    server: 127.0.0.1
    port: {a}
    udp: true
  - {{name: invalid, type: http, server: localhost, port: 80, typo: true}}
rules:
  - MATCH,DIRECT
'''.encode()
def handler(s):
 with s:
  h=s.recv(4096)
  assert b'GET /feed?token=private ' in h
  data=feed
  s.sendall(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'+b''.join(b'%x\r\n'%len(x)+x+b'\r\n' for x in (data[:2],data[2:]))+b'0\r\n\r\n')
os.environ['RIPPLE_URL']=f'http://127.0.0.1:{server(handler)}/feed?token=private'
out=subprocess.run([exe,'remote.yaml','--list'],capture_output=True)
assert out.stdout=='socks5\t本地\n'.encode() and b'Skipped 2' in out.stderr and b'private' not in out.stderr,out
cfg=pathlib.Path('remote.yaml').read_text().split('\n',1)[1]+f'external-controller: 127.0.0.1:{ap}\nsecret: test-token-1234\n'
with launch(a,'mode: direct\n'),launch(b,cfg):
 transfer(4096)
 feed=b'bad data!'
 api('POST','/reload',400)
 transfer(4096)
 feed=f'http://127.0.0.1:{a}#changed'.encode()
 api('POST','/reload')
 assert api('GET','/proxies')['Proxy']['now']=='changed'
 transfer(4096)
print('PASS remote feed isolation, list, rollback and reload')
