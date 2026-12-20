exec(open('tests.py').read().split('cfg=f')[0])
import ssl,base64
with tempfile.TemporaryDirectory() as d:
 d=pathlib.Path(d)
 def run(args,ok=True):
  t=subprocess.run([exe,str(d/'c.yaml')]+args,capture_output=True)
  assert (t.returncode==0)==ok,(t.stdout,t.stderr)
  return t.stdout.strip()
 def config(text): (d/'c.yaml').write_text(text)
 for cfg in ['mode: typo','mode: direct\nunknown: true','rules:\n  - MATCH,missing','mode: direct\nproxies:\n  - {name: a, type: vmess, server: localhost, port: 80}','mode: direct\nallow-lan: true','mode: direct\nexternal-controller: 127.0.0.1:9999']:
  config(cfg);run(['--check'],False)
 cfg=f'''mixed-port: {b}
subscription-file: nodes.txt
mode: rule
proxy-groups:
  - {{name: P, type: fallback, proxies: [dead, local]}}
rules:
  - DOMAIN-SUFFIX,example.test,REJECT
  - IP-CIDR6,::1/128,DIRECT
  - MATCH,P
'''
 config(cfg)
 nodefile=d/'nodes.txt'
 nodes=f'http://127.0.0.1:{port()}#dead\nsocks5://127.0.0.1:{a}#local'.encode()
 for data in (nodes,base64.b64encode(nodes)):
  nodefile.write_bytes(data);run(['--check'])
  assert run(['--route','abc.example.test:80'])==b'REJECT'
  assert run(['--route','badexample.test:80'])==b'P'
  assert run(['--route','[::1]:80'])==b'DIRECT'
 subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-days','1','-keyout',d/'key','-out',d/'cert'],check=True,stderr=subprocess.DEVNULL)
 ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(d/'cert',d/'key')
 def https(s):
  with ctx.wrap_socket(s,server_side=True) as tls:
   assert tls.recv(1024).startswith(b'GET /')
   tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPASS')
 hp=server(https)
 with launch(a,'mode: direct\n'),launch(b,cfg.replace('nodes.txt',str(nodefile)).split('\n',1)[1]):
  for scheme in ['http','socks5h']:
   out=subprocess.check_output(['curl','-fsS','--noproxy','','--max-time','6','--proxy',f'{scheme}://127.0.0.1:{b}','--cacert',d/'cert',f'https://localhost:{hp}/'])
   assert out==b'PASS'
 print('PASS configuration, URI/base64, fallback, curl HTTPS over HTTP CONNECT and SOCKS5h')
cfg=f'''external-controller: 127.0.0.1:{ap}
secret: test-token-1234
mode: global
global: Auto
proxies:
  - {{name: offline, type: socks5, server: 127.0.0.1, port: {port()}}}
  - {{name: local, type: http, server: 127.0.0.1, port: {a}}}
proxy-groups:
  - name: Auto
    type: url-test
    url: http://127.0.0.1:{wp}/hello?test
    proxies: [offline, local]
    interval: 30
'''
with launch(a,'mode: direct\n'),launch(b,cfg):
 for _ in range(40):
  if api('GET','/proxies')['Auto']['now']=='local':break
  time.sleep(.1)
 assert api('GET','/proxies')['Auto']['now']=='local'
 transfer(32768)
 print('PASS url-test')
