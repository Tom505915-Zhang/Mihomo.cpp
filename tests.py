import socket, threading, subprocess, tempfile, time, sys, http.client, os, pathlib, concurrent.futures, contextlib, json
exe=os.path.abspath(sys.argv[1] if len(sys.argv)>1 else './ripple')
def addr(port):return ('127.0.0.1',port)
def listener():
 s=socket.socket();s.bind(addr(0));s.listen(1024);return s
def port(): 
 with listener() as s:return s.getsockname()[1]
def read(s,n):
 b=b''
 while len(b)<n:
  t=s.recv(n-len(b));assert t;b+=t
 return b
def echo(s):
 with s:
  while b:=s.recv(65536):s.sendall(b)
def server(fn):
 l=listener()
 def loop():
  while True:
   s,_=l.accept();threading.Thread(target=fn,args=(s,),daemon=True).start()
 threading.Thread(target=loop,daemon=True).start()
 return l.getsockname()[1]
def vl(s):
 with s:
  assert read(s,19)==bytes(18)+b'\1'
  assert read(s,3)==ep.to_bytes(2,'big')+b'\1'
  assert read(s,4)==socket.inet_aton('127.0.0.1')
  s.sendall(b'\0');time.sleep(.01);s.sendall(b'\0');echo(s)
def web(s):
 with s:
  b=b''
  while b'\r\n\r\n' not in b:b+=s.recv(4096)
  assert b.startswith(b'GET /hello?test HTTP/1.1\r\n') and b'Proxy-Authorization' not in b
  s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK')
ep=server(echo);wp=server(web);vp=server(vl);ap=port();a=port();b=port()
@contextlib.contextmanager
def launch(p,data):
 with tempfile.TemporaryDirectory() as d:
  f=pathlib.Path(d)/'config.yaml';f.write_text(f'mixed-port: {p}\n'+data)
  proc=subprocess.Popen([exe,str(f)])
  try:
   for i in range(150):
    assert proc.poll() is None
    try:socket.create_connection(addr(p),.2).close();break
    except OSError:time.sleep(.02)
   yield f
  finally:
   proc.terminate();proc.wait(timeout=10)
def connect(p,host='127.0.0.1',ok=True):
 s=socket.create_connection(addr(p),5)
 s.sendall(f'CONNECT {host}:{ep} HTTP/1.1\r\n\r\n'.encode())
 r=b''
 while b'\r\n\r\n' not in r:r+=read(s,1)
 assert r.startswith(b'HTTP/1.1 200' if ok else b'HTTP/1.1 502'),r
 return s
def api(method,url,status=200,auth=True):
 c=http.client.HTTPConnection(*addr(ap),timeout=4)
 c.request(method,url,headers={'Authorization':'Bearer test-token-1234'} if auth else {})
 r=c.getresponse();assert r.status==status,(r.status,url);return json.loads(r.read())
def transfer(n):
 with connect(b) as s:
  data=os.urandom(n);s.sendall(data);s.shutdown(socket.SHUT_WR)
  assert read(s,n)==data and not s.recv(1)
cfg=f'''external-controller: 127.0.0.1:{ap}
secret: test-token-1234
proxies:
  - {{name: socks, type: socks5, server: 127.0.0.1, port: {a}}}
  - {{name: http, type: http, server: 127.0.0.1, port: {a}}}
  - {{name: vl, type: vless, server: 127.0.0.1, port: {vp}, uuid: 00000000-0000-0000-0000-000000000000}}
  - {{name: bad, type: http, server: 127.0.0.1, port: {port()}}}
proxy-groups:
  - name: P
    type: select
    proxies:
      - socks
      - http
      - vl
      - bad
rules:
  - DOMAIN-SUFFIX,blocked.test,REJECT
  - MATCH,P
'''
with launch(a,'mode: direct\n'),launch(b,cfg) as f:
 api('GET','/stats',401,False)
 with connect(b,'a.blocked.test',False):pass
 for node in ['http','vl','socks']:
  api('PUT','/select/P/'+node);assert api('GET','/proxies')['P']['now']==node;transfer(200000)
 with socket.create_connection(addr(b),5) as s:
  s.sendall(b'\5\1\0\5\1\0\3\11localhost'+ep.to_bytes(2,'big')+b'abc');assert read(s,2)==b'\5\0' and read(s,10)[:2]==b'\5\0' and read(s,3)==b'abc'
 with socket.create_connection(addr(b),5) as s:
  s.sendall(f'GET http://127.0.0.1:{wp}/hello?test HTTP/1.1\r\nProxy-Authorization: Basic x\r\n\r\n'.encode());assert b'200 OK' in s.recv(4096)
 with connect(b) as keep:
  api('PUT','/select/P/bad')
  with connect(b,ok=False):pass
  f.write_text('mode: typo\n');api('POST','/reload',400)
  with connect(b,ok=False):pass
  f.write_text(f'mixed-port: {b}\n'+cfg);api('POST','/reload')
  assert api('GET','/proxies')['P']['now']=='bad'
  api('PUT','/select/P/socks')
  keep.sendall(b'live');assert read(keep,4)==b'live'
 with concurrent.futures.ThreadPoolExecutor(24) as pool:list(pool.map(transfer,[4096]*120))
 print('PASS',api('GET','/stats'))
