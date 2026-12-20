exec(open('tests.py').read().split('cfg=f')[0])
import base64,hashlib
def ws(s):
 with s:
  h=b''
  while not h.endswith(b'\r\n\r\n'):h+=read(s,1)
  assert h.startswith(b'GET /demo HTTP/1.1\r\nHost: local.test\r\n')
  k=h.split(b'Sec-WebSocket-Key: ')[1].split(b'\r\n')[0]
  k=base64.b64encode(hashlib.sha1(k+b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())
  s.sendall(b'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: '+k+b'\r\n\r\n')
  def frame():
   h,n=read(s,2);assert h==130 and n&128;n&=127
   if n==126:n=int.from_bytes(read(s,2),'big')
   mask=read(s,4);return bytes(c^mask[i%4] for i,c in enumerate(read(s,n)))
  assert frame()==bytes(18)+b'\1'+ep.to_bytes(2,'big')+b'\1'+socket.inet_aton('127.0.0.1')
  s.sendall(b'\x02\x01\x00\x80\x01\x00')
  while s.recv(1,socket.MSG_PEEK):
   t=frame();s.sendall(b'\x82\x7e'+len(t).to_bytes(2,'big')+t)
with launch(b,f'''mode: global
global: test
proxies:
  - name: test
    type: vless
    server: 127.0.0.1
    port: {server(ws)}
    uuid: 00000000-0000-0000-0000-000000000000
    network: ws
    ws-opts:
      path: /demo
      headers:
        Host: local.test
'''):transfer(256000)
print('PASS VLESS over WS')
