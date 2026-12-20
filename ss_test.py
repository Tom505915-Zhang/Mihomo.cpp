exec(open('tests.py').read().split('cfg=f')[0])
import hashlib, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
class Cipher:
 def __init__(self,salt):
  m=t=b''
  while len(m)<len(salt):
   t=hashlib.md5(t+b'example-password').digest();m+=t
  k=hmac.digest(salt,m,'sha1');t=b'';okm=b''
  for i in [1,2]:
   t=hmac.digest(k,t+b'ss-subkey'+bytes([i]),'sha1');okm+=t
  self.a=AESGCM(okm[:len(salt)]);self.i=0
 def apply(self,enc,data):
  ctr=self.i.to_bytes(12,'little');self.i+=1
  return (self.a.encrypt if enc else self.a.decrypt)(ctr,data,None)
def ss(s):
 with s:
  rx=Cipher(read(s,n));salt=os.urandom(n);tx=Cipher(salt)
  def chunk():
   size=int.from_bytes(rx.apply(False,read(s,18)),'big')
   return rx.apply(False,read(s,size+16))
  assert chunk()==b'\1'+socket.inet_aton('127.0.0.1')+ep.to_bytes(2,'big')
  s.sendall(salt)
  while s.recv(1,socket.MSG_PEEK):
   data=chunk();frame=tx.apply(True,len(data).to_bytes(2,'big'))+tx.apply(True,data)
   s.sendall(frame[:1]);s.sendall(frame[1:])
for n in [16,32]:
 with launch(b,f'''mode: global
global: test
proxies:
  - {{name: test, type: ss, server: 127.0.0.1, port: {server(ss)}, password: example-password, cipher: aes-{n*8}-gcm}}
'''):transfer(256000)
 print('PASS SS',n*8)
