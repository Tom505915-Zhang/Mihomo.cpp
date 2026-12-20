exec(open('tests.py').read().split('ep=server')[0])
l=listener();ep=l.getsockname()[1]
up=[];down=[]
def accept():
 while len(up)<1000:up.append(l.accept()[0])
threading.Thread(target=accept,daemon=True).start()
with tempfile.TemporaryDirectory() as d:
 f=pathlib.Path(d)/'stress.yaml';p=port();f.write_text(f'mode: direct\nmixed-port: {p}\n')
 proc=subprocess.Popen([exe,str(f)])
 def rss():
  return next(x for x in open('/proc/%s/status'%proc.pid) if 'VmRSS' in x).strip()
 try:
  time.sleep(.3);print('idle',rss());start=time.monotonic()
  for i in range(1000):
   s=socket.create_connection(addr(p),10);s.sendall(f'CONNECT 127.0.0.1:{ep} HTTP/1.1\r\n\r\n'.encode());assert b'200' in s.recv(512);down.append(s)
  for i,s in enumerate(down):s.sendall(i.to_bytes(2,'big'))
  for i,s in enumerate(up):s.settimeout(10);s.sendall(read(s,2))
  for i,s in enumerate(down):assert read(s,2)==i.to_bytes(2,'big')
  print('PASS 1000 simultaneous TCP round trips',rss(),round(time.monotonic()-start,2),'s')
  data=os.urandom(1024*1024)
  start=time.monotonic()
  def write():
   for _ in range(64):down[0].sendall(data)
  t=threading.Thread(target=write);t.start()
  for _ in range(64):assert read(up[0],len(data))==data
  t.join();print('64 MiB with 999 idle connections:',round(64*8*1024*1024/1e6/(time.monotonic()-start),2),'Mbps')
 finally:
  for s in up+down:s.close()
  proc.terminate();proc.wait(timeout=10)
