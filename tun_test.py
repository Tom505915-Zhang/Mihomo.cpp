import os,socket,struct,subprocess,tempfile,time,pathlib
def check(b):
 if len(b)%2:b+=b'\0'
 x=sum(struct.unpack('!%dH'%(len(b)//2),b))
 while x>>16:x=(x&65535)+(x>>16)
 return 65535-x
ip=socket.inet_aton('192.0.2.1')+socket.inet_aton('127.0.0.1')
def pkt(seq,ack,flags,data=b''):
 t=struct.pack('!HHIIBBHHH',43210,port,seq,ack,80,flags,8192,0,0)+data
 t=t[:16]+struct.pack('!H',check(ip+struct.pack('!HH',6,len(t))+t))+t[18:]
 h=struct.pack('!BBHHHBBH',69,0,len(t)+20,0,0,64,6,0)+ip
 return h[:10]+struct.pack('!H',check(h))+ip+t
def get():
 b=x.recv(4096)
 assert check(b[:20])==0 and check(b[12:20]+struct.pack('!HH',6,len(b)-20)+b[20:])==0
 return struct.unpack('!II',b[24:32])+(b[33],b[40:])
x,y=socket.socketpair(type=socket.SOCK_DGRAM);x.settimeout(4)
with socket.socket() as s,tempfile.TemporaryDirectory() as d:
 s.bind(('127.0.0.1',0));s.listen();s.settimeout(4);port=s.getsockname()[1]
 with socket.socket() as p:p.bind(('127.0.0.1',0));mixed=p.getsockname()[1]
 f=pathlib.Path(d)/'tun.yaml';f.write_text(f'mode: direct\ntun: true\nmixed-port: {mixed}\n')
 proc=subprocess.Popen(['./tun-test',str(f)],pass_fds=[y.fileno()],env=dict(os.environ,RIPPLE_TEST_FD=str(y.fileno())))
 try:
  x.send(pkt(100,0,2));conn,_=s.accept();conn.settimeout(3);syn=get()
  assert syn[1:]==(101,18,b'') and get()==syn
  n=syn[0]+1;x.send(pkt(101,n,16));x.send(pkt(101,n,24,b'abc'))
  assert get()==(n,104,16,b'') and conn.recv(3)==b'abc'
  conn.sendall(b'xyz');assert get()==(n,104,24,b'xyz')
  x.send(pkt(104,n+3,17));assert get()==(n+3,105,16,b'')
  assert conn.recv(1)==b'';conn.close();assert get()==(n+3,105,17,b'')
  x.send(pkt(105,n+4,16));print('PASS IPv4 TCP handshake, retransmit, duplex, FIN, checksums')
 finally:proc.terminate();proc.wait(timeout=4)
