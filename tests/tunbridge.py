import os, fcntl, struct, socket, select, sys, time
from pyroute2 import IPRoute
TUNSETIFF=0x400454ca; IFF_TUN=1; IFF_NO_PI=0x1000
fd=os.open('/dev/net/tun', os.O_RDWR)
fcntl.ioctl(fd, TUNSETIFF, struct.pack('16sH', b'drv0', IFF_TUN|IFF_NO_PI))
ip=IPRoute(); idx=ip.link_lookup(ifname='drv0')[0]
ip.addr('add', index=idx, address='10.99.0.1', prefixlen=24); ip.link('set', index=idx, state='up', mtu=1500)
s=socket.create_connection(('127.0.0.1',9999)); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY,1)
buf=b''
print('BRIDGE UP', flush=True)
while True:
    r,_,_=select.select([fd,s],[],[])
    if fd in r:
        p=os.read(fd,65535); s.sendall(struct.pack('>H',len(p))+p)
    if s in r:
        d=s.recv(262144)
        if not d: break
        buf+=d
        while len(buf)>=2:
            n=struct.unpack('>H',buf[:2])[0]
            if len(buf)<2+n: break
            os.write(fd,buf[2:2+n]); buf=buf[2+n:]
