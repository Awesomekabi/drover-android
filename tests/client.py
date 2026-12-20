import http.client, hashlib, os, time, threading
ok=True
def get(i):
    global ok
    c=http.client.HTTPConnection('10.99.0.2',80,timeout=30); t=time.time()
    c.request('GET','/big'); r=c.getresponse(); d=r.read()
    good = hashlib.sha256(d).hexdigest()==r.getheader('X-Sha')
    print(f'GET #{i}: {len(d)} bytes in {time.time()-t:.2f}s sha_ok={good}', flush=True); ok = ok and good
def post(i):
    global ok
    body=os.urandom(4*1024*1024)
    c=http.client.HTTPConnection('10.99.0.2',80,timeout=30); t=time.time()
    c.request('POST','/up',body=body); r=c.getresponse(); d=r.read().decode()
    good = d==hashlib.sha256(body).hexdigest()
    print(f'POST #{i}: 4MB in {time.time()-t:.2f}s sha_ok={good}', flush=True); ok = ok and good
get(0); post(0)
ts=[threading.Thread(target=get,args=(i,)) for i in range(1,5)]+[threading.Thread(target=post,args=(i,)) for i in range(1,4)]
[t.start() for t in ts]; [t.join() for t in ts]
print('KERNEL TCP TEST', 'PASSED' if ok else 'FAILED')
