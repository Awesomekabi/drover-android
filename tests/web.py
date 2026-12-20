import http.server, hashlib, os, sys
BIG=os.urandom(8*1024*1024)
class H(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*a): pass
    def do_GET(self):
        self.send_response(200); self.send_header('Content-Length',str(len(BIG))); self.send_header('X-Sha',hashlib.sha256(BIG).hexdigest()); self.end_headers(); self.wfile.write(BIG)
    def do_POST(self):
        n=int(self.headers['Content-Length']); d=self.rfile.read(n); h=hashlib.sha256(d).hexdigest().encode()
        self.send_response(200); self.send_header('Content-Length',str(len(h))); self.end_headers(); self.wfile.write(h)
http.server.ThreadingHTTPServer(('127.0.0.1',8088),H).serve_forever()
