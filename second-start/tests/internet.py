"""The pretended internet: pub.example and pub2.example with the files, l1.example and l2.example as
link services that never change or delete a link. Both know the way from the public number to the
first file.   internet.py FOLDER CERTS [ADDRESS PORT]
In the folder: a, b and c, or pub2/b when one place has another one. l1.json, l2.json (the links),
l1.down (l1 does not answer), l1.endless (it never stops sending), l1.silent (it takes the call and
says nothing), house.conf (the Wi-Fi of the house, given out on port 4431).
When there is a file "stranger", every host gives it for every address."""
import contextlib
import http.server
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.parse

FOLDER, CERTS = sys.argv[1:3]
LOCK = threading.Lock()


class Internet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_HEAD(self):
        self.do_GET()

    def say(self, code, body=b"", to=None):
        self.send_response(code)
        if to:
            self.send_header("Location", to)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(".")[0]
        url = urllib.parse.urlparse(self.path)
        name = url.path[1:]
        if os.path.exists(f"{FOLDER}/stranger"):
            return self.say(200, open(f"{FOLDER}/stranger", "rb").read())
        if os.path.exists(f"{FOLDER}/{host}.down"):
            self.close_connection = True
            return None
        if os.path.exists(f"{FOLDER}/{host}.silent"):
            return time.sleep(200)
        if os.path.exists(f"{FOLDER}/{host}.endless"):
            self.send_response(200)
            self.end_headers()
            with contextlib.suppress(OSError):
                while True:
                    self.wfile.write(bytes(65536))
            return None
        for file in f"{FOLDER}/{host}/{name}", f"{FOLDER}/{name}":
            if name in ("a", "b", "c") and os.path.exists(file):
                return self.say(200, open(file, "rb").read())
        if host in ("pub", "pub2"):
            return self.say(404)
        if re.fullmatch(r"1\d{19}", name):
            return self.say(301, to=f"https://pub{host[1:].strip('1')}.example/a")
        with LOCK:
            file = f"{FOLDER}/{host}.json"
            links = json.load(open(file)) if os.path.exists(file) else {}
            if name == "create.php":
                asked = dict(urllib.parse.parse_qsl(url.query))
                new = asked["shorturl"]
                if new in links or not 5 <= len(new) <= 30:
                    return self.say(406, b"Error: taken or not allowed")
                links[new] = asked["url"]
                json.dump(links, open(file, "w"))
                return self.say(200, f"https://{host}.example/{new}".encode())
        return self.say(301, to=links[name]) if name in links else self.say(404)


class House(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(open(FOLDER + "/house.conf", "rb").read())


address, port = (sys.argv[3], int(sys.argv[4])) if len(sys.argv) > 3 else ("127.0.0.1", 4432)
server = http.server.ThreadingHTTPServer((address, port), Internet)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(CERTS + "/cert.pem", CERTS + "/key.pem")
server.socket = tls.wrap_socket(server.socket, server_side=True)
threading.Thread(target=server.serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("127.0.0.1", 4431), House).serve_forever()
