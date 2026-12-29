"""The pretended internet, never the real one. nails.run gives out only the first file, under the public
words. start.nails.run and raw.githubusercontent.com have it too, and the program and the tools beside
it. l1.example and l2.example are link services that never change or delete a link.
  internet.py FOLDER CERTS [ADDRESS PORT]
In the folder: a, b and c, or raw/b when one place has another one. other.example has only what lies
in other. name (the public words), l1.json, l2.json (the links), l1.down (l1 does not answer),
l1.endless (it never stops sending), l1.silent (it takes the call and says nothing), start.slow (one
byte a second), start.moved (the address of the place that it sends everybody to), house.conf (the
Wi-Fi of the house, given out on port 4431).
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
# what stands before every name at raw.githubusercontent.com, out of the first file
SEEN = re.search(r"githubusercontent\.com/(\S+)/b; do", open(f"{FOLDER}/a").read())
GITHUB = f"{SEEN[1]}/" if SEEN else "none/"  # shells.py has a small first file of its own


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
        if host == "raw":
            if not name.startswith(GITHUB):
                return self.say(404)
            name = name.removeprefix(GITHUB)
        if os.path.exists(f"{FOLDER}/{host}.moved"):
            return self.say(302, to=open(f"{FOLDER}/{host}.moved").read() + "/" + name)
        if os.path.exists(f"{FOLDER}/name") and name == open(f"{FOLDER}/name").read():
            name = "a"
        elif host == "nails":
            return self.say(404)
        for file in f"{FOLDER}/{host}/{name}", f"{FOLDER}/{name}":
            if (
                re.fullmatch("[abc][0-9]?", name)
                and os.path.exists(file)
                and (host != "other" or "other/" in file)
            ):
                text = open(file, "rb").read()
                if not os.path.exists(f"{FOLDER}/{host}.slow"):
                    return self.say(200, text)
                self.send_response(200)
                self.end_headers()
                with contextlib.suppress(OSError):
                    for i in range(len(text)):
                        self.wfile.write(text[i : i + 1])
                        time.sleep(1)
                return None
        if host not in ("l1", "l2"):
            return self.say(404)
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
