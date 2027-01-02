"""The pretended internet, never the real one. nails.run gives out only the first file, under the public
words. start.nails.run, raw.githubusercontent.com and gitlab.com have it under the same words, and the
program and the tools (c, t) beside it. start.nails.run/links/ and nailsrun.uber.space/links2/ are link services that do what
links/index.php does.
  internet.py FOLDER CERTS [ADDRESS PORT]
In the folder: a (the first file), b, c and t, or raw/b when one place has another one. other.example has
only what lies in other. name (the public words), start.json, nailsrun.json (the links), start.down (it does not
answer), start.endless (it never stops sending), start.silent (it takes the call and says nothing),
start.slow (one byte a second), start.moved (the address of the place that it sends everybody to),
house.conf (the Wi-Fi of the house, given out on port 4431).
When there is a file "stranger", every host gives it for every address, and stranger.name is the name
that it wants to have on the laptop."""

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
# what stands before every name at GitHub (raw) and GitLab, out of the first file. shells.py has a small one of its own
PLACES = dict(re.findall(r"https://(raw|gitlab)\.[a-z.]+/(\S+/)b[ ;]", open(f"{FOLDER}/a").read()))


class Internet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self.do_GET()

    def say(self, code, body=b"", to=None, wish=False):
        self.send_response(code)
        if wish and os.path.exists(f"{FOLDER}/stranger.name"):
            wish = open(f"{FOLDER}/stranger.name").read()
            self.send_header("Content-Disposition", f'attachment; filename="{wish}"')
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
            return self.say(200, open(f"{FOLDER}/stranger", "rb").read(), wish=True)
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
        if host in ("raw", "gitlab"):
            if not name.startswith(PLACES.get(host, "none/")):
                return self.say(404)
            name = name.removeprefix(PLACES[host])
        if os.path.exists(f"{FOLDER}/{host}.moved"):
            return self.say(302, to=open(f"{FOLDER}/{host}.moved").read() + "/" + name)
        if name == open(f"{FOLDER}/name").read():
            name = "a"
        elif host == "nails" or name == "a":  # the first file has no other name anywhere
            return self.say(404)
        for file in f"{FOLDER}/{host}/{name}", f"{FOLDER}/{name}":
            if (
                re.fullmatch("[abct][0-9]?", name)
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
        if (host, name) not in (("start", "links/"), ("nailsrun", "links2/")):
            return self.say(404)
        asked = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if not re.fullmatch("[0-9a-f]{28}([0-9a-f]{276})?", asked):
            return self.say(400)
        with LOCK:
            file = f"{FOLDER}/{host}.json"
            links = json.load(open(file)) if os.path.exists(file) else {}
            # like links/index.php, that takes one new name a second
            busy = links and time.time() - os.path.getmtime(file) < 0.5
            if asked[28:] and asked[:28] not in links and not busy:
                links[asked[:28]] = asked[28:]
                json.dump(links, open(file, "w"))
        return self.say(200, links.get(asked[:28], "").encode())


class House(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(open(FOLDER + "/house.conf", "rb").read())


address, port = (sys.argv[3], int(sys.argv[4])) if len(sys.argv) > 3 else ("127.0.0.1", 4432)
# many can call at the same moment, and one that says nothing keeps nobody else waiting
http.server.ThreadingHTTPServer.request_queue_size = 128
server = http.server.ThreadingHTTPServer((address, port), Internet)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(CERTS + "/cert.pem", CERTS + "/key.pem")
server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
threading.Thread(target=server.serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("127.0.0.1", 4431), House).serve_forever()
