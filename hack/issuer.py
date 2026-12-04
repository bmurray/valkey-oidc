"""Test-only OIDC issuer for hack/integration.sh.

Serves <dir>/discovery.json at /.well-known/openid-configuration and
<dir>/jwks.json at /openid/v1/jwks (the Kubernetes paths) over HTTPS,
re-reading the files on every request so the test can rotate keys. Logs
each request to stderr. Standard library only; run with python3 -I.

    python3 -I issuer.py <dir> <cert.pem> <key.pem> <port>
"""

import http.server
import os
import ssl
import sys

ROUTES = {
    "/.well-known/openid-configuration": "discovery.json",
    "/openid/v1/jwks": "jwks.json",
}


def main():
    root, cert, key, port = sys.argv[1:5]

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            name = ROUTES.get(self.path)
            if name is None:
                self.send_error(404)
                return
            with open(os.path.join(root, name), "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            print("issuer:", fmt % args, file=sys.stderr, flush=True)

    server = http.server.ThreadingHTTPServer(("0.0.0.0", int(port)), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
