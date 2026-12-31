#!/usr/bin/env python3
"""Web ficticia para practicar. Solo escucha en 127.0.0.1 (tu propio equipo).

Sin opciones envía cabeceras flojas; con --seguro, las recomendadas.
"""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer

FLOJAS = [
    ("X-Powered-By", "EjemploPHP/5.4"),
    ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'"),
    ("Set-Cookie", "sesion=valor-ficticio; Path=/"),
]
SEGURAS = [
    ("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"),
    ("X-Frame-Options", "SAMEORIGIN"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Set-Cookie", "sesion=valor-ficticio; Path=/; Secure; HttpOnly; SameSite=Lax"),
]


def crear_servidor(puerto, cabeceras):
    class Manejador(BaseHTTPRequestHandler):
        server_version = "WebDePrueba"
        sys_version = ""

        def do_GET(self):
            cuerpo = "<h1>Web de prueba</h1>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(cuerpo)))
            for nombre, valor in cabeceras:
                self.send_header(nombre, valor)
            self.end_headers()
            self.wfile.write(cuerpo)

        def log_message(self, *_):
            pass  # sin mensajes por cada visita

    return HTTPServer(("127.0.0.1", puerto), Manejador)


def main():
    parser = argparse.ArgumentParser(description="Web ficticia para practicar, solo en 127.0.0.1.")
    parser.add_argument("--puerto", type=int, default=8000)
    parser.add_argument("--seguro", action="store_true", help="envía las cabeceras recomendadas")
    args = parser.parse_args()
    try:
        servidor = crear_servidor(args.puerto, SEGURAS if args.seguro else FLOJAS)
    except (OSError, OverflowError) as error:
        parser.exit(2, f"No se pudo usar el puerto {args.puerto}: {error}\n")
    print(f"Web de prueba en http://127.0.0.1:{args.puerto} (Ctrl+C para parar)", flush=True)
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\nParado.")
    finally:
        servidor.server_close()


if __name__ == "__main__":
    main()
