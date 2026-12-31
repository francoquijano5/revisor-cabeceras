"""Pruebas con datos ficticios y servidores en 127.0.0.1. No usan internet."""

import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, HTTPServer

import revisor_cabeceras as rc
import servidor_prueba as sp

HSTS = ("Strict-Transport-Security", "max-age=31536000")


def buscar(avisos, cabecera, gravedad=None):
    return [a for a in avisos if a["cabecera"] == cabecera and gravedad in (None, a["gravedad"])]


def ejecutar(*argumentos):
    """Ejecuta el programa entero y devuelve código, salida y errores."""
    salida, errores = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(salida), contextlib.redirect_stderr(errores):
        codigo = rc.main(list(argumentos))
    return codigo, salida.getvalue(), errores.getvalue()


@contextlib.contextmanager
def arrancado(servidor):
    hilo = threading.Thread(target=servidor.serve_forever, daemon=True)
    hilo.start()
    try:
        yield f"http://127.0.0.1:{servidor.server_port}"
    finally:
        servidor.shutdown()
        servidor.server_close()
        hilo.join()


def servidor_redireccion(destino):
    class Manejador(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/fin":
                self.send_response(200)
            else:
                self.send_response(302)
                self.send_header("Location", destino)
            self.end_headers()

        def log_message(self, *_):
            pass
    return HTTPServer(("127.0.0.1", 0), Manejador)


class PruebasHttpsYHsts(unittest.TestCase):
    def test_http_publico_es_alto_y_local_no(self):
        self.assertEqual(rc.revisar_https(False, False)[0]["gravedad"], "alto")
        self.assertEqual(rc.revisar_https(False, True)[0]["gravedad"], "info")
        self.assertEqual(rc.revisar_https(True, False), [])

    def test_hsts_correcto(self):
        for valor in ("max-age=31536000", 'includeSubDomains; MAX-AGE="31536000"'):
            self.assertEqual(rc.revisar_hsts([(HSTS[0], valor)], True, False), [])

    def test_hsts_malo(self):
        for valor in ("max-age=0", "max-age=300", "includeSubDomains", "max-age=abc"):
            with self.subTest(valor):
                self.assertEqual(rc.revisar_hsts([(HSTS[0], valor)], True, False)[0]["gravedad"], "medio")
        self.assertIn("Falta", rc.revisar_hsts([], True, False)[0]["mensaje"])

    def test_hsts_por_http_no_sirve(self):
        self.assertIn("ignoran", rc.revisar_hsts([HSTS], False, False)[0]["mensaje"])

    def test_es_local(self):
        for host in ("localhost", "app.localhost", "127.0.0.5", "::1"):
            self.assertTrue(rc.es_local(host), host)
        for host in ("ejemplo.test", "localhost.ejemplo.test", "192.0.2.1", None):
            self.assertFalse(rc.es_local(host), host)


class PruebasCsp(unittest.TestCase):
    def claves(self, texto):
        return set(rc.fallos_de_csp(rc.leer_csp(texto)))

    def test_buena(self):
        self.assertEqual(self.claves("default-src 'self'; base-uri 'self'"), set())

    def test_puntos_debiles(self):
        self.assertIn("inline", self.claves("script-src 'unsafe-inline'"))
        self.assertIn("eval", self.claves("script-src 'self' 'unsafe-eval'"))
        self.assertIn("amplia", self.claves("default-src *"))
        self.assertIn("sin-script", self.claves("img-src 'self'"))

    def test_script_src_manda_sobre_default(self):
        self.assertNotIn("inline", self.claves("default-src 'unsafe-inline'; script-src 'self'"))

    def test_nonce_anula_unsafe_inline(self):
        self.assertNotIn("inline", self.claves("script-src 'nonce-YWJj' 'unsafe-inline'"))

    def test_strict_dynamic_ignora_direcciones(self):
        self.assertNotIn("amplia", self.claves("script-src 'strict-dynamic' 'nonce-YWJj' https:"))

    def test_directiva_repetida_cuenta_la_primera(self):
        self.assertNotIn("amplia", self.claves("script-src 'self'; script-src *"))

    def test_varias_politicas_se_suman(self):
        nombre = "Content-Security-Policy"
        cabeceras = [(nombre, "script-src 'unsafe-inline'"), (nombre, "default-src 'self'; base-uri 'self'")]
        self.assertEqual(rc.revisar_csp(cabeceras), [])

    def test_falta_y_solo_informe(self):
        self.assertIn("Falta", rc.revisar_csp([])[0]["mensaje"])
        prueba = [("Content-Security-Policy-Report-Only", "default-src 'self'")]
        self.assertIn("Report-Only", rc.revisar_csp(prueba)[0]["mensaje"])


class PruebasOtrasCabeceras(unittest.TestCase):
    def test_marcos(self):
        xfo, csp = "X-Frame-Options", "Content-Security-Policy"
        for buenas in ([(xfo, "deny")], [(xfo, "SAMEORIGIN")], [(csp, "frame-ancestors 'none'")]):
            self.assertEqual(rc.revisar_marcos(buenas), [])
        for malas in ([], [(xfo, "ALLOW-FROM https://ejemplo.test")], [(xfo, "DENY"), (xfo, "SAMEORIGIN")],
                      [(csp, "default-src 'self'")], [(xfo, "DENY"), (csp, "frame-ancestors *")]):
            with self.subTest(malas):
                self.assertEqual(len(rc.revisar_marcos(malas)), 1)

    def test_nosniff(self):
        nombre = "X-Content-Type-Options"
        self.assertFalse(buscar(rc.revisar_varias([(nombre.lower(), "NoSniff")]), nombre))
        self.assertTrue(buscar(rc.revisar_varias([(nombre, "sniff")]), nombre, "medio"))

    def test_referrer_gana_la_ultima_valida(self):
        nombre = "Referrer-Policy"
        self.assertFalse(buscar(rc.revisar_varias([(nombre, "unsafe-url, no-referrer, inventada")]), nombre))
        self.assertTrue(buscar(rc.revisar_varias([(nombre, "unsafe-url")]), nombre, "medio"))

    def test_version_del_servidor(self):
        self.assertTrue(buscar(rc.revisar_varias([("Server", "Ejemplo/1.2")]), "Server", "info"))
        self.assertFalse(buscar(rc.revisar_varias([("Server", "Ejemplo")]), "Server"))


class PruebasCookies(unittest.TestCase):
    def cookie(self, texto, https=True, local=False):
        return rc.revisar_cookies([("Set-Cookie", texto)], https, local)

    def test_buena(self):
        self.assertEqual(self.cookie("__Host-sid=x; Path=/; Secure; HttpOnly; SameSite=Lax"), [])

    def test_sesion_sin_proteger_y_valor_oculto(self):
        avisos = self.cookie("sessionid=VALORFICTICIO")
        self.assertEqual([a["gravedad"] for a in avisos], ["medio", "medio", "info"])
        self.assertNotIn("VALORFICTICIO", json.dumps(avisos))

    def test_cookie_sin_igual_no_muestra_el_valor(self):
        self.assertNotIn("VALORFICTICIO", json.dumps(self.cookie("VALORFICTICIO; Path=/")))

    def test_reconoce_sesion_en_espanol(self):
        avisos = self.cookie("sesion=x; Secure; SameSite=Lax")
        self.assertEqual([a["gravedad"] for a in avisos], ["medio"])

    def test_none_sin_secure(self):
        self.assertTrue(any("SameSite=None" in a["mensaje"] for a in self.cookie("a=b; HttpOnly; SameSite=None")))

    def test_prefijo_incumplido(self):
        avisos = self.cookie("__Host-a=b; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=ejemplo.test")
        self.assertEqual(len(avisos), 1)
        self.assertIn("prefijo", avisos[0]["mensaje"])


class PruebasArchivo(unittest.TestCase):
    def test_se_queda_con_la_ultima_respuesta(self):
        texto = "HTTP/1.1 301 Moved\r\nLocation: /b\r\n\r\nHTTP/2 200\r\nserver: ejemplo\r\n\r\ncuerpo: no\r\n"
        self.assertEqual(rc.leer_respuesta(texto), (200, [("server", "ejemplo")]))

    def test_archivo_que_no_es_respuesta(self):
        with self.assertRaises(rc.ErrorRevision):
            rc.leer_respuesta("hola\n")

    def test_programa_con_archivo(self):
        buenas = "".join(f"{n}: {v}\n" for n, v in sp.SEGURAS + [HSTS])
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = os.path.join(carpeta, "r.txt")
            with open(ruta, "w", encoding="utf-8") as archivo:
                archivo.write("HTTP/1.1 200 OK\n" + buenas)
            self.assertEqual(ejecutar("--archivo", ruta)[0], 0)
            self.assertEqual(ejecutar("--archivo", ruta, "--sin-https")[0], 1)
            self.assertEqual(ejecutar("--archivo", ruta + "x")[0], 2)

    def test_quita_codigos_de_terminal(self):
        self.assertNotIn("\x1b", rc.limpiar("\x1b[31mrojo"))


class PruebasRed(unittest.TestCase):
    def test_web_floja(self):
        with arrancado(sp.crear_servidor(0, sp.FLOJAS)) as url:
            codigo, salida, _ = ejecutar(url, "--json")
        informe = json.loads(salida)
        self.assertEqual(codigo, 1)
        self.assertEqual(informe["estado"], 200)
        self.assertTrue(buscar(informe["avisos"], "X-Frame-Options", "medio"))
        self.assertNotIn("valor-ficticio", salida)

    def test_web_segura(self):
        with arrancado(sp.crear_servidor(0, sp.SEGURAS)) as url:
            codigo, salida, _ = ejecutar(url)
        self.assertEqual(codigo, 0, salida)

    def test_sigue_redireccion_propia(self):
        with arrancado(servidor_redireccion("/fin")) as url:
            visita = rc.visitar(url)
        self.assertEqual(visita["camino"], [url, url + "/fin"])

    def test_no_sale_a_otro_sitio(self):
        with arrancado(servidor_redireccion("http://otro.test/")) as url:
            visita = rc.visitar(url)
        self.assertEqual(len(visita["camino"]), 1)
        self.assertIn("otro.test", visita["avisos"][0]["mensaje"])

    def test_bajar_de_https_a_http_es_alto(self):
        # Respuestas simuladas: así no hace falta un certificado
        respuestas = [(301, [("Location", "http://ejemplo.test/")]), (200, [])]
        with mock.patch.object(rc, "pedir", side_effect=respuestas):
            visita = rc.visitar("https://ejemplo.test/")
        self.assertEqual(visita["avisos"][0]["gravedad"], "alto")

    def test_bucle(self):
        with arrancado(servidor_redireccion("/otra")) as url:
            with self.assertRaisesRegex(rc.ErrorRevision, "bucle"):
                rc.visitar(url)

    def test_sin_servidor(self):
        servidor = sp.crear_servidor(0, [])
        puerto = servidor.server_port
        servidor.server_close()
        codigo, _, errores = ejecutar(f"http://127.0.0.1:{puerto}")
        self.assertEqual(codigo, 2)
        self.assertIn("No se pudo conectar", errores)

    def test_direcciones_no_validas(self):
        for url in ("ftp://ejemplo.test", "https://", "http://u:c@ejemplo.test", "http://ejemplo.test:99999", "http://[mal"):
            with self.subTest(url):
                self.assertEqual(ejecutar(url)[0], 2)

    def test_mismo_sitio(self):
        self.assertTrue(rc.mismo_sitio("ejemplo.test", "www.Ejemplo.test"))
        self.assertFalse(rc.mismo_sitio("ejemplo.test", "ejemplo.test.otro.test"))


if __name__ == "__main__":
    unittest.main()
