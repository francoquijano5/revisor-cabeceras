#!/usr/bin/env python3
"""Revisa las cabeceras de seguridad de una web propia.

Pide UNA página (o lee una respuesta guardada en un archivo), mira las cabeceras
que envía el servidor y avisa de las que faltan o están mal puestas.
No busca otras páginas, no envía ataques y no cambia nada.
"""

import argparse
import http.client
import ipaddress
import json
import re
import ssl
import sys
from urllib.parse import quote, urljoin, urlsplit

MAX_SALTOS = 5              # redirecciones que se siguen como mucho
SEIS_MESES = 15552000       # 180 días en segundos: mínimo razonable para HSTS
ORDEN = {"alto": 0, "medio": 1, "info": 2}

# Valores de Referrer-Policy que entienden los navegadores
POLITICAS_REFERRER = {
    "no-referrer", "no-referrer-when-downgrade", "origin",
    "origin-when-cross-origin", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "unsafe-url",
}


class ErrorRevision(Exception):
    """Error previsto, con un mensaje que entiende quien usa la herramienta."""


# ---------------------------------------------------------------- utilidades

def limpiar(texto, maximo=110):
    """Quita caracteres de control y recorta.

    El texto viene de un servidor: sin esto podría enviar códigos que alteran
    los colores o el contenido de la terminal.
    """
    texto = "".join(c if c.isprintable() else "?" for c in str(texto))
    return texto if len(texto) <= maximo else texto[:maximo - 3] + "..."


def es_local(host):
    """Dice si el nombre apunta al propio equipo (localhost, 127.x.x.x, ::1)."""
    host = (host or "").lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def aviso(gravedad, cabecera, mensaje, arreglo=""):
    return {"gravedad": gravedad, "cabecera": cabecera,
            "mensaje": mensaje, "arreglo": arreglo}


def valores(cabeceras, nombre):
    """Todos los valores de una cabecera. El nombre no distingue mayúsculas."""
    return [v.strip() for n, v in cabeceras if n.lower() == nombre.lower()]


# ------------------------------------------------------- reglas, una a una

def revisar_https(https, local):
    if https:
        return []
    if local:
        return [aviso("info", "HTTPS", "Sin cifrar (http), aceptable solo por ser tu propio equipo")]
    return [aviso("alto", "HTTPS", "La página se sirve sin cifrar: cualquiera en el camino puede leerla o cambiarla",
                  "Activa HTTPS y redirige todo http:// hacia https://")]


def revisar_hsts(cabeceras, https, local):
    """HSTS ordena al navegador usar siempre HTTPS con este sitio."""
    nombre = "Strict-Transport-Security"
    arreglo = "Strict-Transport-Security: max-age=31536000 (empieza con un valor bajo para probar)"
    hsts = valores(cabeceras, nombre)
    if not https:
        if hsts:
            return [aviso("info", nombre, "Los navegadores ignoran esta cabecera cuando llega por http")]
        return []
    if not hsts:
        return [aviso("info" if local else "medio", nombre,
                      "Falta: la primera visita por http se puede interceptar", arreglo)]
    # Si llega repetida, el navegador solo hace caso a la primera
    encontrado = re.search(r'(?:^|;)\s*max-age\s*=\s*"?(\d+)"?\s*(?:;|$)', hsts[0], re.I)
    if not encontrado:
        return [aviso("medio", nombre, "No tiene un max-age válido, así que no hace nada", arreglo)]
    segundos = int(encontrado.group(1))
    if segundos == 0:
        return [aviso("medio", nombre, "max-age=0 desactiva la protección", arreglo)]
    if segundos < SEIS_MESES:
        return [aviso("medio", nombre, f"Dura poco: {segundos // 86400} días (recomendado, 180 o más)", arreglo)]
    return []


def leer_csp(texto):
    """Convierte «default-src 'self'; img-src *» en un diccionario."""
    politica = {}
    for trozo in texto.split(";"):
        partes = trozo.split()
        if partes:
            # Si una directiva se repite, solo cuenta la primera
            politica.setdefault(partes[0].lower(), [p.lower() for p in partes[1:]])
    return politica


def politicas_csp(cabeceras, nombre="Content-Security-Policy"):
    """Puede haber varias políticas: en cabeceras repetidas o separadas por comas."""
    trozos = [t for v in valores(cabeceras, nombre) for t in v.split(",")]
    return [p for p in map(leer_csp, trozos) if p]


def fallos_de_csp(politica):
    """Devuelve los puntos débiles de UNA política: {clave: mensaje}."""
    fallos = {}
    # script-src manda; si no está, se usa default-src
    fuentes = politica.get("script-src", politica.get("default-src"))
    if fuentes is None:
        fallos["sin-script"] = "No limita los scripts: falta script-src o default-src"
    else:
        con_sello = any(re.match(r"'(nonce-|sha(256|384|512)-)", f) for f in fuentes)
        estricta = "'strict-dynamic'" in fuentes
        # Con nonce o hash, los navegadores actuales ignoran 'unsafe-inline'
        if "'unsafe-inline'" in fuentes and not con_sello and not estricta:
            fallos["inline"] = "'unsafe-inline' deja ejecutar scripts metidos en la página: casi anula la defensa contra XSS"
        if "'unsafe-eval'" in fuentes:
            fallos["eval"] = "'unsafe-eval' deja convertir texto en código"
        # Con 'strict-dynamic' se ignoran las direcciones de la lista
        amplias = [f for f in fuentes if f in ("*", "http:", "https:", "data:")]
        if amplias and not estricta:
            fallos["amplia"] = f"Permite scripts de casi cualquier sitio: {' '.join(amplias)}"
    if "object-src" not in politica and "default-src" not in politica:
        fallos["object"] = "No limita los complementos: falta object-src"
    if "base-uri" not in politica:
        fallos["base"] = "Falta base-uri: no la cubre default-src"
    return fallos


def revisar_csp(cabeceras):
    """CSP dice de dónde puede cargar cosas la página. Limita el daño de un XSS."""
    nombre = "Content-Security-Policy"
    politicas = politicas_csp(cabeceras)
    if not politicas:
        if politicas_csp(cabeceras, nombre + "-Report-Only"):
            texto = "Solo está en modo prueba (Report-Only): informa, pero no bloquea"
        else:
            texto = "Falta: si alguien cuela un script (XSS), nada lo frena"
        return [aviso("medio", nombre, texto,
                      "Content-Security-Policy: default-src 'self'; object-src 'none'; "
                      "base-uri 'self'; frame-ancestors 'self' (pruébala antes en Report-Only)")]
    # El navegador aplica todas las políticas a la vez: basta con que una
    # cierre un hueco. Por eso solo avisamos de los que están en todas.
    listas = [fallos_de_csp(p) for p in politicas]
    comunes = [c for c in listas[0] if all(c in otra for otra in listas)]
    return [aviso("info" if clave in ("base", "object") else "medio", nombre, listas[0][clave],
                  "base-uri 'self'" if clave == "base" else
                  "object-src 'none'" if clave == "object" else
                  "Lleva los scripts a archivos propios y usa script-src 'self', o un nonce")
            for clave in comunes]


def revisar_marcos(cabeceras):
    """Clickjacking: otra web mete la tuya en un marco invisible para robar clics."""
    nombre = "X-Frame-Options"
    arreglo = "Content-Security-Policy: frame-ancestors 'self' (y X-Frame-Options: SAMEORIGIN)"
    ancestros = [p["frame-ancestors"] for p in politicas_csp(cabeceras) if "frame-ancestors" in p]
    if ancestros:  # si existe, el navegador ignora X-Frame-Options
        abiertas = [any(f in ("*", "http:", "https:") for f in a) for a in ancestros]
        if all(abiertas):
            return [aviso("medio", "frame-ancestors", "Deja que cualquier web muestre la tuya en un marco", arreglo)]
        return []
    marcos = {t.strip().upper() for v in valores(cabeceras, nombre) for t in v.split(",") if t.strip()}
    if not marcos:
        return [aviso("medio", nombre, "Falta: otra web puede meter la tuya en un marco (clickjacking)", arreglo)]
    if len(marcos) > 1 or not marcos <= {"DENY", "SAMEORIGIN"}:
        return [aviso("medio", nombre, f"Valor no válido o contradictorio: {limpiar(', '.join(sorted(marcos)), 60)}", arreglo)]
    return []


def revisar_varias(cabeceras):
    """Cabeceras más sencillas: basta con mirar si están y qué valor tienen."""
    avisos = []
    tipo = ",".join(valores(cabeceras, "X-Content-Type-Options"))
    # Solo cuenta el primer valor de la lista
    if tipo.split(",")[0].strip().lower() != "nosniff":
        avisos.append(aviso("medio", "X-Content-Type-Options",
                            "Valor no válido" if tipo else "Falta: el navegador puede adivinar el tipo de un archivo y ejecutarlo",
                            "X-Content-Type-Options: nosniff"))

    lista = ",".join(valores(cabeceras, "Referrer-Policy")).lower().split(",")
    validas = [p.strip() for p in lista if p.strip() in POLITICAS_REFERRER]
    if not validas:
        avisos.append(aviso("info", "Referrer-Policy",
                            "Falta o no es válida: decide el navegador (los actuales usan un valor razonable)",
                            "Referrer-Policy: strict-origin-when-cross-origin"))
    elif validas[-1] == "unsafe-url":  # gana la última que el navegador entienda
        avisos.append(aviso("medio", "Referrer-Policy", "unsafe-url envía la dirección completa a otras webs",
                            "Referrer-Policy: strict-origin-when-cross-origin"))

    if not valores(cabeceras, "Permissions-Policy"):
        avisos.append(aviso("info", "Permissions-Policy", "Falta: no limita el uso de cámara, micrófono o ubicación",
                            "Permissions-Policy: camera=(), microphone=(), geolocation=()"))

    for nombre in ("Server", "X-Powered-By", "X-AspNet-Version"):
        for valor in valores(cabeceras, nombre):
            if re.search(r"\d", valor):
                avisos.append(aviso("info", nombre, f"Cuenta qué versión usas: {limpiar(valor, 60)}",
                                    "Oculta la versión en la configuración; lo importante es actualizar"))
    return avisos


def revisar_cookies(cabeceras, https, local):
    """Mira las protecciones de cada cookie. Nunca muestra su valor."""
    avisos = []
    for texto in valores(cabeceras, "Set-Cookie"):
        partes = texto.split(";")
        nombre = limpiar(partes[0].split("=", 1)[0].strip() if "=" in partes[0] else "(sin nombre)", 40)
        atributos = {}
        for parte in partes[1:]:
            clave, _, valor = parte.partition("=")
            atributos[clave.strip().lower()] = valor.strip().lower()
        etiqueta = f"Cookie {nombre}"
        # Por el nombre se intuye si guarda la sesión; es una pista, no una certeza
        sesion = bool(re.search(r"sess|sesi|sid|auth|token|jwt|login", nombre, re.I))
        seguro = "secure" in atributos

        if not seguro:
            avisos.append(aviso("info" if local and not https else "medio", etiqueta,
                                "Sin Secure: puede viajar sin cifrar", "Añade ; Secure"))
        if "httponly" not in atributos:
            avisos.append(aviso("medio" if sesion else "info", etiqueta,
                                "Sin HttpOnly: un script de la página puede leerla",
                                "Añade ; HttpOnly, salvo que tu JavaScript la necesite"))
        mismo_sitio = atributos.get("samesite")
        if mismo_sitio == "none" and not seguro:
            avisos.append(aviso("medio", etiqueta, "SameSite=None sin Secure: los navegadores la rechazan",
                                "Añade ; Secure o usa SameSite=Lax"))
        elif mismo_sitio not in ("lax", "strict", "none"):
            avisos.append(aviso("info", etiqueta, "Sin SameSite válido: depende del navegador (ataques CSRF)",
                                "Añade ; SameSite=Lax"))
        prefijo = nombre.lower()
        if prefijo.startswith(("__host-", "__secure-")):
            mal = not seguro
            if prefijo.startswith("__host-"):
                mal = mal or atributos.get("path") != "/" or bool(atributos.get("domain"))
            if mal:
                avisos.append(aviso("medio", etiqueta, "No cumple lo que exige su prefijo: el navegador la rechaza",
                                    "__Host- exige Secure, Path=/ y ningún Domain; __Secure- exige Secure"))
    return avisos


def revisar(cabeceras, https=True, local=False):
    """Pasa todas las reglas y devuelve los avisos, primero los más graves."""
    avisos = (revisar_https(https, local) + revisar_hsts(cabeceras, https, local)
              + revisar_csp(cabeceras) + revisar_marcos(cabeceras)
              + revisar_varias(cabeceras) + revisar_cookies(cabeceras, https, local))
    return sorted(avisos, key=lambda a: ORDEN[a["gravedad"]])


# ------------------------------------------------- de dónde salen los datos

def leer_respuesta(texto):
    """Lee una respuesta guardada, por ejemplo con «curl -sI».

    Si hay varias (curl -IL guarda cada redirección), se queda con la última.
    """
    estado, cabeceras, en_cabeceras = None, [], False
    for linea in texto.splitlines():
        inicio = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})\b", linea)
        if inicio and not en_cabeceras:
            estado, cabeceras, en_cabeceras = int(inicio.group(1)), [], True
        elif en_cabeceras and not linea.strip():
            en_cabeceras = False      # línea vacía: aquí acaban las cabeceras
        elif en_cabeceras and ":" in linea:
            nombre, _, valor = linea.partition(":")
            cabeceras.append((nombre.strip(), valor.strip()))
    if estado is None:
        raise ErrorRevision("El archivo no parece una respuesta web: debe empezar por «HTTP/». "
                            "Puedes crearlo con: curl -sI https://tu-web.example")
    return estado, cabeceras


def separar_url(url):
    """Comprueba la dirección y la separa en partes."""
    if "://" not in url:
        url = "https://" + url
    try:
        partes = urlsplit(url)
        puerto = partes.port
    except ValueError as error:
        raise ErrorRevision(f"Dirección no válida: {error}") from error
    if partes.scheme not in ("http", "https") or not partes.hostname:
        raise ErrorRevision("Dirección no válida: usa http:// o https:// y un nombre de servidor")
    if partes.username is not None or partes.password is not None:
        raise ErrorRevision("No pongas usuarios ni contraseñas en la dirección")
    return url, partes, puerto


def mismo_sitio(uno, otro):
    """Acepta el mismo nombre con o sin «www.»."""
    return uno.lower().removeprefix("www.") == otro.lower().removeprefix("www.")


def pedir(url, espera, contexto):
    """Hace una sola petición GET y devuelve estado y cabeceras."""
    _, partes, puerto = separar_url(url)
    try:
        host = partes.hostname
        if not host.isascii():
            host = host.encode("idna").decode("ascii")  # nombres con ñ o tildes
        if partes.scheme == "https":
            conexion = http.client.HTTPSConnection(host, puerto, timeout=espera, context=contexto)
        else:
            conexion = http.client.HTTPConnection(host, puerto, timeout=espera)
        ruta = quote(partes.path or "/", safe="/%:@!$&'()*+,;=~")
        if partes.query:
            ruta += "?" + quote(partes.query, safe="/%:@!$&'()*+,;=~?")
        try:
            conexion.request("GET", ruta, headers={"User-Agent": "revisor-cabeceras", "Accept": "text/html,*/*"})
            respuesta = conexion.getresponse()
            return respuesta.status, respuesta.getheaders()  # el contenido no se lee
        finally:
            conexion.close()
    except ssl.SSLCertVerificationError as error:
        raise ErrorRevision(f"El certificado no es de confianza: {limpiar(error.verify_message)}. "
                            "Si es tuyo y de prueba, indícalo con --ca") from error
    except UnicodeError as error:
        raise ErrorRevision("El nombre del servidor no es válido") from error
    except (OSError, http.client.HTTPException) as error:
        raise ErrorRevision(f"No se pudo conectar con {limpiar(partes.hostname)}: "
                            f"{limpiar(error) or type(error).__name__}") from error


def visitar(url, espera=10, contexto=None):
    """Pide la página y sigue sus redirecciones, sin salir del mismo sitio."""
    url, partes, _ = separar_url(url)
    contexto = contexto or ssl.create_default_context()
    origen, camino, avisos = partes.hostname, [url], []
    while True:
        estado, cabeceras = pedir(url, espera, contexto)
        destino = valores(cabeceras, "Location")
        if estado not in (301, 302, 303, 307, 308) or not destino:
            break
        siguiente, nuevas, _ = separar_url(urljoin(url, destino[0]))
        if not mismo_sitio(origen, nuevas.hostname):
            avisos.append(aviso("info", "Redirección",
                                f"Lleva a otro sitio ({limpiar(nuevas.hostname, 60)}) y no se ha seguido: "
                                "se revisa la propia redirección"))
            break
        if len(camino) > MAX_SALTOS:
            raise ErrorRevision(f"Más de {MAX_SALTOS} redirecciones: puede ser un bucle")
        if urlsplit(url).scheme == "https" and nuevas.scheme == "http":
            avisos.append(aviso("alto", "Redirección", "Pasa de https a http: se pierde el cifrado",
                                "Haz que todas las redirecciones apunten a https://"))
        url = siguiente
        camino.append(url)
    return {"url": url, "camino": camino, "estado": estado, "cabeceras": cabeceras, "avisos": avisos}


# --------------------------------------------------------- salida y órdenes

def sin_consulta(url):
    """Quita lo que va tras «?», que a veces lleva datos privados."""
    return limpiar(url.split("#")[0].split("?")[0])


def mostrar(informe, explicar):
    print(f"== {informe['origen']}")
    if len(informe["camino"]) > 1:
        print("  Camino:  " + " -> ".join(informe["camino"]))
    print(f"  Estado:  {informe['estado']}")
    for a in informe["avisos"]:
        print(f"  [{a['gravedad']}] {a['cabecera']}: {a['mensaje']}")
        if explicar and a["arreglo"]:
            print(f"      Arreglo: {a['arreglo']}")
    cuenta = {g: sum(a["gravedad"] == g for a in informe["avisos"]) for g in ORDEN}
    print(f"\nResumen: {cuenta['alto']} altos, {cuenta['medio']} medios, {cuenta['info']} informativos.")


def crear_parser():
    parser = argparse.ArgumentParser(
        description="Revisa las cabeceras de seguridad de una web tuya.",
        epilog="Termina con 0 si no hay problemas, 1 si hay avisos altos o medios y 2 si hubo un error. "
               "Úsala solo con webs tuyas o con permiso.")
    entrada = parser.add_mutually_exclusive_group(required=True)
    entrada.add_argument("url", nargs="?", help="dirección de tu web; sin http:// delante se usa https://")
    entrada.add_argument("--archivo", metavar="RUTA", help="lee una respuesta guardada, sin usar la red («-»: entrada estándar)")
    parser.add_argument("--sin-https", action="store_true", help="con --archivo: la respuesta llegó por http")
    parser.add_argument("--explicar", action="store_true", help="añade cómo arreglar cada aviso")
    parser.add_argument("--json", action="store_true", help="salida en JSON")
    parser.add_argument("--ca", metavar="PEM", help="confía también en este certificado (para pruebas)")
    parser.add_argument("--espera", type=float, default=10, metavar="SEG", help="segundos máximos por conexión (10)")
    return parser


def main(argumentos=None):
    parser = crear_parser()
    args = parser.parse_args(argumentos)
    if not 0 < args.espera <= 120:
        parser.error("--espera debe estar entre 0 y 120")
    if args.sin_https and not args.archivo:
        parser.error("--sin-https solo sirve con --archivo")
    try:
        if args.archivo:
            if args.archivo == "-":
                texto = sys.stdin.read()
            else:
                with open(args.archivo, encoding="utf-8", errors="replace") as archivo:
                    texto = archivo.read()
            estado, cabeceras = leer_respuesta(texto)
            origen, camino, avisos = limpiar(args.archivo), [], []
            https, local = not args.sin_https, False
        else:
            contexto = ssl.create_default_context()
            if args.ca:
                contexto.load_verify_locations(args.ca)
            visita = visitar(args.url, args.espera, contexto)
            estado, cabeceras, avisos = visita["estado"], visita["cabeceras"], visita["avisos"]
            origen, camino = sin_consulta(visita["url"]), [sin_consulta(u) for u in visita["camino"]]
            final = urlsplit(visita["url"])
            https, local = final.scheme == "https", es_local(final.hostname)
    except ErrorRevision as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    except OSError as error:  # incluye ssl.SSLError si --ca no es un certificado
        print(f"Error al leer el archivo: {limpiar(error)}", file=sys.stderr)
        return 2

    if estado >= 400:
        avisos.append(aviso("info", "Estado", f"Es una página de error ({estado}): puede llevar otras cabeceras que tu web normal"))
    avisos = sorted(avisos + revisar(cabeceras, https, local), key=lambda a: ORDEN[a["gravedad"]])
    informe = {"origen": origen, "camino": camino, "estado": estado, "avisos": avisos}
    if args.json:
        print(json.dumps(informe, ensure_ascii=False, indent=2))
    else:
        mostrar(informe, args.explicar)
    return 1 if any(a["gravedad"] != "info" for a in avisos) else 0


if __name__ == "__main__":
    sys.exit(main())
