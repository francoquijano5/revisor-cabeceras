# Revisor de cabeceras de seguridad

Herramienta en Python que pide **una página de tu web**, mira las cabeceras de seguridad que envía el servidor y avisa de las que faltan o están mal puestas.

Las cabeceras son instrucciones que el servidor manda al navegador junto con la página, como «no dejes que otra web me meta en un marco» o «usa siempre HTTPS conmigo». Quien visita la web no las ve, pero reducen el daño de varios ataques.

## Qué hace
- Comprueba:
  - si la página va por HTTPS y si alguna redirección pierde el cifrado;
  - `Strict-Transport-Security` (HSTS);
  - `Content-Security-Policy` (CSP) y sus puntos débiles, como `'unsafe-inline'`;
  - protección contra *clickjacking* (`frame-ancestors` o `X-Frame-Options`);
  - `X-Content-Type-Options`, `Referrer-Policy` y `Permissions-Policy`;
  - `Secure`, `HttpOnly` y `SameSite` en las cookies, **sin mostrar su valor**;
  - cabeceras que cuentan qué versión de programa usas.
- Con `--explicar`, dice cómo arreglar cada aviso.
- Con `--archivo`, revisa una respuesta guardada **sin usar la red**.

## Qué NO hace
- No busca otras páginas ni recorre la web: hace una petición GET normal y sigue como mucho 5 redirecciones dentro del mismo sitio (con o sin `www.`).
- No envía ataques, no prueba contraseñas y no cambia nada.
- No encuentra fallos en el código de la web. Una web con todas las cabeceras puede ser vulnerable.
- No lee la CSP puesta dentro del HTML con `<meta>`.

## Requisitos
- Python 3.9 o superior. Solo usa la biblioteca estándar.
- No necesita permisos de administrador.

Probado en Ubuntu con Python 3.14; no se ha probado en otras versiones ni sistemas.

## Instalación
```bash
git clone https://github.com/francoquijano5/revisor-cabeceras.git
cd revisor-cabeceras
python3 revisor_cabeceras.py --help
```

## Uso paso a paso

### 1. Arrancar la web de prueba
El repositorio trae una web ficticia que solo escucha en tu equipo. Se para con Ctrl+C.
```bash
python3 servidor_prueba.py
```

### 2. Revisarla desde otra terminal
```bash
python3 revisor_cabeceras.py http://127.0.0.1:8000
```
Salida real:
```
== http://127.0.0.1:8000
  Estado:  200
  [medio] Content-Security-Policy: 'unsafe-inline' deja ejecutar scripts metidos en la página: casi anula la defensa contra XSS
  [medio] X-Frame-Options: Falta: otra web puede meter la tuya en un marco (clickjacking)
  [medio] X-Content-Type-Options: Falta: el navegador puede adivinar el tipo de un archivo y ejecutarlo
  [medio] Cookie sesion: Sin HttpOnly: un script de la página puede leerla
  [info] HTTPS: Sin cifrar (http), aceptable solo por ser tu propio equipo
  [info] Content-Security-Policy: Falta base-uri: no la cubre default-src
  [info] Referrer-Policy: Falta o no es válida: decide el navegador (los actuales usan un valor razonable)
  [info] Permissions-Policy: Falta: no limita el uso de cámara, micrófono o ubicación
  [info] X-Powered-By: Cuenta qué versión usas: EjemploPHP/5.4
  [info] Cookie sesion: Sin Secure: puede viajar sin cifrar
  [info] Cookie sesion: Sin SameSite válido: depende del navegador (ataques CSRF)

Resumen: 0 altos, 4 medios, 7 informativos.
```
Añade `--explicar` para ver cómo arreglar cada punto.

### 3. Compararla con una web bien configurada
```bash
python3 servidor_prueba.py --puerto 8001 --seguro
```
```bash
python3 revisor_cabeceras.py http://127.0.0.1:8001
```
Salida real:
```
== http://127.0.0.1:8001
  Estado:  200
  [info] HTTPS: Sin cifrar (http), aceptable solo por ser tu propio equipo

Resumen: 0 altos, 0 medios, 1 informativos.
```

### 4. Revisar tu web
Cambia la dirección por la tuya. Si no escribes `http://` ni `https://`, usa `https://`.
```bash
python3 revisor_cabeceras.py --explicar https://tu-web.example
```
Prueba también con `http://` delante: así verás si redirige a HTTPS.

### 5. Otras opciones
```bash
curl -sI https://tu-web.example > cabeceras.txt
python3 revisor_cabeceras.py --archivo cabeceras.txt      # sin usar la red
python3 revisor_cabeceras.py --json https://tu-web.example
python3 revisor_cabeceras.py --ca local.pem https://localhost:8443   # certificado propio de prueba
```
El archivo guardado puede contener cookies: no lo compartas. Si la respuesta llegó por `http`, añade `--sin-https`.

## Cómo interpretar el resultado

| Gravedad | Qué significa |
|---|---|
| `alto` | Hay que arreglarlo: la página va sin cifrar o una redirección pierde el cifrado |
| `medio` | Falta una protección importante o está mal puesta |
| `info` | Mejora opcional o dato para saber; no cuenta como problema |

- **Las gravedades son un criterio de esta herramienta**, no una nota oficial. Una página sin formularios ni cookies arriesga menos que un banco.
- **En `localhost` por http** se es menos estricto, porque los datos no salen de tu equipo.
- **Cookies de sesión:** se reconocen por el nombre (`sesion`, `token`, `auth`...). Es una pista y puede fallar.
- **No copies los arreglos a ciegas.** Una CSP estricta puede romper la web: pruébala antes con `Content-Security-Policy-Report-Only`. HSTS se queda guardado en los navegadores: empieza con un `max-age` bajo.

Código de salida: `0` sin problemas, `1` con avisos altos o medios y `2` si hubo un error.

## Pruebas
```bash
python3 -m unittest -v
```
Usan datos ficticios y servidores en `127.0.0.1`. No necesitan internet.

## Límites
- Solo revisa la página que indiques; otras páginas de la misma web pueden enviar cabeceras distintas.
- El servidor puede responder diferente a un navegador que a esta herramienta.
- No usa el proxy configurado en el sistema.
- El análisis de la CSP cubre los fallos más comunes, no todos.

## Uso responsable
Úsala con webs tuyas o con permiso de su dueño. Es una herramienta educativa y defensiva, y no sustituye a una auditoría profesional.
