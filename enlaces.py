"""
Detector de enlaces maliciosos (análisis estático: NO se visita ningún enlace).

Revisa cada URL de un correo: dirección IP, acortadores, dominios que imitan marcas, texto del enlace que
miente, redirecciones abiertas (?url=http://otro-sitio), caracteres engañosos, TLD de riesgo y dominios
bloqueados. Cada enlace recibe un riesgo de 0 a 100 y la lista de motivos.
"""
import html as _html
import re
from urllib.parse import parse_qs, urlparse

# Sitios oficiales de las marcas que más se suplantan (si el enlace es de otro dominio y usa el nombre, es sospechoso)
MARCAS_OFICIALES = {
    "bcp": {"viabcp.com", "bcp.com.pe", "creditobcp.com.pe"},
    "interbank": {"interbank.pe", "interbank.com.pe"},
    "bbva": {"bbva.pe", "bbva.com", "bbva.com.pe"},
    "scotiabank": {"scotiabank.com.pe", "scotiabank.com"},
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com",
                  "outlook.com", "sharepoint.com", "windows.com", "msn.com"},
    "google": {"google.com", "google.com.pe", "gmail.com", "googleapis.com", "gstatic.com", "youtube.com",
               "goo.gl", "googleusercontent.com", "withgoogle.com"},
    "amazon": {"amazon.com", "amazonaws.com", "amazon.aws", "aws.amazon.com", "signin.aws", "signup.aws",
               "aws.com", "awsapps.com", "amazonses.com"},
    "netflix": {"netflix.com"},
    "sunat": {"sunat.gob.pe"},
    "facebook": {"facebook.com", "fb.com", "fb.me", "messenger.com"},
    "apple": {"apple.com", "icloud.com"},
}
# Servicios de correo masivo: reescriben los enlaces para medir clics (normal en boletines y avisos legítimos)
SEGUIMIENTO = {"awstrack.me", "sendgrid.net", "list-manage.com", "mandrillapp.com", "amazonses.com", "mcsv.net",
               "hubspotlinks.com", "mailchi.mp", "constantcontact.com", "sparkpostmail.com", "rs6.net"}
PARAMS_REDIRECCION = {"url", "redirect", "redirect_uri", "redirect_url", "redirecturl", "next", "goto", "dest",
                      "destination", "continue", "return", "returnurl", "return_to", "target", "link", "u"}
_ANCLA = re.compile(r'<a\b[^>]*?href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.S | re.I)
_SUELTA = re.compile(r"https?://[^\s\"'<>)\]]+")
_IP = re.compile(r"\d{1,3}(\.\d{1,3}){3}")


def _oficial(base, marca):
    return any(base == o or base.endswith("." + o) for o in MARCAS_OFICIALES.get(marca, ()))


def evaluar(url, visible=""):
    """Analiza un enlace. Devuelve {url, host, visible, riesgo, nivel, motivos, etiquetas}."""
    import detector as d
    p = urlparse(url)
    host = (p.hostname or "").lower()
    base = d.dominio_base(host) if host else ""
    motivos, etiquetas, puntos = [], set(), 0
    if base in SEGUIMIENTO and base not in d.DOMINIOS_BLOQUEADOS:
        return {"url": url[:200], "host": host, "visible": visible.strip()[:80], "riesgo": 10, "nivel": "sin señales",
                "motivos": ["Enlace de seguimiento de un servicio de correo masivo (normal en boletines); "
                            "el destino final no se ve sin abrirlo."], "etiquetas": ["seguimiento"]}

    def sumar(n, texto, etiqueta=None):
        nonlocal puntos
        puntos += n
        motivos.append(texto)
        if etiqueta:
            etiquetas.add(etiqueta)

    if not host:
        sumar(10, "No se pudo leer el dominio del enlace.")
    if _IP.fullmatch(host):
        sumar(40, "Usa una dirección IP en lugar de un nombre de sitio.", "ip")
    if host in d.ACORTADORES:
        sumar(25, "Es un enlace acortado: oculta a dónde lleva realmente.", "acortado")
    if host.rsplit(".", 1)[-1] in d.TLD_RIESGO:
        sumar(20, f"La terminación .{host.rsplit('.', 1)[-1]} se usa mucho en estafas.", "tld")
    if "@" in p.netloc:
        sumar(35, "Contiene «@»: lo que ves antes no es el sitio real.", "arroba")
    if "xn--" in host:
        sumar(35, "Usa caracteres que imitan letras conocidas (punycode).", "punycode")
    if url.lower().startswith("http://") and host and not _IP.fullmatch(host):
        sumar(10, "No usa HTTPS (conexión sin cifrar).")
    if host.count(".") >= 4:
        sumar(10, "Tiene demasiados subdominios, típico para esconder el dominio real.")
    if host.count("-") >= 3:
        sumar(10, "Nombre de dominio con muchos guiones.")
    if len(url) > 120:
        sumar(5, "Dirección inusualmente larga.")
    if host and (host in d.DOMINIOS_BLOQUEADOS or base in d.DOMINIOS_BLOQUEADOS):
        sumar(60, "Está en tu lista de dominios bloqueados.", "bloqueado")

    # Marca suplantada: usa el nombre de un banco/servicio pero el dominio no es el oficial
    if host and not _IP.fullmatch(host) and base not in d.DOMINIOS_CONFIABLES:
        tokens = [t for t in re.split(r"[.\-_]", host) if t]
        ruta = [t for t in re.split(r"[/\-_.?=&]", (p.path or "").lower()) if t]
        for marca in d.MARCAS:
            if _oficial(base, marca):
                continue
            if marca in tokens:
                sumar(35, f"Usa el nombre «{marca}» pero no es el sitio oficial.", "marca")
                break
            parecido = [t for t in tokens if len(marca) > 4 and len(t) >= len(marca) - 1 and d.distancia(t, marca) == 1]
            if parecido:
                sumar(35, f"Imita el nombre «{marca}» ({parecido[0]}).", "marca")
                break
            if marca in ruta and len(marca) > 3:
                sumar(20, f"Menciona «{marca}» en la ruta de un sitio que no es el oficial.", "marca")
                break

    # Redirección abierta: el enlace lleva a otro sitio escondido en un parámetro
    for clave, valores in parse_qs(p.query).items():
        if clave.lower() in PARAMS_REDIRECCION:
            for v in valores:
                destino = (urlparse(v).hostname or "").lower() if v.lower().startswith("http") else ""
                if destino and d.dominio_base(destino) != base:
                    sumar(25, f"Redirige a otro sitio ({destino}) escondido en la dirección.", "redireccion")
                    break

    # El texto visible muestra un dominio y el enlace va a otro
    m = re.search(r"([a-z0-9-]+(?:\.[a-z0-9-]+)+)", visible.lower())
    if m and host and d.dominio_base(m.group(1)) != base:
        sumar(40, f"El texto muestra «{m.group(1)}» pero el enlace va a {host}.", "engañoso")

    riesgo = min(100, puntos)
    nivel = "peligroso" if riesgo >= 50 else "dudoso" if riesgo >= 25 else "sin señales"
    return {"url": url[:200], "host": host, "visible": visible.strip()[:80], "riesgo": riesgo, "nivel": nivel,
            "motivos": motivos, "etiquetas": sorted(etiquetas)}


def analizar(texto, html, maximo=40):
    """Analiza todos los enlaces del correo. Devuelve la lista ordenada del más al menos peligroso."""
    vistos = {}
    for href, visible in _ANCLA.findall(html or ""):
        href = _html.unescape(href).strip()
        if href.lower().startswith(("http://", "https://")):
            vistos.setdefault(href, re.sub(r"<[^>]+>", "", _html.unescape(visible)))
    for u in _SUELTA.findall(_html.unescape((texto or "") + " " + (html or ""))):
        vistos.setdefault(u.rstrip(".,;:"), "")
    resultados = [evaluar(u, v) for u, v in list(vistos.items())[:maximo]]
    return sorted(resultados, key=lambda e: -e["riesgo"])
