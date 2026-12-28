#!/usr/bin/env python3
"""
Bot detector de correos sospechosos (phishing) - Avance expotec
Parte del proyecto: Playbook Automatizado para la Respuesta a Incidentes (IR)

Uso:
    python detector.py correos_prueba/           # analiza una carpeta de .eml
    python detector.py correos_prueba/a.eml      # analiza un archivo
Usa la biblioteca estándar de Python 3.8+ (y openpyxl para el reporte en Excel).
"""
import sys, re, json, shutil
from datetime import datetime
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlparse

import configuracion
import enlaces
import forense
import fraude_pago
import perfil_remitente
import suplantacion

# ---------------- Configuración (reglas) ----------------
MARCAS = ["bcp", "interbank", "bbva", "scotiabank", "paypal", "microsoft",
          "google", "amazon", "netflix", "sunat", "facebook", "apple"]
ACORTADORES = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "ow.ly"}
TLD_RIESGO = {"xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "work", "zip"}
EXT_PELIGROSAS = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".iso",
                  ".jar", ".docm", ".xlsm", ".html", ".htm", ".lnk"}
URGENCIA = ["urgente", "inmediatamente", "últimas horas", "ultimas horas", "suspendida",
            "bloqueada", "bloqueado", "verifique", "verifica", "expira", "24 horas",
            "urgent", "immediately", "suspended", "verify", "act now"]
CREDENCIALES = ["contraseña", "clave", "password", "cvv", "tarjeta", "pin",
                "inicia sesión", "inicie sesión", "login", "datos bancarios"]

PUNTOS = {
    "auth_fallida": 25, "replyto_distinto": 15, "returnpath_distinto": 5,
    "suplantacion_nombre": 20, "dominio_parecido": 25, "urgencia": 10,
    "credenciales": 15, "url_ip": 20, "url_acortada": 10, "url_tld_riesgo": 10,
    "url_arroba": 15, "url_punycode": 20, "enlace_engañoso": 25,
    "adjunto_peligroso": 30, "doble_extension": 20, "dominio_bloqueado": 70,
    "url_marca_falsa": 20, "url_redireccion": 10, "adjunto_disfrazado": 35,
    "fraude_pago": 35, "imita_confiable": 30, "contacto_suplantado": 25, "contacto_nuevo": 10,
}
UMBRAL_SOSPECHOSO, UMBRAL_PHISHING = 30, 60
SOLO_TEXTO = {"urgencia", "credenciales", "contacto_nuevo"}  # señales débiles: por sí solas no bastan
SENALES_CONTENIDO = {"suplantacion_nombre", "enlace_engañoso", "url_ip", "url_tld_riesgo", "url_acortada",
                     "url_arroba", "url_punycode", "credenciales", "urgencia", "replyto_distinto",
                     "url_marca_falsa", "url_redireccion", "fraude_pago"}
RELEVANTES_CONFIABLE = {"adjunto_peligroso", "adjunto_disfrazado", "doble_extension", "url_ip",
                        "url_arroba", "url_punycode", "dominio_parecido", "dominio_bloqueado", "fraude_pago"}


def _cargar_lista(nombre):
    ruta = configuracion.BASE / nombre
    if not ruta.exists():
        return set()
    return {l.strip().lower() for l in ruta.read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.startswith("#")}


def cargar_confiables():
    return _cargar_lista("dominios_confiables.txt")


DOMINIOS_CONFIABLES = cargar_confiables()
# Dominios que el usuario bloqueó desde los botones de Telegram (respuesta_telegram.py)
DOMINIOS_BLOQUEADOS = _cargar_lista("dominios_bloqueados.txt")


def contiene(palabra, texto):
    """Busca la palabra completa (así 'verifica' no coincide con 'verificación')."""
    return re.search(rf"(?<!\w){re.escape(palabra)}(?!\w)", texto) is not None

PLAYBOOK = {
    "PHISHING": [
        "CONTENCIÓN: mover el correo a cuarentena y bloquear remitente/dominio.",
        "CONTENCIÓN: bloquear en el proxy/firewall las URL detectadas.",
        "ERRADICACIÓN: buscar el mismo correo en otros buzones y eliminarlo.",
        "RECUPERACIÓN: si alguien hizo clic, restablecer su contraseña y revisar sesiones.",
        "LECCIONES: reportar al equipo de seguridad y registrar el incidente.",
    ],
    "SOSPECHOSO": [
        "Mover a cuarentena para revisión manual del analista.",
        "Verificar el remitente por otro canal antes de responder o abrir enlaces.",
        "Si se confirma malicioso, escalar al flujo de PHISHING.",
    ],
    "LEGÍTIMO": ["Sin acciones. Entregar al buzón normalmente."],
}

PLAYBOOK_PAGO = [
    "FINANZAS: retener cualquier pago o cambio de cuenta hasta verificarlo.",
    "VERIFICACIÓN: llamar al proveedor o jefe a un teléfono que YA tengas registrado (no el del correo).",
]

# ---------------- Utilidades ----------------
def distancia(a, b):
    """Distancia de Levenshtein (para dominios parecidos tipo 'bcp-peru' / 'bcp')."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        act = [i]
        for j, cb in enumerate(b, 1):
            act.append(min(prev[j] + 1, act[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = act
    return prev[-1]

def dominio(correo):
    return correo.rsplit("@", 1)[-1].lower().strip(" <>") if "@" in correo else ""

def dominio_base(host):
    partes = host.lower().split(".")
    if len(partes) >= 3 and len(partes[-1]) == 2 and partes[-2] in {"com", "org", "gob", "edu", "net"}:
        return ".".join(partes[-3:])  # ej. bcp.com.pe, uap.edu.pe
    return ".".join(partes[-2:]) if len(partes) >= 2 else host.lower()

def etiqueta_principal(dom):
    return dominio_base(dom).split(".")[0]

def cuerpo_y_html(msg):
    texto, html = "", ""
    for parte in msg.walk():
        tipo = parte.get_content_type()
        try:
            if tipo == "text/plain":
                texto += parte.get_content()
            elif tipo == "text/html":
                html += parte.get_content()
        except Exception:
            continue
    return texto, html

# ---------------- Análisis ----------------
def analizar(ruta):
    with open(ruta, "rb") as f:
        return analizar_bytes(f.read(), Path(ruta).name)

def analizar_bytes(datos, nombre_archivo):
    """Analiza un correo en bruto (bytes). Lo usan detector.py y bot_imap.py."""
    msg = BytesParser(policy=policy.default).parsebytes(datos)

    hallazgos = []  # (clave, detalle)
    def marcar(clave, detalle):
        hallazgos.append((clave, detalle))

    nombre, remitente = parseaddr(str(msg.get("From", "")))
    dom_from = dominio(remitente)
    asunto = str(msg.get("Subject", ""))
    texto, html = cuerpo_y_html(msg)
    contenido = f"{asunto} {texto} {re.sub(r'<[^>]+>', ' ', html)}".lower()

    # 1) Autenticación SPF / DKIM / DMARC
    auth = str(msg.get("Authentication-Results", "")).lower()
    fallos = [m for m in ("spf", "dkim", "dmarc") if re.search(rf"{m}=(fail|softfail|none)", auth)]
    if fallos:
        marcar("auth_fallida", f"Fallan/ausentes: {', '.join(x.upper() for x in fallos)}")

    # 2) Cabeceras inconsistentes
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    if reply_to and dominio_base(dominio(reply_to)) != dominio_base(dom_from):
        marcar("replyto_distinto", f"Reply-To ({dominio(reply_to)}) ≠ From ({dom_from})")
    _, ret_path = parseaddr(str(msg.get("Return-Path", "")))
    if ret_path and dominio_base(dominio(ret_path)) != dominio_base(dom_from):
        marcar("returnpath_distinto", f"Return-Path ({dominio(ret_path)}) ≠ From ({dom_from})")

    # 3) Suplantación por nombre visible
    m = re.search(r"([a-z0-9-]+(?:\.[a-z0-9-]+)+)", nombre.lower())
    if m and dominio_base(m.group(1)) != dominio_base(dom_from):
        marcar("suplantacion_nombre", f"Nombre visible menciona {m.group(1)} pero envía {dom_from}")

    # 4) Dominio parecido a una marca (typosquatting)
    etiqueta = etiqueta_principal(dom_from)
    partes = etiqueta.split("-")
    for marca in MARCAS:
        if etiqueta == marca:
            continue  # dominio oficial exacto
        parecido = marca in partes or (
            len(marca) > 3 and any(distancia(p, marca) <= 2 for p in partes + [etiqueta]))
        if parecido:
            marcar("dominio_parecido", f"'{dom_from}' imita a '{marca}'")
            break

    # 4b) Imita a UNO DE TUS dominios de confianza (proveedores, clientes, tu propio dominio)
    propio = dominio(str(configuracion.cargar().get("usuario", "")))
    for conf in suplantacion.parecidos(dom_from, DOMINIOS_CONFIABLES | ({dominio_base(propio)} if propio else set()),
                                       dominio_base, etiqueta_principal):
        marcar("imita_confiable", f"'{dom_from}' se parece a tu dominio de confianza '{conf}'")
        break

    # 4c) Perfil del remitente según tu historial: ¿es un contacto conocido que ahora escribe desde otro dominio?
    perfil = perfil_remitente.evaluar(nombre, remitente)
    if perfil["nombre_conocido_en"] and dominio_base(dom_from) not in DOMINIOS_CONFIABLES:
        marcar("contacto_suplantado",
               f"«{nombre}» es un contacto conocido ({', '.join(perfil['nombre_conocido_en'])}) "
               f"pero ahora escribe desde {dominio_base(dom_from)}")

    if dom_from and (dom_from in DOMINIOS_BLOQUEADOS or dominio_base(dom_from) in DOMINIOS_BLOQUEADOS):
        marcar("dominio_bloqueado", f"Dominio en tu lista de bloqueo: {dom_from}")

    # 5) Lenguaje
    enc_urg = [w for w in URGENCIA if contiene(w, contenido)]
    if enc_urg:
        marcar("urgencia", f"Palabras de urgencia: {', '.join(enc_urg[:4])}")
    enc_cred = [w for w in CREDENCIALES if contiene(w, contenido)]
    if enc_cred:
        marcar("credenciales", f"Pide/menciona datos sensibles: {', '.join(enc_cred[:4])}")

    # 5b) Fraude de pago (BEC): cambio de cuenta bancaria, pago urgente y secreto, tarjetas de regalo
    motivos_pago = fraude_pago.analizar(f"{asunto}. {texto} {re.sub(r'<[^>]+>', ' ', html)}")
    if motivos_pago:
        marcar("fraude_pago", "; ".join(motivos_pago))

    # 6) URLs
    urls = set(re.findall(r"https?://[^\s\"'<>)]+", texto + " " + html))
    for u in sorted(urls):
        p = urlparse(u)
        host = (p.hostname or "").lower()
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            marcar("url_ip", f"URL con IP: {u}")
        if host in ACORTADORES:
            marcar("url_acortada", f"URL acortada: {u}")
        if host.rsplit(".", 1)[-1] in TLD_RIESGO:
            marcar("url_tld_riesgo", f"TLD de riesgo: {host}")
        if "@" in p.netloc:
            marcar("url_arroba", f"URL con '@' engañoso: {u}")
        if "xn--" in host:
            marcar("url_punycode", f"Dominio punycode: {host}")
    # Enlaces cuyo texto visible muestra un dominio y el href lleva a otro
    for href, visible in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.S | re.I):
        vis = re.search(r"([a-z0-9-]+(\.[a-z0-9-]+)+)", re.sub(r"<[^>]+>", "", visible).lower())
        host = (urlparse(href).hostname or "").lower()
        if vis and host and dominio_base(vis.group(1)) != dominio_base(host):
            marcar("enlace_engañoso", f"Texto muestra {vis.group(1)} pero lleva a {host}")

    # 6b) Análisis profundo de enlaces (marcas suplantadas, redirecciones)
    lista_enlaces = enlaces.analizar(texto, html)
    for e in lista_enlaces:
        if "marca" in e["etiquetas"]:
            marcar("url_marca_falsa", f"Enlace que imita a una marca: {e['host']}")
            break
    for e in lista_enlaces:
        if "redireccion" in e["etiquetas"]:
            marcar("url_redireccion", f"Enlace con redirección escondida: {e['host']}")
            break

    # 7) Adjuntos
    informe = forense.analizar(msg)
    for a in informe["adjuntos"]:
        if a["disfrazado"]:
            marcar("adjunto_disfrazado", f"Adjunto disfrazado: «{a['nombre']}» es en realidad {a['tipo_real'].lower()}")
    for parte in msg.iter_attachments():
        nom = (parte.get_filename() or "").lower()
        ext = Path(nom).suffix
        if ext in EXT_PELIGROSAS:
            marcar("adjunto_peligroso", f"Adjunto de riesgo: {nom}")
        if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|bat|js|vbs|lnk)$", nom):
            marcar("doble_extension", f"Doble extensión: {nom}")

    # Primer correo de una dirección desconocida que además pide cambiar o hacer un pago
    if perfil["primer_contacto"] and {k for k, _ in hallazgos} & {"fraude_pago"}:
        marcar("contacto_nuevo", "Primer correo de esta dirección en tu historial y pide cambiar o hacer un pago")

    # Puntaje (cada regla cuenta una sola vez)
    auth_ok = "dmarc=pass" in auth or ("dkim=pass" in auth and "spf=pass" in auth)
    confiable = auth_ok and dominio_base(dom_from) in DOMINIOS_CONFIABLES
    comprometida = False
    if confiable and len({k for k, _ in hallazgos} & SENALES_CONTENIDO) >= 4:
        confiable, comprometida = False, True  # una cuenta de confianza que escribe como phishing: posible cuenta hackeada
    if confiable:  # remitente conocido y autenticado: solo señales graves
        hallazgos = [(k, d) for k, d in hallazgos if k in RELEVANTES_CONFIABLE]
    claves = {k for k, _ in hallazgos}
    puntaje = min(100, sum(PUNTOS[k] for k in claves))
    if not (claves - SOLO_TEXTO):  # el lenguaje solo (urgencia/claves) no basta
        puntaje = min(puntaje, UMBRAL_SOSPECHOSO - 1)
    detalles = {}
    for k, texto_h in hallazgos:
        detalles.setdefault(k, texto_h)
    desglose = sorted(({"clave": k, "puntos": PUNTOS[k], "detalle": detalles[k]} for k in claves),
                      key=lambda x: -x["puntos"])  # por qué sube el puntaje, señal por señal
    if puntaje >= UMBRAL_PHISHING:
        veredicto = "PHISHING"
    elif puntaje >= UMBRAL_SOSPECHOSO:
        veredicto = "SOSPECHOSO"
    else:
        veredicto = "LEGÍTIMO"

    playbook = list(PLAYBOOK[veredicto])
    if "fraude_pago" in claves and veredicto != "LEGÍTIMO":
        playbook = PLAYBOOK_PAGO + playbook

    return {
        "archivo": nombre_archivo, "id": nombre_archivo, "nombre": nombre, "remitente": remitente, "asunto": asunto,
        "puntaje": puntaje, "veredicto": veredicto,
        "hallazgos": [d for _, d in hallazgos], "claves": sorted(claves), "playbook": playbook,
        "perfil": perfil,
        "desglose": desglose, "puntaje_bruto": sum(PUNTOS[k] for k in claves),
        "enlaces": lista_enlaces[:15], "forense": informe,
        "nota": ("Remitente de confianza con autenticación válida" if confiable else
                 "Cuenta de confianza con señales de phishing: posible cuenta comprometida" if comprometida else ""),
    }

# ---------------- Respuesta automática y reportes ----------------
def responder(resultado, ruta, carpeta_cuarentena):
    """Acción automatizada del playbook: cuarentena (copia) si no es legítimo."""
    if resultado["veredicto"] != "LEGÍTIMO":
        carpeta_cuarentena.mkdir(exist_ok=True)
        shutil.copy2(ruta, carpeta_cuarentena / Path(ruta).name)
        resultado["accion_automatica"] = "Copiado a cuarentena/"
        resultado["acciones"] = ["Copia de evidencia guardada en cuarentena/."]
    else:
        resultado["accion_automatica"] = "Ninguna"
        resultado["acciones"] = []

def imprimir(r):
    icono = {"PHISHING": "🔴", "SOSPECHOSO": "🟠", "LEGÍTIMO": "🟢"}[r["veredicto"]]
    print(f"\n{icono} {r['archivo']}  →  {r['veredicto']} (puntaje {r['puntaje']}/100)")
    print(f"   De: {r['remitente']} | Asunto: {r['asunto']}")
    if r.get("nota"):
        print(f"   ({r['nota']})")
    for h in r["hallazgos"]:
        print(f"   - {h}")
    print(f"   Acción automática: {r['accion_automatica']}")


ENCABEZADOS_EXCEL = ["Correo", "Nombre", "Asunto", "¿Es sospechoso?"]
COLUMNAS_OCULTAS = {"E": "ID", "F": "Detalle"}  # ID evita repetir correos; Detalle = Phishing/Sospechoso/Legítimo


def _limpio(valor, maximo=300):
    """Quita caracteres de control (rompen el Excel) y limita el largo."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(valor or ""))[:maximo]


def _celda_texto(ws, fila, col, valor):
    """Escribe SIEMPRE como texto: un asunto que empiece con '=' no debe ejecutarse como fórmula."""
    c = ws.cell(row=fila, column=col, value=_limpio(valor))
    c.data_type = "s"
    return c


def _hoja_resumen(wb):
    """Hoja 'Resumen': indicadores con fórmulas (se actualizan solos) y dos gráficos."""
    from openpyxl.chart import BarChart, PieChart, Reference
    from openpyxl.chart.label import DataLabelList
    from openpyxl.chart.series import DataPoint
    from openpyxl.styles import Alignment, Font, PatternFill

    if "Resumen" in wb.sheetnames:  # openpyxl no conserva los gráficos al abrir: se vuelve a crear
        del wb["Resumen"]
    rs = wb.create_sheet("Resumen")
    f = lambda **k: Font(name="Calibri", size=k.pop("size", 11), **k)

    rs["A1"], rs["A1"].font = "Resumen de correos analizados", f(size=16, bold=True, color="0F2B46")
    for celda, texto in (("A3", "Indicador"), ("B3", "Cantidad")):
        rs[celda], rs[celda].font = texto, f(bold=True, color="FFFFFF")
        rs[celda].fill = PatternFill("solid", fgColor="0F2B46")
        rs[celda].alignment = Alignment(horizontal="center")
    filas = [
        ("Total de correos analizados", "=COUNTA(Correos!A:A)-1"),
        ("Sospechosos (Sí)", '=COUNTIF(Correos!D:D,"Sí")'),
        ("Legítimos (No)", '=COUNTIF(Correos!D:D,"No")'),
        ("% de sospechosos", "=IFERROR(B5/B4,0)"),
    ]
    for k, (texto, formula) in enumerate(filas, start=4):
        rs[f"A{k}"], rs[f"B{k}"] = texto, formula
        rs[f"A{k}"].font = rs[f"B{k}"].font = f()
    rs["B7"].number_format = "0.0%"

    rs["A9"], rs["A9"].font = "Detalle de los sospechosos", f(bold=True)
    rs["A10"], rs["B10"] = "Phishing", '=COUNTIF(Correos!F:F,"Phishing")'
    rs["A11"], rs["B11"] = "Sospechoso", '=COUNTIF(Correos!F:F,"Sospechoso")'
    for celda in ("A10", "B10", "A11", "B11"):
        rs[celda].font = f()
    rs["A12"] = "El detalle cuenta solo los correos registrados con esta versión del bot."
    rs["A12"].font = f(size=8, italic=True, color="7F7F7F")
    rs.column_dimensions["A"].width = 32
    rs.column_dimensions["B"].width = 12
    rs.page_setup.orientation = "landscape"  # al imprimir: tabla y gráficos en una hoja
    rs.page_setup.fitToWidth, rs.page_setup.fitToHeight = 1, 1
    rs.sheet_properties.pageSetUpPr.fitToPage = True

    pastel = PieChart()
    pastel.title = "Correos sospechosos vs. legítimos"
    pastel.add_data(Reference(rs, min_col=2, min_row=5, max_row=6))
    pastel.set_categories(Reference(rs, min_col=1, min_row=5, max_row=6))
    for idx, color in enumerate(("DC2626", "16A34A")):
        pt = DataPoint(idx=idx)
        pt.graphicalProperties.solidFill = color
        pastel.series[0].dPt.append(pt)
    pastel.dataLabels = DataLabelList()
    pastel.dataLabels.showVal = True
    pastel.dataLabels.showPercent = False
    pastel.dataLabels.showSerName = pastel.dataLabels.showCatName = False
    pastel.dataLabels.showLegendKey = pastel.dataLabels.showLeaderLines = False
    pastel.height, pastel.width = 8, 12
    rs.add_chart(pastel, "D3")

    barras = BarChart()
    barras.type = "col"
    barras.title = "Sospechosos por tipo"
    barras.add_data(Reference(rs, min_col=2, min_row=10, max_row=11))
    barras.set_categories(Reference(rs, min_col=1, min_row=10, max_row=11))
    barras.legend = None
    barras.y_axis.majorGridlines = None
    barras.y_axis.delete = barras.x_axis.delete = False
    for idx, color in enumerate(("DC2626", "F59E0B")):
        pt = DataPoint(idx=idx)
        pt.graphicalProperties.solidFill = color
        barras.series[0].dPt.append(pt)
    barras.dataLabels = DataLabelList()
    barras.dataLabels.showVal = True
    barras.dataLabels.showSerName = barras.dataLabels.showCatName = False
    barras.dataLabels.showLegendKey = barras.dataLabels.showPercent = False
    barras.height, barras.width = 8, 12
    rs.add_chart(barras, "D20")


def _pendientes(ruta):
    """Filas que no se pudieron guardar porque el Excel estaba abierto."""
    if not ruta.exists():
        return []
    filas = []
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        try:
            filas.append(json.loads(linea))
        except ValueError:
            pass
    return filas


def exportar_excel(resultados, ruta):
    """Agrega los correos analizados a una tabla de Excel: Correo | Nombre | Asunto | ¿Es sospechoso?
    Los correos ya registrados (misma columna oculta ID) no se repiten. Incluye una hoja 'Resumen'."""
    try:
        from openpyxl import Workbook, load_workbook
        from openpyxl.formatting.rule import CellIsRule
        from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    except ImportError:
        print("⚠️  Para generar el Excel instala openpyxl:  pip install openpyxl")
        return
    ruta = Path(ruta)
    ruta.parent.mkdir(exist_ok=True)
    ruta_pend = ruta.with_name("excel_pendiente.jsonl")
    resultados = _pendientes(ruta_pend) + list(resultados)

    if not ruta.exists():
        wb = Workbook()
        ws = wb.active
        ws.title = "Correos"
        for i, t in enumerate(ENCABEZADOS_EXCEL, 1):
            _celda_texto(ws, 1, i, t)
        for col, ancho in zip("ABCD", (38, 30, 70, 18)):
            ws.column_dimensions[col].width = ancho
        ws.freeze_panes = "A2"
        ws.page_setup.orientation = "landscape"  # al imprimir: todas las columnas en una hoja
        ws.page_setup.fitToWidth, ws.page_setup.fitToHeight = 1, 0
        ws.sheet_properties.pageSetUpPr.fitToPage = True
        ws.conditional_formatting.add("D2:D100000", CellIsRule(
            operator="equal", formula=['"Sí"'], fill=PatternFill("solid", bgColor="FEE2E2")))
        ws.conditional_formatting.add("D2:D100000", CellIsRule(
            operator="equal", formula=['"No"'], fill=PatternFill("solid", bgColor="DCFCE7")))
    else:
        wb = load_workbook(ruta)
        ws = wb["Correos"] if "Correos" in wb.sheetnames else wb.worksheets[0]
    for col, titulo in COLUMNAS_OCULTAS.items():  # también migra archivos de versiones anteriores
        if ws[f"{col}1"].value != titulo:
            _celda_texto(ws, 1, ord(col) - 64, titulo)
        ws.column_dimensions[col].hidden = True
    ids = {c.value for c in ws["E"][1:] if c.value}

    agregados = 0
    for r in resultados:
        clave = r.get("id", r["archivo"])
        if clave in ids:
            continue
        fila = ws.max_row + 1
        sospechoso = "No" if r["veredicto"] == "LEGÍTIMO" else "Sí"
        detalle = {"PHISHING": "Phishing", "SOSPECHOSO": "Sospechoso"}.get(r["veredicto"], "Legítimo")
        for col, v in enumerate([r["remitente"], r.get("nombre") or "(sin nombre)",
                                 r["asunto"], sospechoso, clave, detalle], 1):
            _celda_texto(ws, fila, col, v)
        ids.add(clave)
        agregados += 1

    borde = Border(*(Side(style="thin", color="E2E8F0"),) * 4)
    for fila in ws.iter_rows(min_row=1, max_col=4):
        for c in fila:
            c.border = borde
            if c.row == 1:
                c.font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
                c.fill = PatternFill("solid", fgColor="0F2B46")
                c.alignment = Alignment(horizontal="center", vertical="center")
            else:
                c.font = Font(name="Calibri", size=10, bold=(c.column == 4))
                c.alignment = Alignment(horizontal="center" if c.column == 4 else "left",
                                        vertical="center")
    ws.row_dimensions[1].height = 26
    for n in range(2, ws.max_row + 1):
        ws.row_dimensions[n].height = 20
    ws.auto_filter.ref = f"A1:D{ws.max_row}"
    _hoja_resumen(wb)
    wb.active = 0

    try:
        wb.save(ruta)
        if ruta_pend.exists():
            ruta_pend.unlink()
        print(f"Excel actualizado: reportes/{ruta.name} ({agregados} fila(s) nueva(s))")
    except PermissionError:  # el Excel está abierto en Windows: se guardan las filas para el siguiente intento
        with open(ruta_pend, "w", encoding="utf-8") as f:
            for r in resultados:
                f.write(json.dumps({k: r.get(k) for k in
                                    ("id", "archivo", "nombre", "remitente", "asunto", "veredicto")},
                                   ensure_ascii=False) + "\n")
        print(f"⚠️  {ruta.name} está abierto en Excel. Las filas quedan pendientes y se agregarán "
              "en la próxima ejecución, cuando lo cierres.")


def _md(texto):
    """Texto seguro para una celda de tabla Markdown."""
    return " ".join(str(texto or "").split()).replace("|", "/")[:90]


def guardar_reportes(resultados, carpeta):
    carpeta.mkdir(exist_ok=True)
    marca = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(carpeta / "reporte.json", "w", encoding="utf-8") as f:
        json.dump({"fecha": marca, "resultados": resultados}, f, ensure_ascii=False, indent=2)
    iconos = {"PHISHING": "🔴", "SOSPECHOSO": "🟠", "LEGÍTIMO": "🟢"}
    cuenta = {v: sum(r["veredicto"] == v for r in resultados) for v in iconos}
    lineas = ["# 🛡 Reporte de análisis de correos", "",
              f"**Fecha:** {marca}  ",
              f"**Correos analizados:** {len(resultados)}", "",
              "| 🔴 Phishing | 🟠 Sospechosos | 🟢 Legítimos |",
              "|:---:|:---:|:---:|",
              f"| {cuenta['PHISHING']} | {cuenta['SOSPECHOSO']} | {cuenta['LEGÍTIMO']} |", "",
              "## Resumen", "",
              "| Estado | Puntaje | Remitente | Asunto |",
              "|---|:---:|---|---|"]
    for r in resultados:
        lineas.append(f"| {iconos.get(r['veredicto'], '')} {r['veredicto']} | {r['puntaje']}/100 | "
                      f"{_md(r['remitente'])} | {_md(r['asunto'])} |")
    lineas += ["", "## Detalle por correo", ""]
    for r in resultados:
        lineas.append(f"### {iconos.get(r['veredicto'], '')} {r['archivo']} — {r['veredicto']} ({r['puntaje']}/100)")
        lineas.append("")
        lineas.append(f"- **Remitente:** {r['remitente']}")
        lineas.append(f"- **Asunto:** {r['asunto']}")
        if r.get("nota"):
            lineas.append(f"- **Nota:** {r['nota']}")
        if r["hallazgos"]:
            lineas.append("- **Hallazgos:**")
            lineas += [f"  - {h}" for h in r["hallazgos"]]
        if r["veredicto"] != "LEGÍTIMO" and r["playbook"]:
            lineas += ["", "**Playbook de respuesta:**", ""]
            lineas += [f"{n}. {p}" for n, p in enumerate(r["playbook"], 1)]
        lineas += ["", "---", ""]
    (carpeta / "reporte.md").write_text("\n".join(lineas), encoding="utf-8")
    exportar_excel(resultados, carpeta / "reporte_correos.xlsx")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    destino = Path(sys.argv[1])
    archivos = sorted(destino.glob("*.eml")) if destino.is_dir() else [destino]
    if not archivos:
        print("No se encontraron archivos .eml")
        sys.exit(1)
    base = configuracion.BASE
    resultados = []
    for a in archivos:
        try:
            r = analizar(a)
            responder(r, a, base / "cuarentena")
            resultados.append(r)
            imprimir(r)
        except Exception as e:
            print(f"\n⚠️  No se pudo analizar {a.name}: {e}")
    guardar_reportes(resultados, base / "reportes")
    cuenta = {v: sum(r["veredicto"] == v for r in resultados) for v in PLAYBOOK}
    print("\n" + "=" * 52)
    print(f"  Analizados: {len(resultados)}   🔴 Phishing: {cuenta.get('PHISHING', 0)}   "
          f"🟠 Sospechosos: {cuenta.get('SOSPECHOSO', 0)}   🟢 Legítimos: {cuenta.get('LEGÍTIMO', 0)}")
    print("=" * 52)
    print("Reportes guardados en reportes/ (reporte.json, reporte.md y reporte_correos.xlsx)")

if __name__ == "__main__":
    main()
