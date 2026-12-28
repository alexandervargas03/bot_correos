"""
Informes profesionales: PDF y Excel con estadísticas, amenazas, fechas, tipos de ataque (MITRE ATT&CK),
dominios más peligrosos, acciones del bot y seguimiento de cada incidente.

    reportes.generar(base)  ->  {"pdf": Path|None, "excel": Path, "html": Path|None}

El PDF usa la librería reportlab; si no está instalada se genera un informe HTML que se puede
imprimir como PDF desde el navegador.
"""
import html as _html
from datetime import datetime, timedelta
from pathlib import Path

import clasificacion
import historial
import respuesta_automatica as ra

AZUL, ACENTO, ROJO, NARANJA, VERDE, GRIS = "0F2B46", "2563EB", "DC2626", "F59E0B", "16A34A", "64748B"
RECOMENDACIONES = [
    "Activa la verificación en dos pasos en todas las cuentas de correo de la empresa.",
    "Capacita al personal: nadie debe dar claves ni datos de tarjeta por correo, aunque parezca urgente.",
    "Ante una factura u orden de compra inesperada, confirma por teléfono con el proveedor antes de pagar.",
    "Agrega a «dominios_confiables.txt» a tus proveedores y clientes habituales para reducir falsas alarmas.",
    "Revisa semanalmente los incidentes abiertos y registra su resolución en el Centro de respuesta.",
]


def recolectar(base, dias=30):
    """Reúne los datos del informe: registros del período, resumen, estadísticas y seguimiento."""
    desde = (datetime.now() - timedelta(days=dias)).date()
    todos = historial.cargar(base, 5000)
    registros = [r for r in todos if (historial._fecha(r) or desde) >= desde]
    seguimiento = {ra.clave_incidente(i): i for i in ra.cargar_historial(base, 2000)}
    for r in registros:
        inc = seguimiento.get(str(r.get("id")))
        r["estado"] = (inc or {}).get("estado", "Abierto" if r["veredicto"] != "LEGÍTIMO" else "—")
    return {"dias": dias, "registros": registros, "resumen": historial.resumen(registros),
            "por_dia": historial.por_dia(registros, min(dias, 14)), "tipos": historial.por_tipo(registros, 8),
            "dominios": historial.top_dominios(registros, 8),
            "amenazas": [r for r in registros if r["veredicto"] != "LEGÍTIMO"][::-1],
            "generado": f"{datetime.now():%d/%m/%Y %H:%M}"}


def _tipo_texto(r):
    return ", ".join(t["nombre"] for t in r.get("tipos", [])) or "—"


# ---------------------------------------------------------------- PDF
def generar_pdf(datos, destino):
    from reportlab.graphics.charts.barcharts import HorizontalBarChart, VerticalBarChart
    from reportlab.graphics.shapes import Drawing, String
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    hx = colors.HexColor
    estilos = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=estilos["Heading1"], textColor=hx("#" + AZUL), fontSize=16, spaceBefore=14, spaceAfter=6)
    normal = ParagraphStyle("n", parent=estilos["Normal"], fontSize=9.5, leading=13)
    chico = ParagraphStyle("c", parent=normal, fontSize=8, leading=10)
    gris = ParagraphStyle("g", parent=normal, textColor=hx("#" + GRIS))
    r = datos["resumen"]

    def pagina(lienzo, doc):
        w, h = A4
        lienzo.saveState()
        lienzo.setFillColor(hx("#" + AZUL))
        lienzo.rect(0, h - 1.5 * cm, w, 1.5 * cm, stroke=0, fill=1)
        lienzo.setFillColor(colors.white)
        lienzo.setFont("Helvetica-Bold", 11)
        lienzo.drawString(1.8 * cm, h - 0.95 * cm, "Detector de correos sospechosos  |  Informe de seguridad")
        lienzo.setFont("Helvetica", 8)
        lienzo.setFillColor(hx("#" + GRIS))
        lienzo.drawString(1.8 * cm, 1 * cm, f"Generado el {datos['generado']}")
        lienzo.drawRightString(w - 1.8 * cm, 1 * cm, f"Página {doc.page}")
        lienzo.restoreState()

    def tabla(filas, anchos, cabecera=True, alinear=None):
        t = Table(filas, colWidths=anchos, repeatRows=1 if cabecera else 0)
        est = [("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP"),
               ("GRID", (0, 0), (-1, -1), 0.25, hx("#E2E8F0")),
               ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, hx("#F8FAFC")]),
               ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
        if cabecera:
            est += [("BACKGROUND", (0, 0), (-1, 0), hx("#" + AZUL)), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]
        t.setStyle(TableStyle(est + (alinear or [])))
        return t

    doc = SimpleDocTemplate(str(destino), pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm,
                            topMargin=2.3 * cm, bottomMargin=1.7 * cm, title="Informe de seguridad de correo")
    ancho = A4[0] - 3.6 * cm
    el = [Spacer(1, 4), Paragraph("Informe de seguridad de correo electrónico", ParagraphStyle(
        "t", parent=estilos["Title"], textColor=hx("#" + AZUL), alignment=0, fontSize=22, spaceAfter=2)),
        Paragraph(f"Período analizado: últimos {datos['dias']} días  ·  Generado el {datos['generado']}", gris),
        Spacer(1, 10)]

    # indicadores
    kp = [("Correos analizados", r["total"], ACENTO), ("Phishing", r["phishing"], ROJO),
          ("Sospechosos", r["sospechoso"], NARANJA), ("Legítimos", r["legitimo"], VERDE),
          ("Contenidos por el bot", r["contenidos"], "7C3AED")]
    celdas = [[Paragraph(f'<font size="20" color="#{c}"><b>{v}</b></font>', ParagraphStyle("k", alignment=1, leading=24)) for _, v, c in kp],
              [Paragraph(f'<font size="7.5" color="#{GRIS}">{n}</font>', ParagraphStyle("kk", alignment=1)) for n, _, _ in kp]]
    k = Table(celdas, colWidths=[ancho / 5] * 5)
    k.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, hx("#E2E8F0")), ("INNERGRID", (0, 0), (-1, -1), 0.5, hx("#E2E8F0")),
                           ("BACKGROUND", (0, 0), (-1, -1), hx("#F8FAFC")), ("TOPPADDING", (0, 0), (-1, 0), 10),
                           ("BOTTOMPADDING", (0, 1), (-1, 1), 8)]))
    el.append(k)
    riesgo = (100 * (r["phishing"] + r["sospechoso"]) / r["total"]) if r["total"] else 0
    el += [Spacer(1, 8), Paragraph(
        f"De {r['total']} correos analizados, <b>{r['phishing'] + r['sospechoso']}</b> presentaron señales de riesgo "
        f"(<b>{riesgo:.0f}%</b>). El bot contuvo automáticamente <b>{r['contenidos']}</b> y bloqueó "
        f"<b>{r['bloqueados']}</b> dominio(s) de phishing confirmado.", normal)]

    # actividad por día
    el.append(Paragraph("Actividad por día", h1))
    dias = datos["por_dia"]
    d = Drawing(ancho, 175)
    bc = VerticalBarChart()
    bc.x, bc.y, bc.width, bc.height = 28, 28, ancho - 40, 120
    bc.data = [[x["legitimo"] for x in dias], [x["sospechoso"] for x in dias], [x["phishing"] for x in dias]]
    bc.categoryAxis.categoryNames = [x["etiqueta"] for x in dias]
    bc.categoryAxis.style = "stacked"
    bc.categoryAxis.labels.fontSize = 7
    bc.valueAxis.labels.fontSize = 7
    bc.valueAxis.valueMin = 0
    bc.valueAxis.visibleGrid = 1
    bc.valueAxis.gridStrokeColor = hx("#E2E8F0")
    for i, c in enumerate((VERDE, NARANJA, ROJO)):
        bc.bars[i].fillColor = hx("#" + c)
        bc.bars[i].strokeColor = None
    d.add(bc)
    for i, (n, c) in enumerate((("Legítimos", VERDE), ("Sospechosos", NARANJA), ("Phishing", ROJO))):
        d.add(String(ancho - 230 + i * 80, 162, "■ " + n, fontSize=8, fontName="Helvetica", fillColor=hx("#" + c)))
    el.append(d)

    # tipos de amenaza
    el.append(Paragraph("Tipos de amenaza (marco MITRE ATT&amp;CK)", h1))
    if datos["tipos"]:
        filas = [["Tipo de amenaza", "Técnica MITRE", "Correos"]]
        for nombre, _, mitre, cantidad in datos["tipos"]:
            filas.append([nombre, f"{mitre} · {clasificacion.NOMBRES_MITRE.get(mitre, '')}" if mitre else "—", cantidad])
        el.append(tabla(filas, [ancho * 0.4, ancho * 0.45, ancho * 0.15], alinear=[("ALIGN", (2, 0), (2, -1), "CENTER")]))
    else:
        el.append(Paragraph("No se detectaron amenazas en el período.", gris))

    # dominios
    el.append(Paragraph("Dominios más peligrosos", h1))
    if datos["dominios"]:
        filas = [["Dominio", "Correos de riesgo", "Riesgo máximo"]] + [[dom, c, f"{m}/100"] for dom, c, m in datos["dominios"]]
        el.append(tabla(filas, [ancho * 0.5, ancho * 0.25, ancho * 0.25],
                        alinear=[("ALIGN", (1, 0), (-1, -1), "CENTER")]))
    else:
        el.append(Paragraph("Sin dominios de riesgo en el período.", gris))

    # amenazas
    el.append(Paragraph("Amenazas detectadas", h1))
    if datos["amenazas"]:
        filas = [["Fecha", "Remitente / Asunto", "Riesgo", "Tipo de amenaza", "Estado"]]
        for a in datos["amenazas"][:40]:
            filas.append([str(a.get("fecha", ""))[:16],
                          Paragraph(f"<b>{_html.escape(a['remitente'][:45])}</b><br/>{_html.escape(a['asunto'][:70])}", chico),
                          f"{a['puntaje']}", Paragraph(_html.escape(_tipo_texto(a)), chico), a.get("estado", "Abierto")])
        el.append(tabla(filas, [ancho * 0.16, ancho * 0.36, ancho * 0.08, ancho * 0.26, ancho * 0.14],
                        alinear=[("ALIGN", (2, 0), (2, -1), "CENTER")]))
        if len(datos["amenazas"]) > 40:
            el.append(Paragraph(f"…y {len(datos['amenazas']) - 40} más (ver el Excel del informe).", gris))
    else:
        el.append(Paragraph("No se detectaron amenazas en el período.", gris))

    el.append(Paragraph("Recomendaciones", h1))
    for t in RECOMENDACIONES:
        el.append(Paragraph("•  " + t, normal))
    doc.build(el, onFirstPage=pagina, onLaterPages=pagina)
    return Path(destino)


# ---------------------------------------------------------------- Excel
def generar_excel(datos, destino):
    from openpyxl import Workbook
    from openpyxl.chart import BarChart, Reference
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

    borde = Border(*(Side(style="thin", color="E2E8F0"),) * 4)
    cab_fill = PatternFill("solid", fgColor=AZUL)
    fills = {"PHISHING": PatternFill("solid", bgColor="FEE2E2", fgColor="FEE2E2"),
             "SOSPECHOSO": PatternFill("solid", bgColor="FEF3C7", fgColor="FEF3C7"),
             "LEGÍTIMO": PatternFill("solid", bgColor="DCFCE7", fgColor="DCFCE7")}

    def cabecera(ws, fila, titulos):
        for c, t in enumerate(titulos, 1):
            x = ws.cell(row=fila, column=c, value=t)
            x.font, x.fill = Font(name="Calibri", bold=True, color="FFFFFF"), cab_fill
            x.alignment, x.border = Alignment(horizontal="center", vertical="center"), borde

    wb = Workbook()
    ws = wb.active
    ws.title = "Resumen"
    ws["A1"] = "Informe de seguridad de correo electrónico"
    ws["A1"].font = Font(name="Calibri", size=16, bold=True, color=AZUL)
    ws["A2"] = f"Últimos {datos['dias']} días · generado el {datos['generado']}"
    ws["A2"].font = Font(name="Calibri", color=GRIS)
    r = datos["resumen"]
    cabecera(ws, 4, ["Indicador", "Valor"])
    for i, (n, v) in enumerate((("Correos analizados", r["total"]), ("Phishing", r["phishing"]),
                                ("Sospechosos", r["sospechoso"]), ("Legítimos", r["legitimo"]),
                                ("Contenidos por el bot", r["contenidos"]), ("Dominios bloqueados", r["bloqueados"])), 5):
        ws.cell(row=i, column=1, value=n).border = borde
        ws.cell(row=i, column=2, value=v).border = borde
    cabecera(ws, 13, ["Día", "Legítimos", "Sospechosos", "Phishing"])
    for i, d in enumerate(datos["por_dia"], 14):
        for c, v in enumerate((d["etiqueta"], d["legitimo"], d["sospechoso"], d["phishing"]), 1):
            ws.cell(row=i, column=c, value=v).border = borde
    fin = 13 + len(datos["por_dia"])
    graf = BarChart()
    graf.type, graf.grouping, graf.overlap = "col", "stacked", 100
    graf.title, graf.height, graf.width = "Actividad por día", 8, 16
    graf.add_data(Reference(ws, min_col=2, max_col=4, min_row=13, max_row=fin), titles_from_data=True)
    graf.set_categories(Reference(ws, min_col=1, min_row=14, max_row=fin))
    for serie, color in zip(graf.series, (VERDE, NARANJA, ROJO)):
        serie.graphicalProperties.solidFill = color
    ws.add_chart(graf, "F4")
    fila = fin + 3
    cabecera(ws, fila, ["Tipo de amenaza", "Técnica MITRE", "Correos"])
    for i, (nombre, _, mitre, c) in enumerate(datos["tipos"], fila + 1):
        for col, v in enumerate((nombre, mitre or "—", c), 1):
            ws.cell(row=i, column=col, value=v).border = borde
    fila += len(datos["tipos"]) + 3
    cabecera(ws, fila, ["Dominio de riesgo", "Correos", "Riesgo máximo"])
    for i, (dom, c, m) in enumerate(datos["dominios"], fila + 1):
        for col, v in enumerate((dom, c, m), 1):
            ws.cell(row=i, column=col, value=v).border = borde
    for col, ancho in zip("ABCD", (30, 16, 16, 14)):
        ws.column_dimensions[col].width = ancho

    wa = wb.create_sheet("Amenazas")
    cabecera(wa, 1, ["Fecha", "Estado del correo", "Remitente", "Asunto", "Riesgo", "Tipo de amenaza",
                     "Acciones del bot", "Seguimiento"])
    for i, a in enumerate(datos["amenazas"], 2):
        valores = (a.get("fecha", ""), a["veredicto"], a["remitente"], a["asunto"], a["puntaje"], _tipo_texto(a),
                   " · ".join(a.get("acciones", [])) + (f" · Dominio {a['dominio']} bloqueado" if a.get("bloqueado") else ""),
                   a.get("estado", "Abierto"))
        for c, v in enumerate(valores, 1):
            x = wa.cell(row=i, column=c, value=v)
            x.border, x.alignment = borde, Alignment(vertical="top", wrap_text=c in (4, 6, 7))
            if c == 2:
                x.fill = fills[a["veredicto"]]
    for col, ancho in zip("ABCDEFGH", (17, 14, 32, 40, 8, 30, 46, 14)):
        wa.column_dimensions[col].width = ancho
    wa.freeze_panes = "A2"
    wa.auto_filter.ref = f"A1:H{max(wa.max_row, 2)}"

    wt = wb.create_sheet("Todos los correos")
    cabecera(wt, 1, ["Fecha", "Veredicto", "Remitente", "Asunto", "Riesgo"])
    for i, a in enumerate(reversed(datos["registros"]), 2):
        for c, v in enumerate((a.get("fecha", ""), a["veredicto"], a["remitente"], a["asunto"], a["puntaje"]), 1):
            x = wt.cell(row=i, column=c, value=v)
            x.border = borde
            if c == 2:
                x.fill = fills[a["veredicto"]]
    for col, ancho in zip("ABCDE", (17, 14, 34, 50, 8)):
        wt.column_dimensions[col].width = ancho
    wt.freeze_panes = "A2"
    wt.auto_filter.ref = f"A1:E{max(wt.max_row, 2)}"
    wb.save(destino)
    return Path(destino)


# ---------------------------------------------------------------- HTML (si no hay reportlab)
def generar_html(datos, destino):
    r = datos["resumen"]
    filas = "".join(
        f"<tr><td>{_html.escape(str(a.get('fecha', ''))[:16])}</td><td>{_html.escape(a['remitente'])}<br>"
        f"<small>{_html.escape(a['asunto'])}</small></td><td>{a['puntaje']}</td><td>{_html.escape(_tipo_texto(a))}</td>"
        f"<td>{_html.escape(a.get('estado', 'Abierto'))}</td></tr>" for a in datos["amenazas"][:100])
    Path(destino).write_text(f"""<!doctype html><html lang="es"><meta charset="utf-8"><title>Informe de seguridad</title>
<style>body{{font:14px Segoe UI,Arial;margin:30px;color:#1e293b}}h1{{color:#{AZUL}}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #e2e8f0;padding:6px;text-align:left}}th{{background:#{AZUL};color:#fff}}.k{{display:inline-block;margin:0 18px 12px 0}}
.k b{{font-size:26px;display:block}}</style><h1>Informe de seguridad de correo</h1>
<p>Últimos {datos['dias']} días · generado el {datos['generado']}</p>
<div class="k"><b>{r['total']}</b>Analizados</div><div class="k"><b style="color:#{ROJO}">{r['phishing']}</b>Phishing</div>
<div class="k"><b style="color:#{NARANJA}">{r['sospechoso']}</b>Sospechosos</div>
<div class="k"><b style="color:#{VERDE}">{r['legitimo']}</b>Legítimos</div><div class="k"><b>{r['contenidos']}</b>Contenidos</div>
<h2>Amenazas detectadas</h2><table><tr><th>Fecha</th><th>Remitente / asunto</th><th>Riesgo</th><th>Tipo</th><th>Estado</th></tr>{filas}</table>
<h2>Recomendaciones</h2><ul>{''.join('<li>' + _html.escape(t) + '</li>' for t in RECOMENDACIONES)}</ul></html>""",
                                 encoding="utf-8")
    return Path(destino)


def generar(base, dias=30):
    """Genera el informe del período en reportes/informes/. Devuelve las rutas creadas."""
    carpeta = Path(base) / "reportes" / "informes"
    carpeta.mkdir(parents=True, exist_ok=True)
    sello = f"{datetime.now():%Y%m%d_%H%M}"
    datos = recolectar(base, dias)
    resultado = {"pdf": None, "html": None, "excel": generar_excel(datos, carpeta / f"informe_{sello}.xlsx")}
    try:
        resultado["pdf"] = generar_pdf(datos, carpeta / f"informe_{sello}.pdf")
    except ImportError:
        resultado["html"] = generar_html(datos, carpeta / f"informe_{sello}.html")
    return resultado
