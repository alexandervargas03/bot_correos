"""Gráficos dibujados sobre Canvas con el tema oscuro de EmailShield Pro."""
import math
from tkinter import font as tkfont

from tema import AZUL, BORDE, CARD, FUENTE, MUTED, NARANJA, ROJO, TXT, VERDE, f, mezclar, rr

_ESCUDO = [(0.5, 0.0), (0.93, 0.15), (0.93, 0.52), (0.5, 1.0), (0.07, 0.52), (0.07, 0.15)]


def _puntos_escudo(cx, cy, w, h, escala=1.0):
    return [(cx + (px - 0.5) * w * escala, cy + (py - 0.5) * h * escala) for px, py in _ESCUDO]


def escudo(c, cx, cy, w, h, color, brillo=False, marca=True):
    """Escudo con marca de verificación; con brillo suave detrás."""
    if brillo:
        for k, t in ((1.34, 0.10), (1.20, 0.18), (1.08, 0.30)):
            pts = [v for p in _puntos_escudo(cx, cy, w, h, k) for v in p]
            c.create_polygon(pts, smooth=True, fill=mezclar(c.cget("bg"), color, t), outline="")
    ext = [v for p in _puntos_escudo(cx, cy, w, h) for v in p]
    c.create_polygon(ext, smooth=True, fill=mezclar(color, "#000000", 0.35), outline="")
    inte = [v for p in _puntos_escudo(cx, cy, w * 0.84, h * 0.86) for v in p]
    c.create_polygon(inte, smooth=True, fill=color, outline="")
    if marca:
        s = w / 100
        c.create_line(cx - 20 * s, cy + 1 * s, cx - 6 * s, cy + 15 * s, cx + 22 * s, cy - 15 * s, fill="white",
                      width=max(3, 7 * s), capstyle="round", joinstyle="round")


def logo(c, cx, cy, ancho):
    """Escudo azul con sobre, para el menú lateral."""
    h = ancho * 1.12
    for k, t in ((1.3, 0.12), (1.15, 0.22)):
        pts = [v for p in _puntos_escudo(cx, cy, ancho, h, k) for v in p]
        c.create_polygon(pts, smooth=True, fill=mezclar(c.cget("bg"), AZUL, t), outline="")
    ext = [v for p in _puntos_escudo(cx, cy, ancho, h) for v in p]
    c.create_polygon(ext, smooth=True, fill="#1747B8", outline="")
    inte = [v for p in _puntos_escudo(cx, cy, ancho * 0.86, h * 0.88) for v in p]
    c.create_polygon(inte, smooth=True, fill="#2F7BFF", outline="")
    e = ancho * 0.30
    rr(c, cx - e, cy - e * 0.62, cx + e, cy + e * 0.62, 4, fill="white", outline="")
    c.create_line(cx - e, cy - e * 0.50, cx, cy + e * 0.12, cx + e, cy - e * 0.50, fill="#2F7BFF", width=2.4,
                  joinstyle="round")


def minigrafico(c, valores, x1, y1, x2, y2, color, fondo):
    """Línea suave con área bajo la curva."""
    n = len(valores)
    if n < 2:
        return
    maximo = max(valores) or 1
    pts = []
    for i, v in enumerate(valores):
        pts.append((x1 + (x2 - x1) * i / (n - 1), y2 - (y2 - y1) * (v / maximo) * (0.92 if max(valores) else 0)))
    area = [x1, y2] + [v for p in pts for v in p] + [x2, y2]
    c.create_polygon(area, fill=mezclar(fondo, color, 0.22), outline="", smooth=False)
    c.create_line([v for p in pts for v in p], fill=color, width=2, smooth=True)


def dona(c, cx, cy, radio, grosor, partes, centro, sub):
    """partes: [(valor, color)]. Dibuja anillo con huecos entre segmentos y el texto central."""
    caja = (cx - radio, cy - radio, cx + radio, cy + radio)
    total = sum(v for v, _ in partes)
    c.create_oval(*caja, outline=mezclar(CARD, BORDE, 0.8), width=grosor)
    if total > 0:
        validas = [(v, col) for v, col in partes if v > 0]
        inicio = 90
        if len(validas) == 1:
            c.create_oval(*caja, outline=validas[0][1], width=grosor)
        else:
            hueco = 3
            for v, col in validas:
                ang = 360 * v / total
                c.create_arc(*caja, start=inicio - hueco / 2, extent=-(ang - hueco), style="arc",
                             outline=col, width=grosor)
                inicio -= ang
    c.create_text(cx, cy - 8, text=centro, fill="white", font=f(17, "bold"))
    c.create_text(cx, cy + 13, text=sub, fill=MUTED, font=f(8))


def _escala(maximo, marcas=4):
    maximo = max(maximo, 1)
    bruto = maximo / marcas
    pot = 10 ** math.floor(math.log10(bruto)) if bruto > 0 else 1
    for m in (1, 2, 2.5, 5, 10):
        if bruto <= m * pot:
            paso = m * pot
            break
    paso = max(1, round(paso)) if paso >= 1 else 1
    return paso, paso * marcas


def tendencia(c, dias):
    """Líneas de seguros (azul) y amenazas (rojo) en los últimos días."""
    c.delete("all")
    w, h = c.winfo_width(), c.winfo_height()
    if w < 120 or h < 80:
        return
    seguros = [d["legitimo"] for d in dias]
    amen = [d["sospechoso"] + d["phishing"] for d in dias]
    paso, tope = _escala(max(seguros + amen + [0]))
    izq, der, arr, aba = 40, w - 16, 26, h - 26
    fnt = f(8)
    for i in range(5):
        y = aba - (aba - arr) * i / 4
        c.create_line(izq, y, der, y, fill=mezclar(CARD, BORDE, 0.7), dash=(2, 4))
        c.create_text(izq - 8, y, text=str(int(paso * i)), fill=MUTED, anchor="e", font=fnt)
    n = len(dias)
    xs = [izq + 18 + (der - izq - 36) * i / max(1, n - 1) for i in range(n)]
    for x, d in zip(xs, dias):
        c.create_text(x, aba + 14, text=d["etiqueta"].capitalize(), fill=MUTED, font=fnt)

    def ys(vals):
        return [aba - (aba - arr) * min(v, tope) / tope for v in vals]

    ya = ys(seguros)
    c.create_polygon([xs[0], aba] + [v for p in zip(xs, ya) for v in p] + [xs[-1], aba],
                     fill=mezclar(CARD, AZUL, 0.20), outline="")
    for vals, col, grosor in ((seguros, AZUL, 3), (amen, ROJO, 2.5)):
        yy = ys(vals)
        c.create_line([v for p in zip(xs, yy) for v in p], fill=col, width=grosor, smooth=True)
        for x, y in zip(xs, yy):
            c.create_oval(x - 4, y - 4, x + 4, y + 4, fill=col, outline=CARD, width=1.5)
    # leyenda
    x = der
    for texto, col in (("Amenazas", ROJO), ("Seguros", AZUL)):
        ancho = tkfont.Font(family=FUENTE, size=9).measure(texto)
        c.create_text(x, 10, text=texto, fill=TXT, anchor="e", font=f(9))
        c.create_oval(x - ancho - 16, 5, x - ancho - 8, 13, fill=col, outline="")
        x -= ancho + 30


def barras_dias(c, dias):
    c.delete("all")
    w, h = c.winfo_width(), c.winfo_height()
    maximo = max([d["legitimo"] + d["sospechoso"] + d["phishing"] for d in dias] + [0])
    if maximo == 0 or w < 100:
        c.create_text(max(w, 200) / 2, max(h, 100) / 2, text="Sin datos todavía", fill=MUTED, font=f(10))
        return
    base, alto = h - 24, h - 56
    paso = (w - 20) / len(dias)
    for n, d in enumerate(dias):
        x0, x1 = 10 + n * paso + paso * 0.2, 10 + (n + 1) * paso - paso * 0.2
        y = base
        for clave, col in (("legitimo", VERDE), ("sospechoso", NARANJA), ("phishing", ROJO)):
            hh = alto * d[clave] / maximo
            if hh:
                rr(c, x0, y - hh, x1, y, 3, fill=col, outline="")
                y -= hh
        total = d["legitimo"] + d["sospechoso"] + d["phishing"]
        if total:
            c.create_text((x0 + x1) / 2, y - 9, text=str(total), fill=TXT, font=f(9, "bold"))
        c.create_text((x0 + x1) / 2, base + 13, text=d["etiqueta"].capitalize(), fill=MUTED, font=f(9))


def barras_h(c, filas, color_fn, vacio="Sin datos todavía"):
    """filas: [(etiqueta, cantidad, extra)]. Barras horizontales con etiqueta y cifra."""
    c.delete("all")
    w, h = c.winfo_width(), c.winfo_height()
    if not filas:
        c.create_text(max(w, 200) / 2, max(h, 100) / 2, text=vacio, fill=MUTED, font=f(10))
        return
    maximo = max(fl[1] for fl in filas)
    x_barra, x_fin = min(210, w * 0.45), w - 40
    fnt = tkfont.Font(family=FUENTE, size=9)
    paso = max(28, min(46, (h - 24) / len(filas)))
    for n, (nombre, cant, extra) in enumerate(filas):
        y = 20 + n * paso
        c.create_text(4, y, anchor="w", fill=TXT, font=fnt, text=nombre if fnt.measure(nombre) < x_barra - 14 else
                      nombre[:int(len(nombre) * (x_barra - 14) / max(1, fnt.measure(nombre))) - 1] + "…")
        rr(c, x_barra, y - 6, x_fin, y + 6, 6, fill=mezclar(CARD, BORDE, 0.7), outline="")
        rr(c, x_barra, y - 6, x_barra + max(12, (x_fin - x_barra) * cant / maximo), y + 6, 6, fill=color_fn(extra),
           outline="")
        c.create_text(x_fin + 8, y, anchor="w", text=str(cant), fill="white", font=f(9, "bold"))
