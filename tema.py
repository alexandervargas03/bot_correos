"""
Tema visual de EmailShield Pro: paleta oscura, tipografía y componentes (tarjetas redondeadas,
botones, menú lateral e indicadores). Solo dibuja; no contiene lógica del bot.
"""
import tkinter as tk
from tkinter import font as tkfont
from tkinter import ttk

# ------------------------------------------------------------------ paleta
BG, SIDE = "#0B1633", "#070F27"
CARD, CARD2, BORDE = "#101E42", "#172B5A", "#223B73"
TXT, MUTED, DIM = "#EAF1FF", "#8FA3CC", "#5F77A6"
AZUL, AZUL_H = "#2F7BFF", "#5A98FF"
ROJO, VERDE, NARANJA = "#FF4D5E", "#2ED47A", "#FFB020"
MORADO, CIAN = "#9B6BFF", "#35C2FF"
TINTE = {"azul": "#0F2A5E", "rojo": "#3B1429", "verde": "#0D3A32", "morado": "#2A2160"}
FUENTE = "Segoe UI"


def f(tam=10, peso="normal"):
    return (FUENTE, tam, peso)


def _rgb(h):
    h = h.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def mezclar(a, b, t):
    """Color entre a y b (t=0 → a, t=1 → b)."""
    ra, rb = _rgb(a), _rgb(b)
    return "#%02X%02X%02X" % tuple(round(x + (y - x) * t) for x, y in zip(ra, rb))


def fondo_pastilla(color):
    """Fondo oscuro suave para una pastilla del color dado."""
    return mezclar(CARD, color, 0.22)


def rr(c, x1, y1, x2, y2, r, **kw):
    """Rectángulo redondeado en un Canvas."""
    r = max(0, min(r, (x2 - x1) / 2, (y2 - y1) / 2))
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2, x2 - r, y2,
           x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return c.create_polygon(pts, smooth=True, **kw)


def pildora(c, x1, y1, x2, y2, fill, outline=""):
    """Pastilla totalmente redondeada con borde nítido (óvalos + rectángulo)."""
    r = (y2 - y1) / 2
    capas = ((x1, y1, x2, y2, outline),) if outline else ()
    for ax, ay, bx, by, col in capas + ((x1 + 1, y1 + 1, x2 - 1, y2 - 1, fill),):
        rr_ = (by - ay) / 2
        c.create_oval(ax, ay, ax + 2 * rr_, by, fill=col, outline="")
        c.create_oval(bx - 2 * rr_, ay, bx, by, fill=col, outline="")
        c.create_rectangle(ax + rr_, ay, bx - rr_, by, fill=col, outline="")
    return r


def pastilla(c, x, y, texto, color, ancho_min=0, tam=9, punto=True, ancla="w"):
    """Pastilla de estado (• Alto, • Malicioso…) con fondo suave. Devuelve su ancho."""
    fnt = tkfont.Font(family=FUENTE, size=tam, weight="bold")
    ancho = max(ancho_min, fnt.measure(texto) + (36 if punto else 24))
    alto = fnt.metrics("linespace") + 8
    x0 = x if ancla == "w" else x - ancho / 2
    pildora(c, x0, y - alto / 2, x0 + ancho, y + alto / 2, fondo_pastilla(color), mezclar(CARD, color, 0.55))
    if punto:
        c.create_oval(x0 + 11, y - 3.5, x0 + 18, y + 3.5, fill=color, outline="")
    c.create_text(x0 + (24 if punto else ancho / 2), y, text=texto, fill=color, font=fnt,
                  anchor="w" if punto else "center")
    return ancho


def recortar(texto, fnt, ancho):
    texto = str(texto)
    if fnt.measure(texto) <= ancho:
        return texto
    while texto and fnt.measure(texto + "…") > ancho:
        texto = texto[:-1]
    return texto + "…"


# ------------------------------------------------------------------ estilos ttk
def aplicar_estilos(raiz):
    raiz.configure(bg=BG)
    st = ttk.Style(raiz)
    try:
        st.theme_use("clam")
    except tk.TclError:
        pass
    base = f(10)
    st.configure(".", background=CARD, foreground=TXT, font=base, bordercolor=BORDE,
                 lightcolor=CARD, darkcolor=CARD, focuscolor=CARD, troughcolor=BG)
    st.configure("TFrame", background=CARD)
    st.configure("TLabel", background=CARD, foreground=TXT)
    for w in ("TCheckbutton", "TRadiobutton"):
        st.configure(w, background=CARD, foreground=TXT, indicatorbackground=CARD2, indicatorforeground="white",
                     indicatorcolor=CARD2, indicatormargin=(0, 0, 8, 0), padding=3)
        st.map(w, background=[("active", CARD)], foreground=[("disabled", DIM)],
               indicatorbackground=[("disabled", CARD), ("pressed", AZUL_H), ("selected", AZUL)],
               indicatorcolor=[("disabled", CARD), ("pressed", AZUL_H), ("selected", AZUL)],
               indicatorforeground=[("disabled", DIM)])
    for w in ("TEntry", "TSpinbox", "TCombobox"):
        st.configure(w, fieldbackground=CARD2, foreground=TXT, insertcolor=TXT, bordercolor=BORDE,
                     arrowcolor=MUTED, padding=5, selectbackground=AZUL, selectforeground="white")
    st.map("TCombobox", fieldbackground=[("readonly", CARD2)], foreground=[("readonly", TXT)],
           selectbackground=[("readonly", CARD2)], selectforeground=[("readonly", TXT)])
    raiz.option_add("*TCombobox*Listbox.background", CARD2)
    raiz.option_add("*TCombobox*Listbox.foreground", TXT)
    raiz.option_add("*TCombobox*Listbox.selectBackground", AZUL)
    raiz.option_add("*TCombobox*Listbox.selectForeground", "white")
    # tabla
    st.configure("Treeview", rowheight=36, font=base, background=CARD, fieldbackground=CARD,
                 foreground=TXT, borderwidth=0, relief="flat")
    st.configure("Treeview.Heading", font=f(10, "bold"), background="#16285A", foreground=TXT,
                 relief="flat", padding=(10, 9), borderwidth=0)
    st.map("Treeview.Heading", background=[("active", "#1C3470")])
    st.map("Treeview", background=[("selected", "#1D3C86")], foreground=[("selected", "white")])
    st.configure("Vertical.TScrollbar", background=CARD2, troughcolor=CARD, borderwidth=0,
                 arrowcolor=MUTED, relief="flat")
    st.map("Vertical.TScrollbar", background=[("active", BORDE)])


# ------------------------------------------------------------------ componentes
class Tarjeta(tk.Canvas):
    """Tarjeta redondeada. Los widgets hijos se colocan en `.cuerpo`."""

    def __init__(self, padre, bg=CARD, borde=BORDE, radio=16, pad=16, **kw):
        super().__init__(padre, bg=padre.cget("bg"), highlightthickness=0, bd=0, **kw)
        self._bg, self._borde, self._r, self._pad = bg, borde, radio, pad
        self.cuerpo = tk.Frame(self, bg=bg)
        self._ventana = self.create_window(pad, pad, window=self.cuerpo, anchor="nw")
        self.bind("<Configure>", self._ajustar)
        self.cuerpo.bind("<Configure>", self._pedir_tamano)

    def _pedir_tamano(self, _e=None):
        p = self._pad
        self.configure(width=self.cuerpo.winfo_reqwidth() + 2 * p, height=self.cuerpo.winfo_reqheight() + 2 * p)

    def _ajustar(self, e):
        p = self._pad
        self.itemconfigure(self._ventana, width=max(1, e.width - 2 * p), height=max(1, e.height - 2 * p))
        self.delete("fondo")
        rr(self, 1, 1, e.width - 1, e.height - 1, self._r, fill=self._bg, outline=self._borde, tags="fondo")
        self.tag_lower("fondo")


class Boton(tk.Canvas):
    """Botón plano redondeado. Admite .state(['disabled']) y .configure(text=…) como un botón normal."""
    ESTILOS = {"primario": (AZUL, AZUL_H, "white", AZUL), "peligro": (ROJO, "#FF7381", "white", ROJO),
               "suave": (CARD2, "#21397A", TXT, BORDE), "verde": ("#169C5B", VERDE, "white", "#169C5B")}

    def __init__(self, padre, text, command=None, estilo="suave", tam=10, padx=16, pady=8, ancho=None):
        super().__init__(padre, bg=padre.cget("bg"), highlightthickness=0, bd=0, cursor="hand2")
        self._fuente = tkfont.Font(family=FUENTE, size=tam, weight="bold")
        self._texto, self._cmd, self._estilo = text, command, estilo
        self._padx, self._pady, self._ancho = padx, pady, ancho
        self._off = self._encima = False
        self._medir()
        self._dibujar()
        self.bind("<Enter>", lambda e: self._poner_encima(True))
        self.bind("<Leave>", lambda e: self._poner_encima(False))
        self.bind("<ButtonRelease-1>", self._soltar)

    def _medir(self):
        self._aw = self._ancho or self._fuente.measure(self._texto) + 2 * self._padx
        self._ah = self._fuente.metrics("linespace") + 2 * self._pady
        super().configure(width=self._aw, height=self._ah)

    def _dibujar(self):
        self.delete("all")
        fill, hover, fg, borde = self.ESTILOS[self._estilo]
        if self._off:
            fill, fg, borde = mezclar(CARD, fill, 0.35), DIM, mezclar(CARD, borde, 0.35)
        elif self._encima:
            fill = hover
        rr(self, 1, 1, self._aw - 1, self._ah - 1, 10, fill=fill, outline=borde)
        self.create_text(self._aw / 2, self._ah / 2, text=self._texto, fill=fg, font=self._fuente)
        super().configure(cursor="arrow" if self._off else "hand2")

    def _poner_encima(self, v):
        self._encima = v
        self._dibujar()

    def _soltar(self, e):
        if not self._off and 0 <= e.x <= self._aw and 0 <= e.y <= self._ah and self._cmd:
            self._cmd()

    def state(self, estados=None):
        if estados is None:
            return ("disabled",) if self._off else ()
        if "disabled" in estados:
            self._off = True
        elif "!disabled" in estados:
            self._off = False
        self._dibujar()

    def estilo(self, nombre):
        self._estilo = nombre
        self._dibujar()

    def configure(self, cnf=None, **kw):
        redibujar = False
        if "text" in kw:
            self._texto = kw.pop("text")
            self._medir()
            redibujar = True
        if "state" in kw:
            self._off = kw.pop("state") == "disabled"
            redibujar = True
        if redibujar:
            self._dibujar()
        if cnf or kw:
            return super().configure(cnf, **kw)

    config = configure


class ItemMenu(tk.Canvas):
    """Elemento del menú lateral."""

    def __init__(self, padre, icono, texto, comando, ancho=196):
        super().__init__(padre, bg=SIDE, width=ancho, height=46, highlightthickness=0, bd=0, cursor="hand2")
        self._icono, self._texto, self._cmd, self._aw = icono, texto, comando, ancho
        self.activo = self._encima = False
        self.insignia = 0
        self._dibujar()
        self.bind("<Enter>", lambda e: self._set_encima(True))
        self.bind("<Leave>", lambda e: self._set_encima(False))
        self.bind("<Button-1>", lambda e: self._cmd())

    def _set_encima(self, v):
        self._encima = v
        self._dibujar()

    def poner_activo(self, v):
        self.activo = v
        self._dibujar()

    def poner_insignia(self, n):
        self.insignia = n
        self._dibujar()

    def _dibujar(self):
        self.delete("all")
        if self.activo:
            rr(self, 2, 3, self._aw - 2, 43, 12, fill=AZUL, outline="")
        elif self._encima:
            rr(self, 2, 3, self._aw - 2, 43, 12, fill="#101D44", outline="")
        fg = "white" if self.activo else (TXT if self._encima else MUTED)
        self.create_text(26, 23, text=self._icono, fill=fg, font=("Segoe UI Symbol", 13))
        self.create_text(52, 23, text=self._texto, fill=fg, anchor="w", font=f(10, "bold" if self.activo else "normal"))
        if self.insignia:
            self.create_oval(self._aw - 38, 12, self._aw - 12, 34, fill=ROJO, outline="")
            self.create_text(self._aw - 25, 23, text=str(self.insignia), fill="white", font=f(9, "bold"))


class TarjetaKpi(tk.Canvas):
    """Indicador con icono, cifra grande, variación y mini gráfico."""

    def __init__(self, padre, titulo, glifo, color, tinte, alto=96):
        super().__init__(padre, bg=padre.cget("bg"), height=alto, highlightthickness=0, bd=0)
        self.titulo, self.glifo, self.color, self.tinte = titulo, glifo, color, tinte
        self.valor, self.serie, self.delta = 0, [], ""
        self.bind("<Configure>", lambda e: self._dibujar())

    def poner(self, valor, serie, delta):
        self.valor, self.serie, self.delta = valor, serie, delta
        self._dibujar()

    def _dibujar(self):
        from graficos import minigrafico
        c, w, h = self, self.winfo_width(), self.winfo_height()
        if w < 20:
            return
        c.delete("all")
        rr(c, 1, 1, w - 1, h - 1, 18, fill=self.tinte, outline=mezclar(self.tinte, self.color, 0.45))
        cy = h / 2
        c.create_oval(18, cy - 28, 74, cy + 28, fill=mezclar(self.tinte, self.color, 0.22), outline=mezclar(self.tinte, self.color, 0.5))
        c.create_text(46, cy, text=self.glifo, fill=self.color, font=("Segoe UI Symbol", 20, "bold"))
        c.create_text(90, cy - 12, text=str(self.valor), fill="white", anchor="w", font=f(25, "bold"))
        c.create_text(91, cy + 20, text=self.titulo, fill=mezclar(TXT, self.tinte, 0.15), anchor="w", font=f(10))
        if self.delta:
            c.create_text(w - 16, 20, text=self.delta, fill=self.color, anchor="e", font=f(9, "bold"))
        fin_texto = 91 + tkfont.Font(family=FUENTE, size=10).measure(self.titulo) + 14
        x1 = max(w * 0.55, fin_texto)
        if w - 16 - x1 >= 56:
            minigrafico(c, self.serie, x1, h - 48, w - 16, h - 16, self.color, self.tinte)


class TarjetaProteccion(tk.Canvas):
    """Recuadro 'Protección activa' al pie del menú lateral."""

    def __init__(self, padre, ancho=188, alto=150):
        super().__init__(padre, bg=SIDE, width=ancho, height=alto, highlightthickness=0, bd=0)
        self._aw, self._ah, self.activo = ancho, alto, False
        self.poner(False)

    def poner(self, activo):
        from graficos import escudo
        self.activo = activo
        c = self
        c.delete("all")
        color = VERDE if activo else NARANJA
        rr(c, 1, 1, self._aw - 1, self._ah - 1, 16, fill="#0C1B45", outline=mezclar("#0C1B45", color, 0.5))
        escudo(c, self._aw / 2, 40, 40, 46, color, brillo=True)
        c.create_text(self._aw / 2, 88, text="Protección Activa" if activo else "Protección en pausa",
                      fill=color, font=f(11, "bold"))
        c.create_text(self._aw / 2, 118, width=self._aw - 28, justify="center", fill=MUTED, font=f(9),
                      text="Monitoreando correos en tiempo real..." if activo else "Pulsa «Iniciar monitoreo» para vigilar tu correo")
