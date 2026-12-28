"""
Interfaz de EmailShield Pro: menú lateral, cabecera, dashboard y las demás páginas.
Es una mezcla (mixin) para la clase App de app.py: aquí solo está lo visual; la lógica del bot sigue en app.py.
"""
import tkinter as tk
from datetime import datetime
from tkinter import scrolledtext, ttk
from tkinter import font as tkfont

import autoinicio
import clasificacion
import configuracion
import detector
import google_oauth
import graficos
import historial
import segundo_plano
from tema import (AZUL, BG, BORDE, CARD, CARD2, CIAN, DIM, FUENTE, MORADO, MUTED, NARANJA, ROJO, SIDE, TINTE, TXT,
                  VERDE, Boton, ItemMenu, Tarjeta, TarjetaKpi, TarjetaProteccion, aplicar_estilos, f, mezclar,
                  pastilla, pildora, recortar, rr)

NAV = [("dashboard", "⊞", "Dashboard"), ("monitoreo", "◉", "Monitoreo"), ("analisis", "✉", "Análisis de Correo"),
       ("historial", "◷", "Historial"), ("reportes", "▤", "Reportes"), ("config", "⚙", "Configuración"),
       ("alertas", "🔔", "Alertas"), ("acerca", "ⓘ", "Acerca de")]
RIESGO_V = {"PHISHING": ("Alto", "Malicioso", ROJO), "SOSPECHOSO": ("Medio", "Sospechoso", NARANJA),
            "LEGÍTIMO": ("Bajo", "Legítimo", VERDE)}
TITULO_V = {"PHISHING": "Correo Malicioso", "SOSPECHOSO": "Correo Sospechoso", "LEGÍTIMO": "Correo Legítimo"}
CORTO = {"Suplantación de identidad": "Suplantación", "Fraude de pago (BEC)": "Fraude de pago",
         "Enlace malicioso": "Enlaces", "Adjunto peligroso": "Adjuntos", "Robo de credenciales": "Credenciales",
         "Ingeniería social": "Ing. social", "Remitente sin autenticar": "Sin autenticar",
         "Dominio en lista negra": "Lista negra"}
COLORES_TIPO = [ROJO, NARANJA, AZUL, MORADO, CIAN]


def _lbl(padre, texto, fg=TXT, tam=10, peso="normal", **kw):
    return tk.Label(padre, text=texto, bg=padre.cget("bg"), fg=fg, font=f(tam, peso), **kw)


def _cambio(serie):
    """Texto de variación de hoy frente a ayer."""
    if len(serie) < 2:
        return ""
    hoy, ayer = serie[-1], serie[-2]
    if ayer > 0:
        p = (hoy - ayer) * 100 / ayer
        return f"▲ {p:+.0f}%" if p > 0 else f"▼ {p:+.0f}%" if p < 0 else "= 0%"
    return f"Hoy: {hoy}" if hoy else ""


class Detalle:
    """Panel con el detalle de un correo. `completo=False` es la versión compacta del dashboard."""

    def __init__(self, app, padre, completo):
        self.app, self.completo = app, completo
        cab = tk.Frame(padre, bg=CARD)
        cab.pack(fill="x")
        _lbl(cab, "✉", MUTED, 13).pack(side="left", padx=(0, 8))
        _lbl(cab, "Detalle del Correo", TXT, 12, "bold").pack(side="left")
        Boton(cab, "✦  Analizar con IA", lambda: app._det_informe(4), "primario", tam=9, padx=12, pady=5).pack(side="right")
        self.banner = tk.Canvas(padre, height=66, bg=CARD, highlightthickness=0)
        self.banner.pack(fill="x", pady=(8, 4))
        self.banner.bind("<Configure>", lambda e: self._dibujar_banner())
        botones = tk.Frame(padre, bg=CARD)
        botones.pack(side="bottom", fill="x", pady=(8, 0))
        self.btn_bloq = Boton(botones, "🚫  Bloquear dominio", app._det_bloquear, "peligro", tam=9, padx=12, pady=6)
        self.btn_bloq.pack(side="left")
        self.btn_legit = Boton(botones, "✔  Es legítimo", app._det_legitimo, "suave", tam=9, padx=12, pady=6)
        self.btn_legit.pack(side="left", padx=8)
        self.btn_forense = Boton(botones, "🔬  Informe forense", lambda: app._det_informe(0), "suave", tam=9, padx=12, pady=6)
        if completo:
            self.btn_forense.pack(side="left")
            self.barra = tk.Canvas(padre, height=22, bg=CARD, highlightthickness=0)
            self.barra.pack(fill="x")
        self.txt = tk.Text(padre, bg=CARD, fg=TXT, font=f(10), relief="flat", wrap="word", state="disabled",
                           padx=2, pady=4, height=4, cursor="arrow", highlightthickness=0, spacing3=2)
        self.txt.pack(fill="both", expand=True, pady=(4, 0))
        self.txt.tag_configure("h", font=f(10, "bold"), spacing1=6, foreground=CIAN)
        self.txt.tag_configure("g", foreground=MUTED)
        self.txt.tag_configure("rojo", foreground=ROJO)
        self.txt.tag_configure("verde", foreground=VERDE)
        self.txt.tag_configure("negrita", font=f(10, "bold"))
        self._banner = None
        self.vacio()

    # --- banner superior
    def _dibujar_banner(self):
        c, w = self.banner, self.banner.winfo_width()
        c.delete("all")
        if w < 80 or not self._banner:
            return
        titulo, desc, pill, color = self._banner
        rr(c, 1, 2, w - 1, 64, 12, fill=mezclar(CARD, color, 0.15), outline=mezclar(CARD, color, 0.5))
        c.create_oval(14, 15, 50, 51, fill=color, outline="")
        c.create_text(32, 33, text="!" if color != VERDE else "✔", fill="white", font=f(15, "bold"))
        reservado = 130 if pill else 14
        c.create_text(62, 22, text=titulo, anchor="w", fill=color if color != MUTED else TXT, font=f(12, "bold"))
        c.create_text(62, 44, text=desc, anchor="w", fill=mezclar(TXT, CARD, 0.25), font=f(9), width=max(60, w - 62 - reservado))
        if pill:
            fnt = tkfont.Font(family=FUENTE, size=9, weight="bold")
            ancho = fnt.measure(pill) + 22
            pildora(c, w - 14 - ancho, 21, w - 14, 45, color)
            c.create_text(w - 14 - ancho / 2, 33, text=pill, fill="white", font=fnt)

    def _escribir(self, partes):
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        for texto, tag in partes:
            self.txt.insert("end", texto, tag)
        self.txt.configure(state="disabled")

    def _botones(self, bloq, legit, forense):
        for b, on in ((self.btn_bloq, bloq), (self.btn_legit, legit), (self.btn_forense, forense)):
            b.state(["!disabled"] if on else ["disabled"])

    def vacio(self):
        self._banner = ("Sin selección", "Elige un correo de la tabla para ver por qué se marcó.", "", MUTED)
        self._dibujar_banner()
        if self.completo:
            self.barra.delete("all")
        self._escribir([("Aquí verás qué tipo de ataque es, las señales que encontró el bot y qué hizo con el correo.", "g")])
        self._botones(False, False, False)

    def mostrar(self, reg):
        v = reg["veredicto"]
        riesgo, _, color = RIESGO_V[v]
        tipos = reg.get("tipos") or []
        if reg.get("legado"):
            desc = "Analizado con una versión anterior: sin detalle guardado."
        elif v == "LEGÍTIMO":
            desc = "No se encontraron señales de riesgo en este correo."
        elif tipos:
            desc = "Se detecta " + ", ".join(t["nombre"].lower() for t in tipos[:2]) + "."
        else:
            desc = "Se detectaron señales de riesgo."
        self._banner = (TITULO_V[v], desc, f"Riesgo: {riesgo}", color)
        self._dibujar_banner()
        partes = [("Remitente:  ", "g"), (f"{reg['remitente']}\n", "negrita"), ("Asunto:  ", "g"), (f"{reg['asunto']}\n", ""),
                  ("Fecha:  ", "g"), (f"{reg.get('fecha') or 'anterior a esta versión'}\n", "")]
        if self.completo:
            self._barra_riesgo(reg.get("puntaje"))
            partes = [("De: ", "g"), (f"{reg.get('nombre') or ''} <{reg['remitente']}>\n", "")] + partes[2:]
        if reg.get("legado"):
            partes.append(("\nEste correo se analizó con una versión anterior y no tiene el detalle guardado.", "g"))
        elif not self.completo:
            hallazgos = reg.get("hallazgos") or []
            partes.append(("Indicadores de riesgo\n", "h"))
            if hallazgos:
                for h in hallazgos[:3]:
                    partes += [("● ", "rojo"), (h + "\n", "")]
            else:
                partes.append(("● Sin señales de riesgo\n", "verde"))
        else:
            if reg.get("nota"):
                partes += [("\nNota\n", "h"), (reg["nota"] + "\n", "")]
            if tipos:
                partes.append(("\nTipo de amenaza\n", "h"))
                partes += [("• " + clasificacion.etiqueta(t) + "\n", "rojo") for t in tipos]
            if reg.get("hallazgos"):
                partes.append(("\nSeñales detectadas\n", "h"))
                partes += [("• " + h + "\n", "") for h in reg["hallazgos"]]
            if not tipos and not reg.get("hallazgos"):
                partes.append(("\nNo se encontró ninguna señal de riesgo.\n", "verde"))
            partes.append(("\nAcciones del bot\n", "h"))
            partes += [("• " + a + "\n", "verde") for a in (reg.get("acciones") or [])] or [("• Ninguna: no hacía falta.\n", "g")]
            if reg.get("bloqueado"):
                partes.append((f"• Dominio {reg.get('dominio')} bloqueado.\n", "verde"))
        self._escribir(partes)
        dom = reg.get("dominio")
        sospechoso = bool(dom) and v != "LEGÍTIMO"
        self._botones(sospechoso, sospechoso, True)

    def _barra_riesgo(self, puntaje):
        b = self.barra
        b.delete("all")
        ancho = max(b.winfo_width(), 200)
        if puntaje is None:
            return
        color = ROJO if puntaje >= detector.UMBRAL_PHISHING else NARANJA if puntaje >= detector.UMBRAL_SOSPECHOSO else VERDE
        rr(b, 0, 4, ancho, 18, 7, fill=CARD2, outline="")
        rr(b, 0, 4, max(14, ancho * puntaje / 100), 18, 7, fill=color, outline="")
        b.create_text(ancho - 8, 11, text=f"Riesgo {puntaje}/100", anchor="e", fill="white", font=f(8, "bold"))


class InterfazMixin:
    # ------------------------------------------------------------------ estructura
    def _estilos(self):
        aplicar_estilos(self)

    def _construir(self):
        self.lienzos, self.detalles, self.paginas, self.sel = {}, [], {}, None
        self.conectado = False
        self.hora_revision = ""
        try:
            self.tg_listo = bool(configuracion.obtener_secreto("telegram_token"))
        except Exception:
            self.tg_listo = False
        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)
        self._menu_lateral()
        principal = tk.Frame(self, bg=BG)
        principal.grid(row=0, column=1, sticky="nsew", padx=(22, 22), pady=(0, 18))
        principal.columnconfigure(0, weight=1)
        principal.rowconfigure(1, weight=1)
        self._cabecera(principal)
        host = tk.Frame(principal, bg=BG)
        host.grid(row=1, column=0, sticky="nsew")
        host.columnconfigure(0, weight=1)
        host.rowconfigure(0, weight=1)
        for clave, constructor in (("dashboard", self._pag_dashboard), ("monitoreo", self._pag_monitoreo),
                                   ("analisis", self._pag_analisis), ("historial", self._pag_historial),
                                   ("reportes", self._pag_reportes), ("config", self._pag_config),
                                   ("alertas", self._pag_alertas), ("acerca", self._pag_acerca)):
            marco = tk.Frame(host, bg=BG)
            marco.grid(row=0, column=0, sticky="nsew")
            marco.columnconfigure(0, weight=1)
            self.paginas[clave] = marco
            constructor(marco)
        self._ir("dashboard")

    def _ir(self, clave):
        self.paginas[clave].tkraise()
        for k, item in self.items_menu.items():
            item.poner_activo(k == clave)
        self.pagina_actual = clave
        self.after_idle(self._dibujar_paneles)

    def _menu_lateral(self):
        lado = tk.Frame(self, bg=SIDE, width=214)
        lado.grid(row=0, column=0, sticky="ns")
        lado.pack_propagate(False)
        logo = tk.Canvas(lado, bg=SIDE, width=214, height=168, highlightthickness=0)
        logo.pack(pady=(14, 6))
        graficos.logo(logo, 107, 62, 76)
        logo.create_text(107, 125, text="EmailShield", fill="white", font=f(17, "bold"))
        logo.create_text(107, 150, text="Pro", fill="white", font=f(17, "bold"))
        self.items_menu = {}
        for clave, icono, texto in NAV:
            it = ItemMenu(lado, icono, texto, lambda k=clave: self._ir(k))
            it.pack(padx=8, pady=1)
            self.items_menu[clave] = it
        self.tarjeta_prot = TarjetaProteccion(lado)
        self.tarjeta_prot.pack(side="bottom", pady=16)

    def _chip(self, padre, glifo, color):
        t = Tarjeta(padre, bg="#0E1E47", radio=20, pad=10)
        cu = t.cuerpo
        punto = tk.Label(cu, text=glifo, bg=cu["bg"], fg=color, font=("Segoe UI Symbol", 14))
        punto.pack(side="left", padx=(6, 10))
        col = tk.Frame(cu, bg=cu["bg"])
        col.pack(side="left", padx=(0, 6))
        l1 = tk.Label(col, text="", bg=cu["bg"], fg=color, font=f(10, "bold"), anchor="w")
        l1.pack(anchor="w")
        l2 = tk.Label(col, text="", bg=cu["bg"], fg=MUTED, font=f(9), anchor="w")
        l2.pack(anchor="w")
        return t, punto, l1, l2

    def _cabecera(self, padre):
        cab = tk.Frame(padre, bg=BG)
        cab.grid(row=0, column=0, sticky="ew", pady=(12, 12))
        escudo = tk.Canvas(cab, bg=BG, width=70, height=70, highlightthickness=0)
        escudo.pack(side="left", padx=(0, 14))
        graficos.escudo(escudo, 35, 35, 50, 57, VERDE, brillo=True)
        textos = tk.Frame(cab, bg=BG)
        textos.pack(side="left")
        self.lbl_saludo = _lbl(textos, "", "white", 22, "bold")
        self.lbl_saludo.pack(anchor="w")
        _lbl(textos, "Tu aliado en la detección de amenazas por correo electrónico", MUTED, 11).pack(anchor="w")
        # campana
        campana = tk.Canvas(cab, bg=BG, width=52, height=52, highlightthickness=0, cursor="hand2")
        campana.pack(side="right")
        campana.bind("<Button-1>", lambda e: self._ir("alertas"))
        self.campana = campana
        t2, self.chip_g_icono, self.chip_g1, self.chip_g2 = self._chip(cab, "✉", "#EA4335")
        t2.pack(side="right", padx=(0, 14))
        self.chip_g1.configure(fg="white")
        t1, self.chip_m_icono, self.chip_m1, self.chip_m2 = self._chip(cab, "●", VERDE)
        t1.pack(side="right", padx=(0, 12))
        self._saludar()
        self._dibujar_campana(0)

    def _saludar(self):
        nombre = str(self.cfg.get("nombre", "")).strip()
        self.lbl_saludo.configure(text=f"Bienvenido, {nombre}" if nombre else "Bienvenido")

    def _dibujar_campana(self, n):
        c = self.campana
        c.delete("all")
        c.create_oval(4, 8, 48, 52, fill="#0F2150", outline=BORDE)
        c.create_text(26, 31, text="🔔", fill="white", font=("Segoe UI Symbol", 15))
        if n:
            c.create_oval(28, 2, 50, 24, fill=ROJO, outline=BG, width=2)
            c.create_text(39, 13, text=str(min(n, 99)), fill="white", font=f(9, "bold"))

    def _titulo_tarjeta(self, padre, glifo, texto, color=VERDE):
        fila = tk.Frame(padre, bg=padre.cget("bg"))
        fila.pack(fill="x", pady=(0, 8))
        tk.Label(fila, text=glifo, bg=padre.cget("bg"), fg=color, font=("Segoe UI Symbol", 14)).pack(side="left", padx=(0, 8))
        tk.Label(fila, text=texto, bg=padre.cget("bg"), fg=TXT, font=f(12, "bold")).pack(side="left")
        return fila

    def _lienzo(self, padre, clave, alto, redibujar, bg=CARD):
        c = tk.Canvas(padre, height=alto, bg=bg, highlightthickness=0)
        c.pack(fill="both", expand=True)
        c.bind("<Configure>", lambda e: redibujar())
        self.lienzos[clave] = c
        return c

    # ------------------------------------------------------------------ dashboard
    def _pag_dashboard(self, p):
        p.rowconfigure(2, weight=1)
        fila = tk.Frame(p, bg=BG)
        fila.grid(row=0, column=0, sticky="ew")
        self.kpi = {}
        for n, (clave, titulo, glifo, color, tinte) in enumerate((
                ("total", "Correos analizados", "✉", AZUL, "azul"), ("phishing", "Amenazas detectadas", "⚠", ROJO, "rojo"),
                ("legitimo", "Correos seguros", "✔", VERDE, "verde"), ("sospechoso", "Correos sospechosos", "▥", MORADO, "morado"))):
            fila.columnconfigure(n, weight=1, uniform="kpi")
            k = TarjetaKpi(fila, titulo, glifo, color, TINTE[tinte])
            k.grid(row=0, column=n, sticky="ew", padx=(0 if n == 0 else 12, 0))
            self.kpi[clave] = k

        r1 = tk.Frame(p, bg=BG)
        r1.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        for col, peso in enumerate((4, 5, 6)):
            r1.columnconfigure(col, weight=peso, uniform="r1")
        t = Tarjeta(r1)
        t.grid(row=0, column=0, sticky="nsew")
        self._titulo_tarjeta(t.cuerpo, "▥", "Resumen de Amenazas", AZUL)
        self._lienzo(t.cuerpo, "riesgo", 138, self._dibujar_gauge)
        t = Tarjeta(r1)
        t.grid(row=0, column=1, sticky="nsew", padx=12)
        self._titulo_tarjeta(t.cuerpo, "↗", "Tendencia de Amenazas (Últimos 7 días)", VERDE)
        self._lienzo(t.cuerpo, "tendencia", 138, self._dibujar_tendencia)
        t = Tarjeta(r1)
        t.grid(row=0, column=2, sticky="nsew")
        self._titulo_tarjeta(t.cuerpo, "✔", "Estado del Sistema", VERDE)
        self._lienzo(t.cuerpo, "sistema", 138, self._dibujar_sistema)

        r2 = tk.Frame(p, bg=BG)
        r2.grid(row=2, column=0, sticky="nsew", pady=(12, 0))
        r2.rowconfigure(0, weight=1)
        r2.columnconfigure(0, weight=8, uniform="r2")
        r2.columnconfigure(1, weight=5, uniform="r2")
        t = Tarjeta(r2)
        t.grid(row=0, column=0, sticky="nsew")
        cab = self._titulo_tarjeta(t.cuerpo, "✉", "Correos Analizados Recientemente", CIAN)
        ver = tk.Label(cab, text="Ver todos  →", bg=CARD, fg="#5A98FF", font=f(10, "bold"), cursor="hand2")
        ver.pack(side="right")
        ver.bind("<Button-1>", lambda e: self._ir("analisis"))
        self.lienzo_rec = tk.Canvas(t.cuerpo, height=120, bg=CARD, highlightthickness=0)
        self.lienzo_rec.pack(fill="both", expand=True)
        self.lienzo_rec.bind("<Configure>", lambda e: self._dibujar_recientes())
        self.lienzo_rec.bind("<Button-1>", self._clic_recientes)
        self._filas_rec = []
        t = Tarjeta(r2)
        t.grid(row=0, column=1, sticky="nsew", padx=(12, 0))
        self.detalles.append(Detalle(self, t.cuerpo, completo=False))

        t = Tarjeta(p, bg="#0C1838")
        t.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        cab = tk.Frame(t.cuerpo, bg="#0C1838")
        cab.pack(fill="x", pady=(0, 6))
        tk.Label(cab, text="✉", bg="#0C1838", fg=MUTED, font=("Segoe UI Symbol", 12)).pack(side="left", padx=(0, 8))
        tk.Label(cab, text="Registro de Actividad", bg="#0C1838", fg=TXT, font=f(11, "bold")).pack(side="left")
        Boton(cab, "🗑  Limpiar Registro", self._limpiar_registro, "suave", tam=9, padx=12, pady=5).pack(side="right")
        self.txt = tk.Text(t.cuerpo, height=3, state="disabled", bg="#0C1838", fg=TXT, font=f(10), wrap="word",
                           relief="flat", borderwidth=0, highlightthickness=0, padx=2, pady=2, cursor="arrow")
        self.txt.pack(fill="x")
        self.txt.tag_configure("hora", foreground="#7BE0A8")
        self.txt.tag_configure("punto_ok", foreground=VERDE)
        self.txt.tag_configure("punto_aviso", foreground=NARANJA)

    # ------------------------------------------------------------------ otras páginas
    def _pag_monitoreo(self, p):
        # fuente y sesión
        t = Tarjeta(p)
        t.grid(row=0, column=0, sticky="ew")
        self._titulo_tarjeta(t.cuerpo, "◉", "Fuente de correo", CIAN)
        fs = tk.Frame(t.cuerpo, bg=CARD)
        fs.pack(fill="x")
        self.var_fuente = tk.StringVar(value=self.fuente)
        ttk.Radiobutton(fs, text="Gmail (inicio de sesión de Google)", value="gmail", variable=self.var_fuente,
                        command=self._cambiar_fuente).pack(side="left", padx=(0, 16))
        ttk.Radiobutton(fs, text="Carpeta de correos .eml (sin cuenta)", value="carpeta", variable=self.var_fuente,
                        command=self._cambiar_fuente).pack(side="left")
        self.btn_carpeta = Boton(fs, "Elegir carpeta…", self._elegir_carpeta, tam=9, padx=12, pady=5)
        self.btn_carpeta.pack(side="left", padx=12)
        self.lbl_carpeta = _lbl(fs, "", MUTED, 9)
        self.lbl_carpeta.pack(side="left")
        self.btn_logout = Boton(fs, "Cerrar sesión", self._cerrar_sesion, tam=9, padx=12, pady=5)
        self.btn_logout.pack(side="right")
        self.btn_login = Boton(fs, "Iniciar sesión con Google", self._iniciar_sesion, "primario", tam=9, padx=14, pady=5)
        self.btn_login.pack(side="right", padx=8)

        # control del monitoreo
        t = Tarjeta(p)
        t.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        self._titulo_tarjeta(t.cuerpo, "▶", "Control del monitoreo", VERDE)
        f2 = tk.Frame(t.cuerpo, bg=CARD)
        f2.pack(fill="x")
        self.btn_monitoreo = Boton(f2, "▶  Iniciar monitoreo", self._alternar_monitoreo, "primario", padx=18)
        self.btn_monitoreo.pack(side="left")
        self.btn_ahora = Boton(f2, "Revisar ahora", self._revisar_ahora)
        self.btn_ahora.pack(side="left", padx=10)
        _lbl(f2, "Revisar cada", MUTED).pack(side="left", padx=(14, 6))
        self.var_min = tk.StringVar(value="5")
        ttk.Spinbox(f2, from_=1, to=120, width=4, textvariable=self.var_min).pack(side="left")
        _lbl(f2, "min", MUTED).pack(side="left", padx=6)
        _lbl(f2, "Revisar los últimos", MUTED).pack(side="left", padx=(18, 6))
        self.var_cant = tk.StringVar(value="20")
        ttk.Spinbox(f2, from_=1, to=200, width=5, textvariable=self.var_cant).pack(side="left")
        self.var_cant.trace_add("write", lambda *a: setattr(self, "cant", self._cantidad()))
        _lbl(f2, "correos", MUTED).pack(side="left", padx=6)
        f3 = tk.Frame(t.cuerpo, bg=CARD)
        f3.pack(fill="x", pady=(14, 0))
        self.var_alertas = tk.BooleanVar(value=self.alertas_activas)
        ttk.Checkbutton(f3, text="Alertas por Telegram", variable=self.var_alertas, command=self._cambiar_alertas).pack(side="left")
        self.var_auto = tk.BooleanVar(value=self.auto_activa)
        ttk.Checkbutton(f3, text="Respuesta automática", variable=self.var_auto,
                        command=lambda: self._poner_auto(self.var_auto.get())).pack(side="left", padx=20)
        self.lbl_estado = _lbl(f3, "", MUTED, 10, "bold")
        self.lbl_estado.pack(side="right")

        # pruebas y limpieza
        t = Tarjeta(p)
        t.grid(row=2, column=0, sticky="ew", pady=(12, 0))
        self._titulo_tarjeta(t.cuerpo, "✦", "Probar el bot", MORADO)
        f4 = tk.Frame(t.cuerpo, bg=CARD)
        f4.pack(fill="x")
        _lbl(f4, "Tipo de correo de prueba", MUTED).pack(side="left", padx=(0, 8))
        self.var_tipo = tk.StringVar(value="phishing")
        ttk.Combobox(f4, textvariable=self.var_tipo, values=("phishing", "sospechoso", "adjunto"), width=12,
                     state="readonly").pack(side="left")
        self.btn_prueba = Boton(f4, "Crear correo de prueba", self._enviar_prueba)
        self.btn_prueba.pack(side="left", padx=12)
        self.btn_limpiar = Boton(f4, "Limpiar resultados", self._limpiar)
        self.btn_limpiar.pack(side="right")
        _lbl(t.cuerpo, "Limpiar resultados vacía la tabla y el resumen; lo anterior queda guardado en reportes/archivo/.",
             DIM, 9).pack(anchor="w", pady=(10, 0))

    def _pag_analisis(self, p):
        p.rowconfigure(0, weight=1)
        p.columnconfigure(0, weight=5, uniform="a")
        p.columnconfigure(1, weight=4, uniform="a")
        t = Tarjeta(p)
        t.grid(row=0, column=0, sticky="nsew")
        self._titulo_tarjeta(t.cuerpo, "✉", "Correos analizados", CIAN)
        marco = tk.Frame(t.cuerpo, bg=CARD)
        marco.pack(fill="both", expand=True)
        cols = ("hora", "correo", "asunto", "riesgo", "estado")
        self.tree = ttk.Treeview(marco, columns=cols, show="headings", selectmode="browse")
        for c, titulo, ancho, ancla in (("hora", "Hora", 74, "center"), ("correo", "Remitente", 190, "w"),
                                        ("asunto", "Asunto", 170, "w"), ("riesgo", "Riesgo", 72, "center"),
                                        ("estado", "Estado", 130, "w")):
            self.tree.heading(c, text=titulo)
            self.tree.column(c, width=ancho, minwidth=50, anchor=ancla, stretch=(c in ("correo", "asunto")))
        self.tree.tag_configure("phishing", background="#3A1627", foreground="#FF9AA6")
        self.tree.tag_configure("sosp", background="#38290F", foreground="#FFD27A")
        self.tree.tag_configure("ok", background=CARD, foreground=TXT)
        self.tree.bind("<<TreeviewSelect>>", self._al_seleccionar)
        barra = ttk.Scrollbar(marco, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=barra.set)
        self.tree.pack(side="left", fill="both", expand=True)
        barra.pack(side="right", fill="y")
        t = Tarjeta(p)
        t.grid(row=0, column=1, sticky="nsew", padx=(12, 0))
        self.detalles.append(Detalle(self, t.cuerpo, completo=True))

    def _pag_historial(self, p):
        p.rowconfigure(1, weight=1)
        p.columnconfigure(0, weight=1, uniform="h")
        p.columnconfigure(1, weight=1, uniform="h")
        t = Tarjeta(p)
        t.grid(row=0, column=0, columnspan=2, sticky="ew")
        self._titulo_tarjeta(t.cuerpo, "◷", "Actividad de los últimos 7 días", CIAN)
        self._lienzo(t.cuerpo, "dias", 190, self._dibujar_dias)
        t = Tarjeta(p)
        t.grid(row=1, column=0, sticky="nsew", pady=(12, 0))
        self._titulo_tarjeta(t.cuerpo, "🎭", "Tipos de amenaza · MITRE ATT&CK", MORADO)
        self._lienzo(t.cuerpo, "tipos", 170, self._dibujar_tipos)
        t = Tarjeta(p)
        t.grid(row=1, column=1, sticky="nsew", padx=(12, 0), pady=(12, 0))
        self._titulo_tarjeta(t.cuerpo, "⛔", "Dominios más peligrosos", ROJO)
        self._lienzo(t.cuerpo, "dominios", 170, self._dibujar_dominios)

    def _fila_accion(self, padre, glifo, color, titulo, texto, boton):
        t = Tarjeta(padre)
        t.pack(fill="x", pady=(0, 12))
        fila = tk.Frame(t.cuerpo, bg=CARD)
        fila.pack(fill="x")
        tk.Label(fila, text=glifo, bg=CARD, fg=color, font=("Segoe UI Symbol", 22)).pack(side="left", padx=(4, 16))
        col = tk.Frame(fila, bg=CARD)
        col.pack(side="left")
        _lbl(col, titulo, TXT, 12, "bold").pack(anchor="w")
        _lbl(col, texto, MUTED, 10).pack(anchor="w")
        boton(fila).pack(side="right")

    def _pag_reportes(self, p):
        self._fila_accion(p, "📄", ROJO, "Informe PDF y Excel", "Estadísticas y amenazas de los últimos 30 días.",
                          lambda m: Boton(m, "Generar informe", self._generar_informe, "primario"))
        self._fila_accion(p, "▤", VERDE, "Reporte en Excel", "Todos los correos analizados, listos para abrir en Excel.",
                          lambda m: Boton(m, "Abrir Excel", self._abrir_excel))
        self._fila_accion(p, "🖥", CIAN, "Panel AEGIS", "Panel web para bloquear dominios, mandar a cuarentena o marcar como legítimo.",
                          lambda m: Boton(m, "Abrir panel", self._abrir_panel))
        self._fila_accion(p, "🛡", AZUL, "Centro de respuesta", "Incidentes, seguimiento y respuesta automática del bot.",
                          lambda m: Boton(m, "Abrir centro", self._abrir_centro))

    def _abrir_centro(self):
        import centro_respuesta
        centro_respuesta.abrir(self, configuracion.BASE, self._poner_auto)

    def _pag_config(self, p):
        t = Tarjeta(p)
        t.grid(row=0, column=0, sticky="ew")
        self._titulo_tarjeta(t.cuerpo, "✉", "Cuenta de Google", "#EA4335")
        self.lbl_cred = _lbl(t.cuerpo, "")
        self.lbl_cred.pack(anchor="w")
        _lbl(t.cuerpo, "Se hace una sola vez: carga el archivo JSON que descargaste de Google Cloud (ver GUIA_APP.md).",
             MUTED, 9).pack(anchor="w", pady=(2, 8))
        Boton(t.cuerpo, "Cargar credenciales de Google…", self._cargar_credenciales).pack(anchor="w")

        t = Tarjeta(p)
        t.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        self._titulo_tarjeta(t.cuerpo, "⟳", "Inicio automático", VERDE)
        au = t.cuerpo
        self.var_auto_mon = tk.BooleanVar(value=bool(self.cfg.get("monitoreo_automatico", True)))
        ttk.Checkbutton(au, text="Empezar a monitorear solo al abrir la aplicación (sin pulsar nada)",
                        variable=self.var_auto_mon,
                        command=lambda: configuracion.actualizar(monitoreo_automatico=self.var_auto_mon.get())).pack(anchor="w")
        self.var_auto_win = tk.BooleanVar(value=autoinicio.activo())
        self.chk_auto_win = ttk.Checkbutton(au, text="Abrir la aplicación al iniciar Windows (minimizada)",
                                            variable=self.var_auto_win, command=self._cambiar_autoinicio)
        self.chk_auto_win.pack(anchor="w", pady=(6, 0))
        import os
        if os.name != "nt":
            self.chk_auto_win.state(["disabled"])
        self.var_segundo = tk.BooleanVar(value=False)
        self.chk_segundo = ttk.Checkbutton(
            au, text="Seguir revisando Gmail aunque cierre la aplicación (con el intervalo de «Revisar cada»)",
            variable=self.var_segundo, command=self._cambiar_segundo_plano)
        self.chk_segundo.pack(anchor="w", pady=(6, 0))
        if not segundo_plano.disponible():
            self.chk_segundo.state(["disabled"])
        self.var_panel = tk.BooleanVar(value=bool(self.cfg.get("abrir_panel", True)))
        ttk.Checkbutton(au, text="Abrir el panel AEGIS solo cuando aparezcan correos sospechosos o phishing",
                        variable=self.var_panel,
                        command=lambda: configuracion.actualizar(abrir_panel=self.var_panel.get())).pack(anchor="w", pady=(6, 0))

        t = Tarjeta(p)
        t.grid(row=2, column=0, sticky="ew", pady=(12, 0))
        self._titulo_tarjeta(t.cuerpo, "⛔", "Mis dominios", ROJO)
        Boton(t.cuerpo, "Editar confiables y bloqueados…", self._editar_listas).pack(anchor="w")

        t = Tarjeta(p)
        t.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        self._titulo_tarjeta(t.cuerpo, "☺", "Perfil", AZUL)
        fila = tk.Frame(t.cuerpo, bg=CARD)
        fila.pack(fill="x")
        _lbl(fila, "Tu nombre (aparece en el saludo)", MUTED).pack(side="left", padx=(0, 10))
        self.ent_nombre = ttk.Entry(fila, width=26)
        self.ent_nombre.pack(side="left")
        self.ent_nombre.insert(0, str(self.cfg.get("nombre", "")))
        Boton(fila, "Guardar", self._guardar_nombre, "primario", tam=9, padx=14, pady=5).pack(side="left", padx=10)

    def _guardar_nombre(self):
        configuracion.actualizar(nombre=self.ent_nombre.get().strip())
        self.cfg = configuracion.cargar()
        self._saludar()

    def _pag_alertas(self, p):
        t = Tarjeta(p)
        t.grid(row=0, column=0, sticky="ew")
        self._titulo_tarjeta(t.cuerpo, "✈", "Notificaciones por Telegram", CIAN)
        _lbl(t.cuerpo, ("1) En Telegram busca @BotFather, escribe /newbot y copia el token que te da.\n"
                        "2) Pégalo aquí y pulsa «1. Probar token».\n"
                        "3) Abre TU bot en Telegram, pulsa Iniciar/Start y escríbele «hola». Luego pulsa «2. Detectar mi chat».\n"
                        "4) Pulsa «3. Enviar mensaje de prueba»."), MUTED, 10, justify="left").pack(anchor="w")
        fr = tk.Frame(t.cuerpo, bg=CARD)
        fr.pack(fill="x", pady=(12, 0))
        _lbl(fr, "Token del bot", MUTED).grid(row=0, column=0, sticky="w", pady=4, padx=(0, 14))
        self.ent_token = ttk.Entry(fr, width=58, show="•")
        self.ent_token.grid(row=0, column=1, sticky="w")
        self.var_ver = tk.BooleanVar(value=False)
        ttk.Checkbutton(fr, text="Mostrar", variable=self.var_ver,
                        command=lambda: self.ent_token.configure(show="" if self.var_ver.get() else "•")).grid(row=0, column=2, padx=10)
        self.lbl_token_guardado = _lbl(fr, "", VERDE)
        self.lbl_token_guardado.grid(row=0, column=3, sticky="w")
        _lbl(fr, "Chat ID", MUTED).grid(row=1, column=0, sticky="w", pady=4, padx=(0, 14))
        self.ent_chat = ttk.Entry(fr, width=24)
        self.ent_chat.grid(row=1, column=1, sticky="w")
        self.ent_chat.insert(0, str(self.cfg.get("telegram_chat_id", "")))
        b = tk.Frame(t.cuerpo, bg=CARD)
        b.pack(fill="x", pady=(12, 0))
        Boton(b, "1. Probar token", self._probar_token, "primario").pack(side="left")
        Boton(b, "2. Detectar mi chat", self._detectar_chat).pack(side="left", padx=10)
        Boton(b, "3. Enviar mensaje de prueba", self._probar_mensaje).pack(side="left")
        self.lbl_tg = _lbl(t.cuerpo, "", TXT, 10, justify="left", wraplength=900)
        self.lbl_tg.pack(anchor="w", pady=(10, 0))
        if self.tg_listo:
            self.lbl_token_guardado.configure(text="✔ Token guardado")
        t = Tarjeta(p)
        t.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        self._titulo_tarjeta(t.cuerpo, "🔔", "Avisos", NARANJA)
        ttk.Checkbutton(t.cuerpo, text="Alertas por Telegram al terminar cada revisión", variable=self.var_alertas,
                        command=self._cambiar_alertas).pack(anchor="w")
        _lbl(t.cuerpo, "Se envía un solo mensaje con los correos sospechosos o maliciosos; si no hay ninguno, no se envía nada.",
             DIM, 9).pack(anchor="w", pady=(6, 0))

    def _pag_acerca(self, p):
        t = Tarjeta(p)
        t.grid(row=0, column=0, sticky="ew")
        self._titulo_tarjeta(t.cuerpo, "ⓘ", "Acerca de EmailShield Pro", AZUL)
        _lbl(t.cuerpo, f"Versión {self.VERSION}", TXT, 11, "bold").pack(anchor="w")
        _lbl(t.cuerpo, ("Detecta phishing, suplantación de identidad y fraude de pago en tu correo, avisa por Telegram "
                        "y deja un reporte en Excel y PDF.\n\n"
                        "La sesión de Google y el token de Telegram se guardan en el Administrador de credenciales de Windows, "
                        "no en archivos de texto.\nEl bot solo lee tu correo; con el modo por defecto no mueve ni borra nada.\n"
                        "Para quitarle el permiso: Cerrar sesión, o myaccount.google.com/permissions."),
             MUTED, 10, justify="left").pack(anchor="w", pady=(8, 0))

    # ------------------------------------------------------------------ registro de actividad
    def _log(self, texto):
        aviso = texto.lstrip().startswith(("⚠", "✖", "Error"))
        self.txt.configure(state="normal")
        self.txt.insert("end", "● ", "punto_aviso" if aviso else "punto_ok")
        self.txt.insert("end", f"[{datetime.now():%H:%M:%S}]  ", "hora")
        self.txt.insert("end", f"{texto}\n")
        if int(self.txt.index("end-1c").split(".")[0]) > 400:
            self.txt.delete("1.0", "50.0")
        self.txt.see("end")
        self.txt.configure(state="disabled")

    def _limpiar_registro(self):
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.configure(state="disabled")

    # ------------------------------------------------------------------ estado
    def _refrescar_cuenta(self):
        email = self.cfg.get("usuario") if self.cfg.get("autenticacion") == "oauth" else None
        self.conectado = bool(email and google_oauth.sesion_guardada(email))
        from pathlib import Path
        en_carpeta = self.fuente == "carpeta"
        carpeta_ok = bool(self.carpeta) and Path(self.carpeta).is_dir()
        self.listo = carpeta_ok if en_carpeta else self.conectado
        if en_carpeta:
            self.chip_g_icono.configure(text="📁", fg=CIAN)
            self.chip_g1.configure(text="Modo carpeta")
            self.chip_g2.configure(text="Sin cuenta de correo")
        elif self.conectado:
            self.chip_g_icono.configure(text="✉", fg="#EA4335")
            self.chip_g1.configure(text="Conectado a Gmail")
            self.chip_g2.configure(text=email)
        else:
            self.chip_g_icono.configure(text="✉", fg=NARANJA)
            self.chip_g1.configure(text="Sin sesión iniciada")
            self.chip_g2.configure(text="Inicia sesión en Monitoreo")
        self.lbl_carpeta.configure(text=self.carpeta or "(ninguna carpeta elegida)")
        self.btn_carpeta.state(["!disabled"] if en_carpeta else ["disabled"])
        self.btn_login.state(["disabled"] if (self.conectado or en_carpeta) else ["!disabled"])
        self.btn_logout.state(["!disabled"] if self.conectado else ["disabled"])
        for b in (self.btn_monitoreo, self.btn_ahora, self.btn_prueba):
            b.state(["!disabled"] if self.listo else ["disabled"])
        ok = google_oauth.cliente_cargado()
        self.lbl_cred.configure(text="✔ Credenciales de Google cargadas" if ok
                                else "✖ Faltan las credenciales de Google (archivo google_client.json)",
                                fg=VERDE if ok else ROJO)
        self._actualizar_estado()

    def _actualizar_estado(self):
        activo = self.monitoreando
        marca = f"● Monitoreando cada {self.minutos_activos:g} min" if activo else "○ Monitoreo detenido"
        self.lbl_estado.configure(text=f"{marca}  —  {self.ultima_revision}", fg=VERDE if activo else MUTED)
        color = VERDE if activo else NARANJA
        self.chip_m_icono.configure(fg=color)
        self.chip_m1.configure(text="Monitoreo Activo" if activo else "Monitoreo Detenido", fg=color)
        self.chip_m2.configure(text=f"Última revisión: {self.hora_revision}" if self.hora_revision else "Sin revisar todavía")
        self.tarjeta_prot.poner(activo)
        self._dibujar_sistema()

    def _poner_monitoreo(self, activo):
        self.monitoreando = activo
        self.btn_monitoreo.configure(text="■  Detener monitoreo" if activo else "▶  Iniciar monitoreo")
        self.btn_monitoreo.estilo("peligro" if activo else "primario")
        self._actualizar_estado()

    # ------------------------------------------------------------------ tabla, selección y detalle
    def _insertar(self, reg):
        idx = len(self.registros)
        self.registros.append(reg)
        v = reg["veredicto"]
        estado = self.ETIQ_V[v] + (" · contenido" if reg.get("contenido") else "")
        riesgo = "—" if reg.get("puntaje") is None else str(reg["puntaje"])
        self.tree.insert("", 0, iid=str(idx), tags=(self.TAG_V[v],), values=(
            str(reg.get("fecha", ""))[11:19] or "—", reg["remitente"], reg["asunto"], riesgo, estado))

    def _seleccionar(self, idx):
        self.sel = idx
        for d in self.detalles:
            d.mostrar(self.registros[idx])
        self._dibujar_recientes()
        if hasattr(self, "tree") and self.tree.exists(str(idx)) and self.tree.selection() != (str(idx),):
            self.tree.selection_set(str(idx))
            self.tree.see(str(idx))

    def _al_seleccionar(self, _evento=None):
        sel = self.tree.selection()
        if sel and int(sel[0]) != self.sel:
            self._seleccionar(int(sel[0]))

    def _detalle_vacio(self):
        self.sel = None
        for d in self.detalles:
            d.vacio()

    # ------------------------------------------------------------------ gráficos
    def _actualizar_resumen(self):
        r = historial.resumen(self.registros)
        dias = historial.por_dia(self.registros, 7)
        series = {"total": [d["legitimo"] + d["sospechoso"] + d["phishing"] for d in dias],
                  "phishing": [d["phishing"] for d in dias], "legitimo": [d["legitimo"] for d in dias],
                  "sospechoso": [d["sospechoso"] for d in dias]}
        for clave, k in self.kpi.items():
            k.poner(r[clave], series[clave], _cambio(series[clave]))
        amenazas_hoy = dias[-1]["phishing"] + dias[-1]["sospechoso"]
        self.items_menu["alertas"].poner_insignia(min(amenazas_hoy, 99))
        self._dibujar_campana(amenazas_hoy)
        self._dibujar_paneles()

    def _dibujar_paneles(self):
        if not hasattr(self, "lienzos") or len(self.lienzos) < 6:
            return
        self._dibujar_gauge()
        self._dibujar_tendencia()
        self._dibujar_sistema()
        self._dibujar_recientes()
        self._dibujar_dias()
        self._dibujar_tipos()
        self._dibujar_dominios()

    def _dibujar_gauge(self):
        c = self.lienzos.get("riesgo")
        if c is None or c.winfo_width() < 60:
            return
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        r = historial.resumen(self.registros)
        tipos = historial.por_tipo(self.registros, 4)
        total_t = sum(t[3] for t in tipos)
        riesgo = 100 * (r["phishing"] + r["sospechoso"]) / r["total"] if r["total"] else 0
        radio = min(56, h / 2 - 10)
        cx, cy = radio + 20, h / 2
        partes = [(t[3], COLORES_TIPO[i % len(COLORES_TIPO)]) for i, t in enumerate(tipos)]
        graficos.dona(c, cx, cy, radio, 13, partes, f"{riesgo:.1f}%", "Riesgo Actual")
        x0, fnt = cx + radio + 30, tkfont.Font(family=FUENTE, size=10)
        if not tipos:
            c.create_text(x0, cy, anchor="w", fill=VERDE, font=f(10, "bold"), width=max(60, w - x0 - 6),
                          text="Sin amenazas detectadas" if r["total"] else "Sin datos todavía")
            return
        for i, (nombre, _ic, _mitre, cant) in enumerate(tipos):
            y = cy + (i - (len(tipos) - 1) / 2) * 30
            c.create_oval(x0, y - 5, x0 + 10, y + 5, fill=COLORES_TIPO[i % len(COLORES_TIPO)], outline="")
            c.create_text(x0 + 20, y, anchor="w", fill=TXT, font=fnt,
                          text=recortar(CORTO.get(nombre, nombre), fnt, max(40, w - x0 - 80)))
            c.create_text(w - 4, y, anchor="e", fill="white", font=f(10, "bold"), text=f"{100 * cant / total_t:.1f}%")

    def _dibujar_tendencia(self):
        c = self.lienzos.get("tendencia")
        if c is not None:
            graficos.tendencia(c, historial.por_dia(self.registros, 7))

    def _dibujar_sistema(self):
        c = self.lienzos.get("sistema")
        if c is None or c.winfo_width() < 250:
            return
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        if self.fuente == "carpeta":
            correo = ("Modo carpeta", AZUL)
        elif self.conectado:
            correo = ("Conectado", VERDE)
        else:
            correo = ("Sin sesión", NARANJA)
        if self.alertas_activas and self.tg_listo:
            tg = ("Activo", VERDE)
        elif self.alertas_activas:
            tg = ("Sin configurar", NARANJA)
        else:
            tg = ("Apagado", MUTED)
        filas = [("⚙", "Motor de detección", ("Activo", VERDE)),
                 ("✉", "Conexión de correo", correo),
                 ("✈", "Alertas por Telegram", tg),
                 ("⟳", "Actualización de listas", ("Actualizada", VERDE)),
                 ("🛡", "Respuesta automática", ("Activa", VERDE) if self.auto_activa else ("Apagada", MUTED))]
        zona = w - 138
        paso = min(32, (h - 4) / len(filas))
        fnt = tkfont.Font(family=FUENTE, size=10)
        for i, (glifo, nombre, (estado, color)) in enumerate(filas):
            y = 16 + i * paso
            c.create_text(10, y, text=glifo, fill=color if glifo != "✉" else "#EA4335", font=("Segoe UI Symbol", 12))
            c.create_text(30, y, anchor="w", fill=TXT, font=fnt, text=recortar(nombre, fnt, zona - 150))
            pastilla(c, zona - 104, y, estado, color, ancho_min=100, tam=9, punto=False)
        # escudo
        activo = self.monitoreando
        cx = w - 66
        rr(c, w - 132, 0, w, h, 14, fill=mezclar(CARD, VERDE if activo else NARANJA, 0.12), outline="")
        graficos.escudo(c, cx, 52, 56, 64, VERDE if activo else NARANJA, brillo=True)
        c.create_text(cx, 112, width=116, justify="center", fill=TXT, font=f(9, "bold"),
                      text="Tu bandeja de entrada está protegida" if activo else "Monitoreo detenido")

    def _dibujar_recientes(self):
        c = self.lienzo_rec
        w, h = c.winfo_width(), c.winfo_height()
        if w < 300:
            return
        c.delete("all")
        fh, fnt = f(10, "bold"), tkfont.Font(family=FUENTE, size=10)
        x = {"hora": 14, "rem": 0.095 * w, "asu": 0.36 * w, "rie": 0.615 * w, "est": 0.73 * w, "acc": 0.905 * w}
        rr(c, 0, 0, w, 34, 8, fill="#16285A", outline="")
        for clave, titulo in (("hora", "Hora"), ("rem", "Remitente"), ("asu", "Asunto"), ("rie", "Riesgo"),
                              ("est", "Estado"), ("acc", "Acciones")):
            c.create_text(x[clave], 17, text=titulo, anchor="w", fill=TXT, font=fh)
        alto_fila = 38
        cuantas = max(0, int((h - 34) // alto_fila))
        self._filas_rec = []
        recientes = list(reversed(self.registros))[:cuantas]
        if not self.registros:
            c.create_text(w / 2, 34 + max(40, (h - 34) / 2), fill=MUTED, font=f(10),
                          text="Todavía no hay correos analizados. Pulsa «Revisar ahora» en Monitoreo.")
        for i, reg in enumerate(recientes):
            idx = len(self.registros) - 1 - i
            y0 = 34 + i * alto_fila
            yc = y0 + alto_fila / 2
            if idx == self.sel:
                rr(c, 0, y0 + 2, w, y0 + alto_fila - 2, 8, fill="#1D3C86", outline="")
            elif i % 2 == 0:
                rr(c, 0, y0 + 2, w, y0 + alto_fila - 2, 8, fill="#12244E", outline="")
            riesgo, estado, color = RIESGO_V[reg["veredicto"]]
            c.create_text(x["hora"], yc, anchor="w", fill=TXT, font=fnt, text=str(reg.get("fecha", ""))[11:19] or "—")
            c.create_text(x["rem"], yc, anchor="w", fill=TXT, font=fnt, text=recortar(reg["remitente"], fnt, x["asu"] - x["rem"] - 12))
            c.create_text(x["asu"], yc, anchor="w", fill=TXT, font=fnt, text=recortar(reg["asunto"], fnt, x["rie"] - x["asu"] - 12))
            pastilla(c, x["rie"], yc, riesgo, color, ancho_min=72)
            pastilla(c, x["est"], yc, estado, color, ancho_min=100)
            c.create_text(x["acc"], yc, anchor="w", fill=MUTED, font=("Segoe UI Symbol", 13), text="👁")
            self._filas_rec.append((y0, y0 + alto_fila, idx))

    def _clic_recientes(self, e):
        for y0, y1, idx in self._filas_rec:
            if y0 <= e.y < y1:
                self._seleccionar(idx)
                if e.x > 0.9 * self.lienzo_rec.winfo_width():
                    self._det_informe(0)
                return

    def _dibujar_dias(self):
        c = self.lienzos.get("dias")
        if c is not None:
            graficos.barras_dias(c, historial.por_dia(self.registros, 7))

    def _dibujar_tipos(self):
        c = self.lienzos.get("tipos")
        if c is not None:
            filas = [(f"{ic} {nom}", cant, mitre) for nom, ic, mitre, cant in historial.por_tipo(self.registros, 5)]
            graficos.barras_h(c, filas, lambda mitre: MORADO if mitre else MUTED, "Sin amenazas detectadas")

    def _dibujar_dominios(self):
        c = self.lienzos.get("dominios")
        if c is not None:
            filas = [(dom, cant, riesgo) for dom, cant, riesgo in historial.top_dominios(self.registros, 5)]
            graficos.barras_h(c, filas, lambda riesgo: ROJO if riesgo >= detector.UMBRAL_PHISHING else NARANJA,
                              "Sin dominios de riesgo")

    # ------------------------------------------------------------------ editor de dominios
    def _editar_listas(self):
        v = tk.Toplevel(self)
        v.title("Mis dominios")
        v.configure(bg=BG)
        v.transient(self)
        cajas = {}
        for n, (archivo, titulo, conjunto) in enumerate((
                ("dominios_confiables.txt", "Confiables (uno por línea)", detector.DOMINIOS_CONFIABLES),
                ("dominios_bloqueados.txt", "Bloqueados (uno por línea)", detector.DOMINIOS_BLOQUEADOS))):
            tk.Label(v, text=titulo, bg=BG, fg=TXT, font=f(10, "bold")).grid(row=0, column=n, sticky="w", padx=14, pady=(14, 6))
            caja = scrolledtext.ScrolledText(v, width=44, height=22, font=("Consolas", 10), wrap="word", bg=CARD,
                                             fg=TXT, insertbackground=TXT, relief="flat", highlightthickness=1,
                                             highlightbackground=BORDE, padx=8, pady=8)
            caja.grid(row=1, column=n, padx=14)
            ruta = configuracion.BASE / archivo
            caja.insert("1.0", ruta.read_text(encoding="utf-8") if ruta.exists() else "")
            cajas[archivo] = (caja, conjunto)

        def guardar():
            for archivo, (caja, conjunto) in cajas.items():
                (configuracion.BASE / archivo).write_text(caja.get("1.0", "end").strip() + "\n", encoding="utf-8")
                conjunto.clear()
                conjunto.update(detector._cargar_lista(archivo))
            self._log("Listas de dominios guardadas.")
            v.destroy()

        Boton(v, "Guardar", guardar, "primario").grid(row=2, column=1, sticky="e", padx=14, pady=14)
        v.grab_set()
