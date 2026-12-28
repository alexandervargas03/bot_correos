#!/usr/bin/env python3
"""
Informe del correo: análisis forense, enlaces, cabeceras, adjuntos y asistente de ciberseguridad.

Se abre desde el panel (botones «Informe forense» y «Explicar») y desde el Centro de respuesta.
Recibe un registro del historial (historial.desde_resultado).
"""
import queue
import threading

import clasificacion
import configuracion
import explicador

AZUL, ACENTO, ROJO, NARANJA, VERDE = "#0F2B46", "#2563EB", "#DC2626", "#F59E0B", "#16A34A"
FONDO, TARJETA, BORDE, TEXTO, GRIS = "#F3F5F9", "#FFFFFF", "#E2E8F0", "#1E293B", "#64748B"
COLOR_V = {"PHISHING": ROJO, "SOSPECHOSO": NARANJA, "LEGÍTIMO": VERDE}
ICONO_V = {"PHISHING": "⛔", "SOSPECHOSO": "⚠", "LEGÍTIMO": "✔"}
COLOR_AUTH = {"pass": VERDE, "fail": ROJO, "softfail": ROJO, "none": ROJO, "ausente": GRIS}


def _bytes(n):
    return f"{n} B" if n < 1024 else f"{n / 1024:.1f} KB" if n < 1048576 else f"{n / 1048576:.1f} MB"


class InformeCorreo:
    def __init__(self, maestro, reg, pestana=0):
        import tkinter as tk
        from tkinter import ttk
        self.tk, self.ttk = tk, ttk
        self.reg = reg
        self.cola = queue.Queue()
        self.win = tk.Toplevel(maestro)
        self.win.title("Informe del correo")
        self.win.geometry("980x700")
        self.win.minsize(860, 600)
        self.win.configure(bg=FONDO)
        self._cabecera()
        self.nb = ttk.Notebook(self.win)
        self.nb.pack(fill="both", expand=True, padx=14, pady=(10, 14))
        for titulo, fn in (("Resumen", self._tab_resumen), ("Enlaces", self._tab_enlaces),
                           ("Cabeceras y autenticación", self._tab_cabeceras), ("Adjuntos", self._tab_adjuntos),
                           ("Asistente", self._tab_asistente)):
            marco = ttk.Frame(self.nb, padding=14)
            self.nb.add(marco, text=titulo)
            fn(marco)
        try:
            self.nb.select(pestana)
        except Exception:
            pass
        self._sondear()

    # ------------------------------------------------------------------ cabecera
    def _cabecera(self):
        tk, reg = self.tk, self.reg
        v = reg["veredicto"]
        cab = tk.Frame(self.win, bg=AZUL)
        cab.pack(fill="x")
        izq = tk.Frame(cab, bg=AZUL)
        izq.pack(side="left", padx=18, pady=12)
        tk.Label(izq, text="🔬  Informe del correo", bg=AZUL, fg="white", font=("Segoe UI", 15, "bold")).pack(anchor="w")
        tk.Label(izq, text=f"{reg.get('nombre') or ''} <{reg['remitente']}>  ·  {str(reg['asunto'])[:70]}", bg=AZUL,
                 fg="#9FB3C8", font=("Segoe UI", 9)).pack(anchor="w")
        puntaje = reg.get("puntaje")
        tk.Label(cab, text=f"{ICONO_V[v]} {v}" + (f"   {puntaje}/100" if puntaje is not None else ""),
                 bg=COLOR_V[v], fg="white", font=("Segoe UI", 13, "bold"), padx=16, pady=8).pack(side="right", padx=18)

    # ------------------------------------------------------------------ resumen
    def _tab_resumen(self, marco):
        tk, reg = self.tk, self.reg
        e = explicador.explicar(reg)
        tk.Label(marco, text=e["resumen"], bg=FONDO, fg=TEXTO, font=("Segoe UI", 11), wraplength=880,
                 justify="left").pack(anchor="w")
        if reg.get("nota"):
            tk.Label(marco, text="ℹ  " + reg["nota"], bg=FONDO, fg=ACENTO, font=("Segoe UI", 10, "bold"),
                     wraplength=880, justify="left").pack(anchor="w", pady=(6, 0))
        if reg.get("tipos"):
            fila = tk.Frame(marco, bg=FONDO)
            fila.pack(anchor="w", pady=(10, 0))
            for t in reg["tipos"]:
                tk.Label(fila, text=clasificacion.etiqueta(t), bg="#EDE9FE", fg="#5B21B6", font=("Segoe UI", 9, "bold"),
                         padx=10, pady=3).pack(side="left", padx=(0, 6))
        tk.Label(marco, text="¿Por qué este puntaje?", bg=FONDO, fg=TEXTO, font=("Segoe UI", 11, "bold")).pack(
            anchor="w", pady=(16, 4))
        desglose = reg.get("desglose") or []
        if not desglose:
            tk.Label(marco, text="No se encontró ninguna señal de riesgo." if reg.get("puntaje") == 0 else
                     "Este correo se analizó con una versión anterior y no tiene el desglose guardado.",
                     bg=FONDO, fg=GRIS).pack(anchor="w")
            return
        lienzo = tk.Canvas(marco, bg=FONDO, highlightthickness=0, height=34 * len(desglose) + 40)
        lienzo.pack(fill="x")
        lienzo.bind("<Configure>", lambda ev: self._dibujar_desglose(lienzo, desglose))
        self._dibujar_desglose(lienzo, desglose)

    def _dibujar_desglose(self, c, desglose):
        c.delete("all")
        ancho = max(c.winfo_width(), 700)
        maximo = max(d["puntos"] for d in desglose)
        x0, x1 = 270, ancho - 70
        for n, d in enumerate(desglose):
            y = 18 + n * 34
            nombre = explicador.nombre_senal(d["clave"])
            c.create_text(4, y - 6, anchor="w", text=nombre, fill=TEXTO, font=("Segoe UI", 10, "bold"))
            c.create_text(4, y + 8, anchor="w", text=d.get("detalle", "")[:48], fill=GRIS, font=("Segoe UI", 8))
            c.create_rectangle(x0, y - 8, x1, y + 8, fill=BORDE, outline="")
            c.create_rectangle(x0, y - 8, x0 + (x1 - x0) * d["puntos"] / max(maximo, 1), y + 8, fill=ACENTO, outline="")
            c.create_text(x1 + 8, y, anchor="w", text=f"+{d['puntos']}", fill=TEXTO, font=("Segoe UI", 10, "bold"))
        y = 18 + len(desglose) * 34
        bruto = self.reg.get("puntaje_bruto", self.reg.get("puntaje"))
        texto = f"Suma: {bruto}"
        if bruto is not None and self.reg.get("puntaje") is not None and bruto > self.reg["puntaje"]:
            texto += f"  →  el máximo es {self.reg['puntaje']}/100"
        c.create_text(4, y, anchor="w", text=texto, fill=TEXTO, font=("Segoe UI", 10, "bold"))

    # ------------------------------------------------------------------ enlaces
    def _tab_enlaces(self, marco):
        tk, ttk = self.tk, self.ttk
        enlaces = self.reg.get("enlaces") or []
        tk.Label(marco, text="Análisis estático: el bot revisa cada enlace sin abrirlo, así que no se expone a sitios maliciosos.",
                 bg=FONDO, fg=GRIS, font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 8))
        if not enlaces:
            tk.Label(marco, text="Este correo no contiene enlaces (o se analizó con una versión anterior).",
                     bg=FONDO, fg=GRIS).pack(anchor="w")
            return
        arbol = ttk.Treeview(marco, columns=("nivel", "riesgo", "destino", "motivos"), show="headings", height=8)
        for c, t, a in (("nivel", "Nivel", 90), ("riesgo", "Riesgo", 60), ("destino", "Destino real", 280),
                        ("motivos", "Por qué", 440)):
            arbol.heading(c, text=t)
            arbol.column(c, width=a, anchor="center" if c in ("nivel", "riesgo") else "w")
        arbol.tag_configure("peligroso", background="#FECACA", foreground="#7F1D1D")
        arbol.tag_configure("dudoso", background="#FEF3C7", foreground="#78350F")
        arbol.tag_configure("sin señales", background="#F0FDF4", foreground=TEXTO)
        for e in enlaces:
            arbol.insert("", "end", tags=(e["nivel"],), values=(e["nivel"].capitalize(), e["riesgo"], e["host"] or e["url"],
                                                              " ".join(e["motivos"]) or "Sin señales de riesgo."))
        arbol.pack(fill="both", expand=True)
        self.det_enlace = tk.Label(marco, text="", bg=FONDO, fg=TEXTO, wraplength=880, justify="left",
                                   font=("Segoe UI", 9))
        self.det_enlace.pack(anchor="w", pady=(8, 0))

        def al_elegir(_=None):
            sel = arbol.selection()
            if sel:
                e = enlaces[arbol.index(sel[0])]
                visible = f"El enlace dice: «{e['visible']}»\n" if e.get("visible") else ""
                self.det_enlace.configure(text=f"{visible}Dirección completa: {e['url']}")
        arbol.bind("<<TreeviewSelect>>", al_elegir)

    # ------------------------------------------------------------------ cabeceras
    def _tab_cabeceras(self, marco):
        tk, ttk = self.tk, self.ttk
        f = self.reg.get("forense")
        if not f:
            tk.Label(marco, text="Este correo se analizó con una versión anterior y no tiene el análisis forense guardado.",
                     bg=FONDO, fg=GRIS).pack(anchor="w")
            return
        tk.Label(marco, text="Autenticación del remitente", bg=FONDO, fg=TEXTO, font=("Segoe UI", 11, "bold")).pack(anchor="w")
        fila = tk.Frame(marco, bg=FONDO)
        fila.pack(anchor="w", pady=(6, 2))
        for nombre in ("spf", "dkim", "dmarc"):
            valor = f["autenticacion"].get(nombre, "ausente")
            tk.Label(fila, text=f"{nombre.upper()}: {valor}", bg=COLOR_AUTH.get(valor, GRIS), fg="white",
                     font=("Segoe UI", 10, "bold"), padx=14, pady=5).pack(side="left", padx=(0, 8))
        tk.Label(marco, text="SPF, DKIM y DMARC confirman que el correo salió de los servidores reales del dominio. "
                             "«fail», «none» o «ausente» significa que nadie lo garantiza.", bg=FONDO, fg=GRIS,
                 font=("Segoe UI", 9), wraplength=880, justify="left").pack(anchor="w", pady=(0, 10))

        tk.Label(marco, text="Coherencia del remitente", bg=FONDO, fg=TEXTO, font=("Segoe UI", 11, "bold")).pack(anchor="w")
        t1 = ttk.Treeview(marco, columns=("campo", "valor", "res", "nota"), show="headings", height=3)
        for c, t, a in (("campo", "Campo", 230), ("valor", "Valor", 170), ("res", "Resultado", 80), ("nota", "Detalle", 400)):
            t1.heading(c, text=t)
            t1.column(c, width=a, anchor="center" if c == "res" else "w")
        t1.tag_configure("mal", background="#FECACA", foreground="#7F1D1D")
        t1.tag_configure("bien", background="#F0FDF4", foreground=TEXTO)
        for c in f.get("consistencia", []):
            t1.insert("", "end", tags=("mal" if c["ok"] is False else "bien",),
                      values=(c["campo"], c["valor"], {True: "✔ Bien", False: "✖ Mal", None: "ℹ Info"}[c["ok"]], c["nota"]))
        t1.pack(fill="x", pady=(4, 10))

        tk.Label(marco, text="Cabeceras del mensaje", bg=FONDO, fg=TEXTO, font=("Segoe UI", 11, "bold")).pack(anchor="w")
        t2 = ttk.Treeview(marco, columns=("campo", "valor"), show="headings", height=8)
        t2.heading("campo", text="Cabecera")
        t2.heading("valor", text="Valor")
        t2.column("campo", width=200)
        t2.column("valor", width=700)
        for nombre, valor in f.get("cabeceras", []):
            t2.insert("", "end", values=(nombre, valor))
        t2.pack(fill="both", expand=True, pady=(4, 0))

    # ------------------------------------------------------------------ adjuntos
    def _tab_adjuntos(self, marco):
        tk, ttk = self.tk, self.ttk
        f = self.reg.get("forense") or {}
        adj = f.get("adjuntos") or []
        if not adj:
            tk.Label(marco, text="Este correo no tiene adjuntos.", bg=FONDO, fg=GRIS).pack(anchor="w")
            return
        tk.Label(marco, text="El tipo real se identifica por el contenido del archivo, no por su nombre. "
                             "Copia el SHA-256 y búscalo en virustotal.com para saber si ya se reportó como malicioso.",
                 bg=FONDO, fg=GRIS, font=("Segoe UI", 9), wraplength=880, justify="left").pack(anchor="w", pady=(0, 8))
        arbol = ttk.Treeview(marco, columns=("n", "t", "r", "c", "h"), show="headings", height=6)
        for c, t, a in (("n", "Archivo", 180), ("t", "Tamaño", 70), ("r", "Tipo real", 210), ("c", "¿Es lo que dice?", 110),
                        ("h", "SHA-256", 330)):
            arbol.heading(c, text=t)
            arbol.column(c, width=a, anchor="center" if c in ("t", "c") else "w")
        arbol.tag_configure("mal", background="#FECACA", foreground="#7F1D1D")
        arbol.tag_configure("bien", background="#F0FDF4", foreground=TEXTO)
        for a in adj:
            malo = a["disfrazado"] or not a["coincide"]
            arbol.insert("", "end", tags=("mal" if malo else "bien",), values=(
                a["nombre"], _bytes(a["tamano"]), a["tipo_real"],
                "✖ Disfrazado" if a["disfrazado"] else "✖ No coincide" if not a["coincide"] else "✔ Sí", a["sha256"]))
        arbol.pack(fill="x")

        def copiar():
            sel = arbol.selection()
            if sel:
                self.win.clipboard_clear()
                self.win.clipboard_append(adj[arbol.index(sel[0])]["sha256"])
        ttk.Button(marco, text="📋  Copiar SHA-256 del archivo elegido", command=copiar).pack(anchor="w", pady=10)

    # ------------------------------------------------------------------ asistente
    def _tab_asistente(self, marco):
        tk, ttk = self.tk, self.ttk
        tk.Label(marco, text="💬  Explicación en lenguaje sencillo", bg=FONDO, fg=TEXTO,
                 font=("Segoe UI", 12, "bold")).pack(anchor="w")
        self.txt = tk.Text(marco, bg=TARJETA, fg=TEXTO, font=("Segoe UI", 11), wrap="word", relief="flat", padx=14,
                           pady=10, height=16, highlightbackground=BORDE, highlightthickness=1)
        self.txt.pack(fill="both", expand=True, pady=(8, 8))
        self.txt.tag_configure("h", font=("Segoe UI", 11, "bold"), foreground=ACENTO, spacing1=8)
        self.txt.tag_configure("ia", foreground="#5B21B6")
        self._mostrar_texto()
        fila = tk.Frame(marco, bg=FONDO)
        fila.pack(fill="x")
        self.btn_ia = ttk.Button(fila, text="🤖  Explicar con IA", style="Accion.TButton", command=self._explicar_ia)
        self.btn_ia.pack(side="left")
        ttk.Button(fila, text="📋  Copiar explicación", command=self._copiar).pack(side="left", padx=8)
        self.lbl_ia = tk.Label(fila, text="Opcional: usa la API de Claude con tu propia clave. Solo se envía el dominio, "
                                          "el asunto y las señales (no el cuerpo ni los adjuntos).",
                               bg=FONDO, fg=GRIS, font=("Segoe UI", 8), wraplength=560, justify="left")
        self.lbl_ia.pack(side="left", padx=10)

    def _mostrar_texto(self, extra=None):
        e = explicador.explicar(self.reg)
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.insert("end", e["resumen"] + "\n")
        if e["por_que"]:
            self.txt.insert("end", "\n¿Por qué?\n", "h")
            for p in e["por_que"]:
                self.txt.insert("end", f"• {p['titulo']}: {p['explicacion']}\n")
        self.txt.insert("end", "\n¿Qué hacer?\n", "h")
        for n, t in enumerate(e["que_hacer"], 1):
            self.txt.insert("end", f"{n}. {t}\n")
        if extra:
            self.txt.insert("end", "\nExplicación de la IA\n", "h")
            self.txt.insert("end", extra + "\n", "ia")
        self.txt.configure(state="disabled")

    def _copiar(self):
        self.win.clipboard_clear()
        self.win.clipboard_append(explicador.texto_plano(self.reg))

    def _explicar_ia(self):
        from tkinter import messagebox, simpledialog
        clave = configuracion.obtener_secreto("anthropic_api")
        if not clave:
            clave = simpledialog.askstring("Clave de la API de Anthropic",
                                           "Pega tu clave de API (se guarda en el Administrador de credenciales):",
                                           show="*", parent=self.win)
            if not clave:
                return
            configuracion.guardar_secreto("anthropic_api", clave.strip())
        envio = explicador.datos_a_enviar(self.reg)
        if not messagebox.askyesno("Enviar a la IA", "Se enviarán a la API de Anthropic SOLO estos datos:\n\n"
                                   f"• Dominio del remitente: {envio['dominio_remitente']}\n• Asunto\n• Señales detectadas "
                                   f"({len(envio['señales'])})\n\nNo se envía el cuerpo del correo ni los adjuntos. ¿Continuar?",
                                   parent=self.win):
            return
        self.btn_ia.state(["disabled"])
        self.lbl_ia.configure(text="Consultando a la IA…")

        def trabajo():
            try:
                self.cola.put(("ok", explicador.explicar_con_ia(self.reg, clave.strip())))
            except explicador.ErrorIA as e:
                self.cola.put(("error", str(e)))
            except Exception as e:  # nunca dejar el botón bloqueado
                self.cola.put(("error", f"Error inesperado ({type(e).__name__})."))
        threading.Thread(target=trabajo, daemon=True).start()

    def _sondear(self):
        try:
            tipo, valor = self.cola.get_nowait()
        except queue.Empty:
            pass
        else:
            self.btn_ia.state(["!disabled"])
            if tipo == "ok":
                self._mostrar_texto(valor)
                self.lbl_ia.configure(text="Explicación generada por IA. Revísala: puede equivocarse.")
            else:
                self.lbl_ia.configure(text=valor)
        try:
            self.win.after(300, self._sondear)
        except Exception:
            pass


def abrir(maestro, reg, pestana=0):
    """Abre el informe de un correo (registro del historial). pestana: 0 Resumen … 4 Asistente."""
    return InformeCorreo(maestro, reg, pestana)
