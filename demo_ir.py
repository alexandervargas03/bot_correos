#!/usr/bin/env python3
"""
Modo demostración: muestra en vivo cómo el playbook de Respuesta a Incidentes (IR) se ejecuta solo.

Toma los correos de ejemplo (carpeta correos_prueba/), los analiza con el detector real y anima
las fases del ciclo de respuesta a incidentes (basado en NIST SP 800-61):
Detección -> Contención -> Erradicación -> Recuperación -> Lecciones aprendidas.

Es solo una demostración: NO escribe en el Excel, NO copia nada a cuarentena y NO toca tu buzón.
Si Telegram está configurado, envía al celular una alerta real con botones (bloquear, cuarentena,
legítimo); lo que toques se refleja en esta ventana, pero las acciones son simuladas.

Uso:
    python demo_ir.py            # abre la ventana
    python demo_ir.py --texto    # versión de consola (sin ventana)
También se abre desde la aplicación con el botón «🎬 Modo demo».
"""
import queue
import sys
import threading
from pathlib import Path

import configuracion
import detector

FASES = [
    ("Detección", "🔍"),
    ("Contención", "🧱"),
    ("Erradicación", "🧹"),
    ("Recuperación", "♻"),
    ("Lecciones", "📝"),
]
_PREFIJOS = {"CONTENCIÓN": 1, "ERRADICACIÓN": 2, "RECUPERACIÓN": 3, "LECCIONES": 4}

COLOR = {"PHISHING": "#EF4444", "SOSPECHOSO": "#F59E0B", "LEGÍTIMO": "#22C55E"}
ICONO = {"PHISHING": "🔴", "SOSPECHOSO": "🟠", "LEGÍTIMO": "🟢"}
FONDO, PANEL, TEXTO, APAGADO = "#0B1F33", "#13304D", "#EAF2F8", "#4A6580"


# ---------------------------------------------------------------- lógica (sin ventana)
def cargar_casos(carpeta=None):
    """Analiza con el detector real todos los .eml de la carpeta de ejemplos."""
    carpeta = Path(carpeta) if carpeta else configuracion.BASE / "correos_prueba"
    casos = []
    for ruta in sorted(carpeta.glob("*.eml")):
        casos.append(detector.analizar_bytes(ruta.read_bytes(), ruta.name))
    return casos


def plan_demo(r):
    """Pasos del playbook para un correo ya analizado: lista de (fase, texto, tipo).

    tipo: 'info' (detalle), 'alerta' (hallazgo), 'accion' (acción del playbook), 'ok' (todo bien).
    """
    pasos = []
    if r["veredicto"] == "LEGÍTIMO":
        nota = r.get("nota") or "Sin señales de riesgo."
        pasos.append((0, f"{nota}", "ok"))
        pasos.append((0, "Se entrega al buzón normalmente. No se activa el playbook.", "ok"))
        return pasos
    for h in r["hallazgos"][:5]:
        pasos.append((0, f"Señal: {h}", "alerta"))
    if len(r["hallazgos"]) > 5:
        pasos.append((0, f"…y {len(r['hallazgos']) - 5} señal(es) más.", "info"))
    for accion in r["playbook"]:
        etiqueta, _, resto = accion.partition(":")
        fase = _PREFIJOS.get(etiqueta.strip().upper())
        if fase is None:  # acciones sin prefijo (caso SOSPECHOSO): pertenecen a la contención
            fase, resto = 1, accion
        resto = resto.strip()
        pasos.append((fase, resto[:1].upper() + resto[1:], "accion"))
    return pasos


def resumen(casos):
    cuenta = {"PHISHING": 0, "SOSPECHOSO": 0, "LEGÍTIMO": 0}
    for r in casos:
        cuenta[r["veredicto"]] += 1
    return cuenta


# ---------------------------------------------------------------- ventana
class VentanaDemo:
    """Ventana de demostración. Se crea con VentanaDemo(maestro, casos, enviar=funcion_o_None)."""

    def __init__(self, maestro, casos, enviar=None):
        import tkinter as tk
        from tkinter import ttk
        self.tk, self.ttk = tk, ttk
        self.casos = casos
        self.enviar = enviar  # función(resultado) que manda la alerta con botones a Telegram, o None
        self.cola_ev = queue.Queue()  # toques de botones llegados desde el celular (otro hilo)
        self.gen = None
        self.id_after = None
        self.fases_encendidas = set()
        self.color_activo = COLOR["LEGÍTIMO"]

        self.win = tk.Toplevel(maestro)
        self.win.title("Modo demostración – Respuesta automática a incidentes")
        self.win.geometry("1020x680")
        self.win.minsize(900, 620)
        self.win.configure(bg=FONDO)
        self.win.protocol("WM_DELETE_WINDOW", self.cerrar)
        self._construir()
        self._reiniciar()
        if self.enviar is not None:
            import respuesta_telegram
            self._suscripcion = self.cola_ev.put
            respuesta_telegram.suscribir(self._suscripcion)
            respuesta_telegram.iniciar_escucha()
        self._sondear()

    # -- interfaz
    def _construir(self):
        tk, ttk = self.tk, self.ttk
        cab = tk.Frame(self.win, bg=FONDO)
        cab.pack(fill="x", padx=18, pady=(14, 4))
        tk.Label(cab, text="🛡  Playbook automatizado de Respuesta a Incidentes", bg=FONDO, fg=TEXTO,
                 font=("Segoe UI", 18, "bold")).pack(anchor="w")
        tk.Label(cab, text="Cada correo se analiza y el bot ejecuta solo las fases del ciclo de respuesta "
                           "(basado en NIST SP 800-61). Modo demostración: no modifica tu buzón ni tus reportes.",
                 bg=FONDO, fg="#9FB7CC", font=("Segoe UI", 10), wraplength=960, justify="left").pack(anchor="w")

        # línea de tiempo de fases
        self.lienzo = tk.Canvas(self.win, height=120, bg=PANEL, highlightthickness=0)
        self.lienzo.pack(fill="x", padx=18, pady=(10, 6))
        self.lienzo.bind("<Configure>", lambda e: self._dibujar_fases())

        cuerpo = tk.Frame(self.win, bg=FONDO)
        cuerpo.pack(fill="both", expand=True, padx=18, pady=4)

        # izquierda: lista de correos
        izq = tk.Frame(cuerpo, bg=FONDO)
        izq.pack(side="left", fill="y", padx=(0, 12))
        tk.Label(izq, text="Bandeja de entrada (simulada)", bg=FONDO, fg=TEXTO,
                 font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(0, 4))
        st = ttk.Style(self.win)
        st.configure("Demo.Treeview", rowheight=30, font=("Segoe UI", 10), background=PANEL,
                     fieldbackground=PANEL, foreground=TEXTO)
        st.map("Demo.Treeview", background=[("selected", "#245A8C")], foreground=[("selected", "white")])
        self.arbol = ttk.Treeview(izq, columns=("estado", "asunto"), show="headings", height=9,
                                  style="Demo.Treeview", selectmode="none")
        self.arbol.heading("estado", text="Estado")
        self.arbol.heading("asunto", text="Asunto")
        self.arbol.column("estado", width=120, anchor="w")
        self.arbol.column("asunto", width=300, anchor="w")
        self.arbol.pack(fill="y", expand=True)

        # derecha: medidor + veredicto + registro
        der = tk.Frame(cuerpo, bg=FONDO)
        der.pack(side="left", fill="both", expand=True)
        fila = tk.Frame(der, bg=FONDO)
        fila.pack(fill="x")
        self.lbl_veredicto = tk.Label(fila, text="—", bg=FONDO, fg=TEXTO, font=("Segoe UI", 22, "bold"))
        self.lbl_veredicto.pack(side="left")
        self.lbl_correo = tk.Label(fila, text="", bg=FONDO, fg="#9FB7CC", font=("Segoe UI", 10),
                                   wraplength=440, justify="right")
        self.lbl_correo.pack(side="right")
        self.medidor = tk.Canvas(der, height=46, bg=PANEL, highlightthickness=0)
        self.medidor.pack(fill="x", pady=(6, 8))
        self.medidor.bind("<Configure>", lambda e: self._dibujar_medidor(self.puntaje_actual))
        self.puntaje_actual = 0
        self.registro = tk.Text(der, bg=PANEL, fg=TEXTO, font=("Consolas", 10), relief="flat",
                                wrap="word", state="disabled", padx=10, pady=8, height=10)
        self.registro.pack(fill="both", expand=True)
        for tag, color in (("info", "#9FB7CC"), ("alerta", "#F6B26B"), ("accion", "#7FD1AE"),
                           ("ok", "#93C47D"), ("titulo", "#FFFFFF"), ("peligro", "#E06666")):
            self.registro.tag_configure(tag, foreground=color)
        self.registro.tag_configure("titulo", font=("Consolas", 10, "bold"))

        # controles
        ctl = tk.Frame(self.win, bg=FONDO)
        ctl.pack(fill="x", padx=18, pady=(6, 14))
        self.btn_iniciar = ttk.Button(ctl, text="▶  Simular ataque", style="Accion.TButton",
                                      command=self.iniciar)
        self.btn_iniciar.pack(side="left")
        self.btn_parar = ttk.Button(ctl, text="⏹  Detener", command=self.detener, state="disabled")
        self.btn_parar.pack(side="left", padx=8)
        tk.Label(ctl, text="Velocidad:", bg=FONDO, fg=TEXTO).pack(side="left", padx=(20, 4))
        self.var_vel = tk.DoubleVar(value=1.0)
        ttk.Scale(ctl, from_=0.4, to=2.5, variable=self.var_vel, length=140).pack(side="left")
        self.var_tg = tk.BooleanVar(value=self.enviar is not None)
        chk = ttk.Checkbutton(ctl, text="Enviar alerta real a Telegram", variable=self.var_tg)
        chk.pack(side="right")
        if self.enviar is None:
            chk.state(["disabled"])

    # -- dibujo
    def _dibujar_fases(self):
        c = self.lienzo
        c.delete("all")
        ancho = max(c.winfo_width(), 600)
        n = len(FASES)
        xs = [70 + i * (ancho - 140) / (n - 1) for i in range(n)]
        for i in range(n - 1):
            activa = (i + 1) in self.fases_encendidas
            c.create_line(xs[i] + 28, 46, xs[i + 1] - 28, 46, width=4,
                          fill=self.color_activo if activa else APAGADO)
        for i, (nombre, icono) in enumerate(FASES):
            on = i in self.fases_encendidas
            c.create_oval(xs[i] - 28, 18, xs[i] + 28, 74, width=3,
                          outline=self.color_activo if on else APAGADO,
                          fill=self.color_activo if on else PANEL)
            c.create_text(xs[i], 46, text=icono, font=("Segoe UI Emoji", 18),
                          fill="#0B1F33" if on else APAGADO)
            c.create_text(xs[i], 98, text=nombre, font=("Segoe UI", 10, "bold"),
                          fill=TEXTO if on else APAGADO)

    def _dibujar_medidor(self, valor):
        self.puntaje_actual = valor
        c = self.medidor
        c.delete("all")
        ancho = max(c.winfo_width(), 300)
        x0, x1, y0, y1 = 12, ancho - 12, 14, 32
        largo = x1 - x0
        c.create_rectangle(x0, y0, x1, y1, fill="#0B1F33", outline="")
        color = (COLOR["PHISHING"] if valor >= detector.UMBRAL_PHISHING
                 else COLOR["SOSPECHOSO"] if valor >= detector.UMBRAL_SOSPECHOSO else COLOR["LEGÍTIMO"])
        if valor > 0:
            c.create_rectangle(x0, y0, x0 + largo * valor / 100, y1, fill=color, outline="")
        for u in (detector.UMBRAL_SOSPECHOSO, detector.UMBRAL_PHISHING):
            x = x0 + largo * u / 100
            c.create_line(x, y0 - 4, x, y1 + 4, fill="#FFFFFF", dash=(3, 2))
            c.create_text(x, y1 + 9, text=str(u), fill="#9FB7CC", font=("Segoe UI", 8))
        c.create_text(x0 + 4, y0 - 6, anchor="w", fill=TEXTO, font=("Segoe UI", 9, "bold"),
                      text=f"Puntaje de riesgo: {int(valor)}/100")

    def _log(self, texto, tag="info"):
        self.registro.configure(state="normal")
        self.registro.insert("end", texto + "\n", tag)
        self.registro.see("end")
        self.registro.configure(state="disabled")

    def _limpiar_log(self):
        self.registro.configure(state="normal")
        self.registro.delete("1.0", "end")
        self.registro.configure(state="disabled")

    # -- estado
    def _reiniciar(self):
        self.fases_encendidas = set()
        self.color_activo = COLOR["LEGÍTIMO"]
        self.arbol.delete(*self.arbol.get_children())
        for i, r in enumerate(self.casos):
            self.arbol.insert("", "end", iid=str(i), values=("⏳ En cola", r["asunto"][:48]))
        self.lbl_veredicto.configure(text="Listo para la demostración", fg=TEXTO,
                                     font=("Segoe UI", 16, "bold"))
        self.lbl_correo.configure(text=f"{len(self.casos)} correos de ejemplo")
        self._dibujar_medidor(0)
        self._dibujar_fases()
        self._limpiar_log()
        self._log("Pulsa «Simular ataque» para ver al bot responder solo.", "info")

    # -- animación (un generador que devuelve la pausa, en milisegundos, tras cada paso)
    def _guion(self):
        if not self.casos:
            self._log("No hay correos de ejemplo en la carpeta correos_prueba/.", "peligro")
            return
        self._limpiar_log()
        for i, r in enumerate(self.casos):
            veredicto = r["veredicto"]
            self.fases_encendidas = set()
            self.color_activo = COLOR[veredicto]
            self.lbl_veredicto.configure(text="Analizando…", fg=TEXTO)
            self.lbl_correo.configure(text=f"De: {r['remitente']}\n{r['asunto'][:60]}")
            self.arbol.set(str(i), "estado", "🔍 Analizando")
            self.arbol.see(str(i))
            self._dibujar_fases()
            self._log(f"\n📨 Correo {i + 1}/{len(self.casos)}: {r['asunto']}", "titulo")
            self._log(f"   De: {r['remitente']}", "info")
            self.fases_encendidas = {0}
            self._dibujar_fases()
            yield 600
            for v in range(0, int(r["puntaje"]) + 1, 3):  # el medidor sube hasta el puntaje real
                self._dibujar_medidor(v)
                yield 25
            self._dibujar_medidor(r["puntaje"])
            self.lbl_veredicto.configure(text=f"{ICONO[veredicto]} {veredicto}", fg=COLOR[veredicto])
            self.color_activo = COLOR[veredicto]
            self._dibujar_fases()
            self._log(f"Resultado: {veredicto} ({r['puntaje']}/100)",
                      "peligro" if veredicto == "PHISHING" else "titulo")
            yield 500
            avisado = False
            for fase, texto, tipo in plan_demo(r):
                self.fases_encendidas.add(fase)
                self._dibujar_fases()
                self._log(f"[{FASES[fase][0]}] {texto}", tipo)
                if (veredicto == "PHISHING" and fase == 1 and not avisado
                        and self.enviar and self.var_tg.get()):
                    avisado = True
                    self._log("📨 Alerta con botones enviada al celular (toca «Bloquear dominio»…)", "info")
                    threading.Thread(target=self._enviar_seguro, args=(r,),
                                     daemon=True).start()
                yield 750
            if veredicto == "PHISHING":
                self.fases_encendidas.update({1, 2, 3, 4})
                self._dibujar_fases()
            estado = {"PHISHING": "🔴 Bloqueado (simulado)", "SOSPECHOSO": "🟠 En cuarentena (simulado)",
                      "LEGÍTIMO": "🟢 Entregado"}[veredicto]
            self.arbol.set(str(i), "estado", estado)
            yield 900
        cuenta = resumen(self.casos)
        self.lbl_veredicto.configure(text="✔ Demostración terminada", fg="#93C47D")
        self.lbl_correo.configure(text="")
        self._log(f"\nResumen: {cuenta['PHISHING']} phishing · {cuenta['SOSPECHOSO']} sospechoso · "
                  f"{cuenta['LEGÍTIMO']} legítimo — sin intervención humana.", "titulo")

    def _sondear(self):
        """Muestra en el registro lo que el celular hizo con los botones de Telegram."""
        try:
            while True:
                texto = self.cola_ev.get_nowait()
                self._log("\n" + texto, "ok")
                self.lbl_veredicto.configure(text="📲 Acción recibida desde el celular", fg="#7FD1AE")
        except queue.Empty:
            pass
        except Exception:
            return  # la ventana ya se cerró
        try:
            self.win.after(300, self._sondear)
        except Exception:
            pass

    def _enviar_seguro(self, r):
        try:
            self.enviar(r)
        except Exception as e:  # la demo nunca debe caerse por un fallo de red
            print(f"⚠️  No se pudo enviar el aviso de la demo ({type(e).__name__}).")

    def _avanzar(self):
        self.id_after = None
        if self.gen is None:
            return
        try:
            pausa = next(self.gen)
        except StopIteration:
            self._terminar()
            return
        except Exception as e:
            self._log(f"Error en la demostración: {type(e).__name__}: {str(e)[:120]}", "peligro")
            self._terminar()
            return
        factor = max(0.3, float(self.var_vel.get()))
        self.id_after = self.win.after(max(1, int(pausa / factor)), self._avanzar)

    def iniciar(self):
        if self.gen is not None:
            return
        self._reiniciar()
        self.btn_iniciar.state(["disabled"])
        self.btn_parar.state(["!disabled"])
        self.gen = self._guion()
        self._avanzar()

    def detener(self):
        self.gen = None
        if self.id_after:
            self.win.after_cancel(self.id_after)
            self.id_after = None
        self._terminar()
        self._reiniciar()

    def _terminar(self):
        self.gen = None
        self.btn_iniciar.state(["!disabled"])
        self.btn_parar.state(["disabled"])

    def cerrar(self):
        self.gen = None
        if getattr(self, "_suscripcion", None):
            import respuesta_telegram
            respuesta_telegram.desuscribir(self._suscripcion)
        if self.id_after:
            try:
                self.win.after_cancel(self.id_after)
            except Exception:
                pass
        self.win.destroy()


def abrir(maestro, enviar=None):
    """Abre la ventana de demostración desde la aplicación principal."""
    from tkinter import messagebox
    try:
        casos = cargar_casos()
    except Exception as e:
        messagebox.showerror("Modo demo", f"No se pudieron analizar los correos de ejemplo:\n{e}")
        return None
    if not casos:
        messagebox.showinfo("Modo demo", "No encontré la carpeta correos_prueba/ con los .eml de ejemplo.\n"
                                         "Debe estar junto a la aplicación.")
        return None
    return VentanaDemo(maestro, casos, enviar)


def _consola():
    for r in cargar_casos():
        print(f"\n{ICONO[r['veredicto']]} {r['asunto']}  →  {r['veredicto']} ({r['puntaje']}/100)")
        for fase, texto, _ in plan_demo(r):
            print(f"   [{FASES[fase][0]}] {texto}")


if __name__ == "__main__":
    if "--texto" in sys.argv:
        _consola()
    else:
        import tkinter as tk
        raiz = tk.Tk()
        raiz.withdraw()
        import respuesta_telegram
        v = VentanaDemo(raiz, cargar_casos(), respuesta_telegram.enviar_alerta_demo)
        v.win.protocol("WM_DELETE_WINDOW", lambda: (v.cerrar(), raiz.destroy()))
        raiz.mainloop()
