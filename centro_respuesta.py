#!/usr/bin/env python3
"""
Centro de respuesta a incidentes.

Muestra en vivo lo que el bot hace SOLO con tus correos reales: cada amenaza detectada recorre las fases
del playbook (Detección, Contención, Erradicación, Recuperación, Lecciones) y aquí ves las acciones que
de verdad se ejecutaron: copia de evidencia, correo movido a cuarentena, dominio bloqueado, aviso por
Telegram y registro del incidente. Desde esta ventana también puedes apagar la respuesta automática y
deshacer un bloqueo.

Se abre desde la aplicación con el botón «🛡 Centro de respuesta». El historial vive en
reportes/incidentes.jsonl.
"""
import os
import queue
import subprocess
import sys
from pathlib import Path

import detector
import explicador
import historial
import informe_correo
import respuesta_automatica as ra

COLOR = {"PHISHING": "#EF4444", "SOSPECHOSO": "#F59E0B", "LEGÍTIMO": "#22C55E"}
ICONO = {"PHISHING": "🔴", "SOSPECHOSO": "🟠", "LEGÍTIMO": "🟢"}
FONDO, PANEL, TEXTO, APAGADO, TENUE = "#0B1F33", "#13304D", "#EAF2F8", "#4A6580", "#9FB7CC"
ETIQUETA = {0: "alerta", 1: "accion", 2: "accion", 3: "ok", 4: "info"}

_ventana = None


class VentanaCentro:
    def __init__(self, maestro, base, cambiar_auto=None):
        import tkinter as tk
        from tkinter import messagebox, ttk
        self.tk, self.ttk, self.messagebox = tk, ttk, messagebox
        self.base = Path(base)
        self.cambiar_auto = cambiar_auto  # función(bool) para avisar a la aplicación del cambio
        self.incidentes = []
        self.cola = queue.Queue()  # incidentes nuevos que llegan desde los hilos de revisión
        self.sel = None
        self.id_after = None
        self.fases_encendidas = set()
        self.color_activo = COLOR["LEGÍTIMO"]
        self.puntaje_actual = 0

        self.win = tk.Toplevel(maestro)
        self.win.title("Centro de respuesta a incidentes")
        self.win.geometry("1120x800")
        self.win.minsize(980, 700)
        self.win.configure(bg=FONDO)
        self.win.protocol("WM_DELETE_WINDOW", self.cerrar)
        self._construir()
        for inc in ra.cargar_historial(self.base):
            self._agregar(inc, vivo=False)
        self._mostrar_vacio()
        ra.suscribir(self.cola.put)
        self._sondear()

    # ------------------------------------------------------------------ interfaz
    def _construir(self):
        tk, ttk = self.tk, self.ttk
        cab = tk.Frame(self.win, bg=FONDO)
        cab.pack(fill="x", padx=18, pady=(14, 4))
        tk.Label(cab, text="🛡  Centro de respuesta a incidentes", bg=FONDO, fg=TEXTO,
                 font=("Segoe UI", 18, "bold")).pack(anchor="w")
        tk.Label(cab, text="El bot analiza cada correo y, si es una amenaza, la contiene y la registra solo "
                           "(basado en NIST SP 800-61). Aquí ves lo que hizo con tus correos reales.",
                 bg=FONDO, fg=TENUE, font=("Segoe UI", 10), wraplength=980, justify="left").pack(anchor="w")

        stats = tk.Frame(self.win, bg=FONDO)
        stats.pack(fill="x", padx=18, pady=(8, 0))
        self.lbl_stats = {}
        for clave, titulo in (("total", "Incidentes"), ("contenidos", "Contenidos"),
                              ("bloqueados", "Dominios bloqueados")):
            caja = tk.Frame(stats, bg=PANEL)
            caja.pack(side="left", padx=(0, 10), ipadx=14, ipady=3)
            self.lbl_stats[clave] = tk.Label(caja, text="0", bg=PANEL, fg=TEXTO, font=("Segoe UI", 18, "bold"))
            self.lbl_stats[clave].pack()
            tk.Label(caja, text=titulo, bg=PANEL, fg=TENUE, font=("Segoe UI", 9)).pack()

        self.lienzo = tk.Canvas(self.win, height=120, bg=PANEL, highlightthickness=0)
        self.lienzo.pack(fill="x", padx=18, pady=(10, 6))
        self.lienzo.bind("<Configure>", lambda e: self._dibujar_fases())

        cuerpo = tk.Frame(self.win, bg=FONDO)
        cuerpo.pack(fill="both", expand=True, padx=18, pady=4)

        izq = tk.Frame(cuerpo, bg=FONDO)
        izq.pack(side="left", fill="y", padx=(0, 12))
        tk.Label(izq, text="Incidentes (el más reciente arriba)", bg=FONDO, fg=TEXTO,
                 font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(0, 4))
        st = ttk.Style(self.win)
        st.configure("Centro.Treeview", rowheight=30, font=("Segoe UI", 10), background=PANEL,
                     fieldbackground=PANEL, foreground=TEXTO)
        st.map("Centro.Treeview", background=[("selected", "#245A8C")], foreground=[("selected", "white")])
        self.arbol = ttk.Treeview(izq, columns=("hora", "estado", "asunto", "seg"), show="headings", height=9,
                                  style="Centro.Treeview", selectmode="browse")
        for c, titulo, ancho in (("hora", "Hora", 62), ("estado", "Respuesta del bot", 200), ("asunto", "Asunto", 170),
                                 ("seg", "Seguimiento", 95)):
            self.arbol.heading(c, text=titulo)
            self.arbol.column(c, width=ancho, anchor="w")
        self.arbol.pack(fill="y", expand=True)
        self.arbol.bind("<<TreeviewSelect>>", self._al_seleccionar)

        der = tk.Frame(cuerpo, bg=FONDO)
        der.pack(side="left", fill="both", expand=True)
        fila = tk.Frame(der, bg=FONDO)
        fila.pack(fill="x")
        self.lbl_veredicto = tk.Label(fila, text="—", bg=FONDO, fg=TEXTO, font=("Segoe UI", 22, "bold"))
        self.lbl_veredicto.pack(side="left")
        self.lbl_correo = tk.Label(fila, text="", bg=FONDO, fg=TENUE, font=("Segoe UI", 10),
                                   wraplength=440, justify="right")
        self.lbl_correo.pack(side="right")
        self.medidor = tk.Canvas(der, height=46, bg=PANEL, highlightthickness=0)
        self.medidor.pack(fill="x", pady=(6, 8))
        self.medidor.bind("<Configure>", lambda e: self._dibujar_medidor(self.puntaje_actual))
        caja_registro = tk.Frame(der, bg=PANEL)
        caja_registro.pack(fill="both", expand=True)
        self.registro = tk.Text(caja_registro, bg=PANEL, fg=TEXTO, font=("Consolas", 10), relief="flat",
                                wrap="word", state="disabled", padx=10, pady=8, height=10)
        barra_registro = ttk.Scrollbar(caja_registro, orient="vertical", command=self.registro.yview)
        self.registro.configure(yscrollcommand=barra_registro.set)
        barra_registro.pack(side="right", fill="y")
        self.registro.pack(side="left", fill="both", expand=True)
        for tag, color in (("info", TENUE), ("alerta", "#F6B26B"), ("accion", "#7FD1AE"),
                           ("ok", "#93C47D"), ("titulo", "#FFFFFF"), ("peligro", "#EF4444")):
            self.registro.tag_configure(tag, foreground=color)
        self.registro.tag_configure("titulo", font=("Consolas", 10, "bold"))

        seg = tk.Frame(self.win, bg=FONDO)
        seg.pack(fill="x", padx=18, pady=(8, 0))
        tk.Label(seg, text="Seguimiento:", bg=FONDO, fg=TEXTO, font=("Segoe UI", 10, "bold")).pack(side="left")
        self.var_estado = tk.StringVar(value=ra.ESTADOS[0])
        ttk.Combobox(seg, textvariable=self.var_estado, values=ra.ESTADOS, width=14, state="readonly").pack(
            side="left", padx=8)
        self.var_nota = tk.StringVar()
        ttk.Entry(seg, textvariable=self.var_nota, width=42).pack(side="left")
        ttk.Button(seg, text="💾  Guardar", command=self._guardar_seguimiento).pack(side="left", padx=8)
        ttk.Button(seg, text="🔬  Informe del correo", command=self._informe).pack(side="right")

        ctl = tk.Frame(self.win, bg=FONDO)
        ctl.pack(fill="x", padx=18, pady=(8, 14))
        self.var_auto = tk.BooleanVar(value=ra.activa())
        tk.Checkbutton(ctl, text="Respuesta automática activada", variable=self.var_auto, command=self._cambiar,
                       bg=FONDO, fg=TEXTO, selectcolor=PANEL, activebackground=FONDO, activeforeground=TEXTO,
                       font=("Segoe UI", 10, "bold")).pack(side="left")
        self.btn_deshacer = ttk.Button(ctl, text="↩  Deshacer bloqueo de dominio", command=self._deshacer,
                                       state="disabled")
        self.btn_deshacer.pack(side="right")
        ttk.Button(ctl, text="📁  Abrir cuarentena", command=self._abrir_cuarentena).pack(side="right", padx=8)

    # ------------------------------------------------------------------ dibujo
    def _dibujar_fases(self):
        c = self.lienzo
        c.delete("all")
        ancho = max(c.winfo_width(), 600)
        n = len(ra.FASES)
        xs = [70 + i * (ancho - 140) / (n - 1) for i in range(n)]
        for i in range(n - 1):
            activa = (i + 1) in self.fases_encendidas
            c.create_line(xs[i] + 28, 46, xs[i + 1] - 28, 46, width=4,
                          fill=self.color_activo if activa else APAGADO)
        for i, (nombre, icono) in enumerate(ra.FASES):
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
            c.create_text(x, y1 + 9, text=str(u), fill=TENUE, font=("Segoe UI", 8))
        c.create_text(x0 + 4, y0 - 6, anchor="w", fill=TEXTO, font=("Segoe UI", 9, "bold"),
                      text=f"Puntaje de riesgo: {int(valor)}/100")

    def _escribir(self, texto, tag="info"):
        self.registro.configure(state="normal")
        self.registro.insert("end", texto + "\n", tag)
        self.registro.configure(state="disabled")

    def _limpiar_registro(self):
        self.registro.configure(state="normal")
        self.registro.delete("1.0", "end")
        self.registro.configure(state="disabled")

    # ------------------------------------------------------------------ datos
    @staticmethod
    def _estado(inc):
        partes = [f"{ICONO.get(inc['veredicto'], '')} {inc['veredicto'].capitalize()}"]
        if inc.get("contenido"):
            partes.append("contenido")
        if inc.get("bloqueado") and not inc.get("deshecho"):
            partes.append("dominio bloqueado")
        return " · ".join(partes)

    def _agregar(self, inc, vivo):
        idx = len(self.incidentes)
        self.incidentes.append(inc)
        hora = str(inc.get("fecha") or "")[11:19]
        self.arbol.insert("", 0, iid=str(idx), values=(hora, self._estado(inc), str(inc.get("asunto") or "")[:40],
                                                       inc.get("estado", "Abierto")))
        self._actualizar_stats()
        if vivo:
            self.arbol.selection_set(str(idx))
            self.arbol.see(str(idx))
            self._mostrar(idx)

    def _actualizar_stats(self):
        self.lbl_stats["total"].configure(text=str(len(self.incidentes)))
        self.lbl_stats["contenidos"].configure(text=str(sum(1 for i in self.incidentes if i.get("contenido"))))
        self.lbl_stats["bloqueados"].configure(text=str(sum(
            1 for i in self.incidentes if i.get("bloqueado") and not i.get("deshecho"))))

    def _mostrar_vacio(self):
        self.lbl_veredicto.configure(text="Todo en orden" if not self.incidentes else "Elige un incidente",
                                     fg="#93C47D" if not self.incidentes else TEXTO)
        self.lbl_correo.configure(text="")
        self._dibujar_medidor(0)
        self._dibujar_fases()
        self._limpiar_registro()
        if self.incidentes:
            self._escribir("Elige un incidente de la lista para ver qué hizo el bot con él.", "info")
        else:
            self._escribir("Todavía no hay incidentes. El bot está atento: cuando detecte phishing o un correo "
                           "sospechoso, lo contendrá solo y aquí verás cada paso.", "info")
            self._escribir("\nTip: en la pestaña Monitoreo, «Crear correo de prueba» genera un correo "
                           "malicioso real para ver la respuesta completa.", "info")

    def _al_seleccionar(self, _evento=None):
        sel = self.arbol.selection()
        if sel:
            self._mostrar(int(sel[0]))

    def _mostrar(self, idx):
        inc = self.incidentes[idx]
        self.sel = idx
        v = inc["veredicto"]
        self.color_activo = COLOR.get(v, COLOR["SOSPECHOSO"])
        fases = inc.get("fases", {})
        self.fases_encendidas = {int(k) for k, lista in fases.items() if lista}
        self.lbl_veredicto.configure(text=f"{ICONO.get(v, '')} {v}", fg=self.color_activo)
        self.lbl_correo.configure(text=f"De: {inc.get('remitente', '')}\n{str(inc.get('asunto') or '')[:60]}")
        self._dibujar_medidor(inc.get("puntaje", 0))
        self._dibujar_fases()
        self._limpiar_registro()
        self._escribir(f"📨 {inc.get('asunto', '')}", "titulo")
        self._escribir(f"   {inc.get('fecha', '')}  ·  respuesta "
                       f"{'automática' if inc.get('automatico', True) else 'manual (automática apagada)'}", "info")
        for n, (nombre, _) in enumerate(ra.FASES):
            for texto in fases.get(str(n), []):
                tag = "info" if texto.startswith("Recomendado") else ETIQUETA[n]
                self._escribir(f"[{nombre}] {texto}", tag)
        if inc.get("deshecho"):
            self._escribir("\n↩ El bloqueo de este dominio se deshizo.", "ok")
        if inc.get("claves") or inc.get("veredicto"):
            self._escribir("\nQué hacer (recomendaciones)", "titulo")
            for n, t in enumerate(explicador.explicar(inc)["que_hacer"], 1):
                self._escribir(f"  {n}. {t}", "info")
        self._escribir("\nSeguimiento", "titulo")
        for s in inc.get("seguimiento", []) or [{"fecha": inc.get("fecha", ""), "estado": "Abierto", "nota": "Incidente creado por el bot.", "autor": "Bot"}]:
            nota = f" — {s['nota']}" if s.get("nota") else ""
            self._escribir(f"  {s['fecha'][5:16]}  {s['estado']}{nota} ({s['autor']})", "accion")
        self.var_estado.set(inc.get("estado", "Abierto"))
        puede = bool(inc.get("bloqueado")) and not inc.get("deshecho")
        self.btn_deshacer.state(["!disabled"] if puede else ["disabled"])

    # ------------------------------------------------------------------ acciones
    def _guardar_seguimiento(self):
        if self.sel is None:
            return
        inc = self.incidentes[self.sel]
        estado = self.var_estado.get()
        dom = inc.get("dominio")
        if estado == "Falso positivo" and dom and self.messagebox.askyesno(
                "Falso positivo", f"¿Marcar también el dominio {dom} como legítimo?\n\nSe desbloquea y pasa a tu lista "
                                  "de dominios confiables."):
            ra.marcar_legitimo(dom)
            inc["deshecho"] = bool(inc.get("bloqueado"))
        ra.cambiar_estado(inc, estado, self.var_nota.get(), self.base)
        self.var_nota.set("")
        self.arbol.set(str(self.sel), "seg", estado)
        self.arbol.set(str(self.sel), "estado", self._estado(inc))
        self._actualizar_stats()
        self._mostrar(self.sel)

    def _informe(self):
        """Abre el informe forense del correo de este incidente (se busca en el historial por su id)."""
        if self.sel is None:
            return
        clave = self.incidentes[self.sel].get("id")
        reg = next((r for r in reversed(historial.cargar(self.base, 5000)) if clave and r.get("id") == clave), None)
        if reg is None:
            self.messagebox.showinfo("Informe del correo", "Este incidente es anterior al historial detallado, "
                                                           "así que no hay informe forense guardado.")
            return
        informe_correo.abrir(self.win, reg)

    def _cambiar(self):
        activo = bool(self.var_auto.get())
        if self.cambiar_auto is not None:
            self.cambiar_auto(activo)
        else:
            import configuracion
            configuracion.actualizar(respuesta_automatica=activo)

    def _deshacer(self):
        if self.sel is None:
            return
        inc = self.incidentes[self.sel]
        dom = inc.get("bloqueado")
        if not dom or inc.get("deshecho"):
            return
        if not self.messagebox.askyesno(
                "Deshacer bloqueo",
                f"¿Desbloquear el dominio {dom}?\n\nSus próximos correos se analizarán de nuevo como cualquier otro. "
                "El correo que ya está en cuarentena sigue allí (en Gmail, en la carpeta Cuarentena_Bot)."):
            return
        ra.deshacer_bloqueo(dom, self.base)
        for otro in self.incidentes:
            if otro.get("bloqueado") == dom:
                otro["deshecho"] = True
        for i, otro in enumerate(self.incidentes):
            if self.arbol.exists(str(i)):
                self.arbol.set(str(i), "estado", self._estado(otro))
        self._actualizar_stats()
        self._mostrar(self.sel)

    def _abrir_cuarentena(self):
        carpeta = self.base / "cuarentena"
        carpeta.mkdir(exist_ok=True)
        if os.name == "nt":
            os.startfile(str(carpeta))  # noqa: S606
        else:
            subprocess.run(["open" if sys.platform == "darwin" else "xdg-open", str(carpeta)])

    def _sondear(self):
        """Recibe los incidentes que el bot va resolviendo mientras la ventana está abierta."""
        try:
            while True:
                self._agregar(self.cola.get_nowait(), vivo=True)
        except queue.Empty:
            pass
        except Exception:
            return  # la ventana ya se cerró
        try:
            self.id_after = self.win.after(500, self._sondear)
        except Exception:
            pass

    def cerrar(self):
        global _ventana
        ra.desuscribir(self.cola.put)
        if self.id_after:
            try:
                self.win.after_cancel(self.id_after)
            except Exception:
                pass
        _ventana = None
        self.win.destroy()


def abrir(maestro, base, cambiar_auto=None):
    """Abre el Centro de respuesta (o lo trae al frente si ya está abierto)."""
    global _ventana
    try:
        if _ventana is not None and _ventana.win.winfo_exists():
            _ventana.win.lift()
            _ventana.win.focus_force()
            return _ventana
    except Exception:
        pass
    _ventana = VentanaCentro(maestro, base, cambiar_auto)
    return _ventana


if __name__ == "__main__":
    import tkinter as tk
    import configuracion
    raiz = tk.Tk()
    raiz.withdraw()
    v = VentanaCentro(raiz, configuracion.BASE)
    v.win.protocol("WM_DELETE_WINDOW", lambda: (v.cerrar(), raiz.destroy()))
    raiz.mainloop()
