#!/usr/bin/env python3
"""
Aplicación de escritorio: Bot detector de correos sospechosos.

  - Inicio de sesión directo con Google (sin contraseña de aplicación).
  - Monitoreo automático del correo cada X minutos, con tabla y resumen visual.
  - Notificaciones por Telegram y reporte en Excel.

Cómo abrirla:  doble clic en iniciar_app.pyw   (o:  python app.py)
Para crear un .exe:  construir_exe.bat
"""
import os
import sys
from pathlib import Path

# En Windows con Anaconda, un python lanzado sin activar el entorno necesita estas carpetas para
# cargar Tk y SSL. Debe hacerse ANTES de importar tkinter.
if os.name == "nt":
    _py = Path(sys.executable).parent
    for _sub in ("Library/bin", "Library/mingw-w64/bin", "DLLs", "Scripts"):
        _d = _py / _sub
        if _d.exists():
            os.environ["PATH"] = f"{_d};{os.environ.get('PATH', '')}"
            try:
                os.add_dll_directory(str(_d))
            except (AttributeError, OSError):
                pass

import argparse
import imaplib
import json
import queue
import socket
import subprocess
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox

import autoinicio
import bot_imap
import carpeta_vigilada
import configuracion
import dependencias
import detector
import enviar_prueba
import limpieza
import google_oauth
import historial
import informe_correo
import tema
import notificador
import reportes
import respuesta_automatica
import respuesta_telegram
import segundo_plano
import servidor_web
from interfaz import InterfazMixin

ROJO, VERDE, NARANJA, GRIS = tema.ROJO, tema.VERDE, tema.NARANJA, tema.MUTED
COLOR_V = {"PHISHING": ROJO, "SOSPECHOSO": NARANJA, "LEGÍTIMO": VERDE}
ETIQ_V = {"PHISHING": "⛔ Phishing", "SOSPECHOSO": "⚠ Sospechoso", "LEGÍTIMO": "✔ Legítimo"}
TAG_V = {"PHISHING": "phishing", "SOSPECHOSO": "sosp", "LEGÍTIMO": "ok"}
VERSION = "3.0"
RUTA_ESTADO = configuracion.BASE / "estado_vigilancia.json"
RUTA_EXCEL = configuracion.BASE / "reportes" / "reporte_correos.xlsx"


class _SalidaALog:
    """Lo que el bot imprime (print) aparece en el cuadro 'Actividad' de la ventana."""

    def __init__(self, cola):
        self.cola = cola

    def write(self, texto):
        for linea in str(texto).splitlines():
            l = linea.rstrip().replace("\a", "")
            if not l.strip() or l.startswith("   ") or "→ LEGÍTIMO" in l or l.startswith("====="):
                continue  # se omiten los detalles por correo: ya están en la tabla
            self.cola.put(("log", l.strip()))
        return len(texto)

    def flush(self):
        pass

    def isatty(self):
        return False


class App(InterfazMixin, tk.Tk):
    ETIQ_V, TAG_V, VERSION = ETIQ_V, TAG_V, VERSION

    def __init__(self):
        super().__init__()
        self.title(f"EmailShield Pro v{VERSION}")
        ancho, alto = min(1440, self.winfo_screenwidth() - 40), min(920, self.winfo_screenheight() - 90)
        self.geometry(f"{ancho}x{alto}+{max(0, (self.winfo_screenwidth() - ancho) // 2)}+{max(0, (self.winfo_screenheight() - alto) // 2 - 20)}")
        self.minsize(1180, 700)
        self.cola = queue.Queue()  # mensajes de los hilos de trabajo hacia la ventana
        self.evento_detener = threading.Event()
        self.candado = threading.Lock()
        self.monitoreando = False
        self.ultima_revision = "Aún no se ha revisado el correo."
        self.hora_revision = ""
        self.minutos_activos = 5
        self.alertas_activas = bool(configuracion.cargar().get("alertas_telegram", True))
        if "respuesta_automatica" not in configuracion.cargar():  # encendida por defecto (también para la tarea programada)
            configuracion.actualizar(respuesta_automatica=True)
        self.auto_activa = bool(configuracion.cargar().get("respuesta_automatica", True))
        self.cant = 20  # copia simple de «Revisar los últimos N correos»: los hilos no deben tocar Tk
        self.ids = set()
        self.registros = []  # historial en memoria (el más antiguo primero); el iid de la tabla es su posición
        self.cfg = configuracion.cargar()
        self.fuente = self.cfg.get("fuente", "gmail")  # "gmail" o "carpeta" (sin cuenta)
        self.carpeta = self.cfg.get("carpeta_vigilada", "")
        self.listo = False
        try:
            self.estado = json.loads(RUTA_ESTADO.read_text(encoding="utf-8"))
        except Exception:
            self.estado = {}
        sys.stdout = sys.stderr = _SalidaALog(self.cola)
        self._estilos()
        self._construir()
        self._cargar_tabla()
        self._refrescar_cuenta()
        self.after(200, self._procesar_cola)
        self.protocol("WM_DELETE_WINDOW", self._cerrar)
        self.after(1200, self._arranque_automatico)
        respuesta_telegram.suscribir(lambda t: self.cola.put(("log", t)))
        respuesta_telegram.iniciar_escucha()  # atiende los botones de las alertas de Telegram
        self._en_hilo(self._revisar_segundo_plano)

    # ------------------------------------------------------------------ interfaz
    # ------------------------------------------------------------------ utilidades
    def _en_hilo(self, fn):
        def envoltura():
            try:
                fn()
            except Exception as e:  # nunca dejar morir un hilo en silencio
                self.cola.put(("log", f"Error inesperado: {type(e).__name__}: {str(e)[:150]}"))
        threading.Thread(target=envoltura, daemon=True).start()

    def _procesar_cola(self):
        try:
            while True:
                item = self.cola.get_nowait()
                tipo = item[0]
                if tipo == "log":
                    self._log(item[1])
                elif tipo == "filas":
                    self._agregar_filas(item[1])
                elif tipo == "cuenta":
                    self.cfg = configuracion.cargar()
                    self._refrescar_cuenta()
                elif tipo == "aviso":
                    (messagebox.showerror if item[3] else messagebox.showinfo)(item[1], item[2])
                elif tipo == "ultima":
                    self.ultima_revision = item[1]
                    self.hora_revision = item[2] if len(item) > 2 else ""
                    self._actualizar_estado()
                elif tipo == "monitoreo":
                    self._poner_monitoreo(item[1])
                elif tipo == "tg":
                    self.lbl_tg.configure(text=item[1], foreground=item[2])
                elif tipo == "chat":
                    self.ent_chat.delete(0, "end")
                    self.ent_chat.insert(0, item[1])
                elif tipo == "limpiado":
                    self._tras_limpiar(item[1])
                elif tipo == "panel":
                    if not servidor_web.pagina_abierta():
                        self._abrir_panel()
                elif tipo == "segundo":
                    self.var_segundo.set(item[1])
                elif tipo == "token_guardado":
                    self.lbl_token_guardado.configure(text="✔ Token guardado")
                    self.tg_listo = True
                    self._dibujar_sistema()
        except queue.Empty:
            pass
        self.after(200, self._procesar_cola)

    # ------------------------------------------------------------------ cuenta de Google
    def _iniciar_sesion(self):
        if not google_oauth.cliente_cargado():
            messagebox.showinfo("Falta un paso", "Primero carga las credenciales de Google en la pestaña "
                                "Configuración (se hace una sola vez; mira GUIA_APP.md).")
            self._ir("config")
            return
        self.btn_login.state(["disabled"])

        def trabajo():
            try:
                email = google_oauth.iniciar_sesion(aviso=lambda m: self.cola.put(("log", m)))
                self.cola.put(("log", f"Sesión iniciada como {email}."))
            except google_oauth.ErrorOAuth as e:
                self.cola.put(("log", f"⚠️ {e}"))
                self.cola.put(("aviso", "No se pudo iniciar sesión", str(e), True))
            self.cola.put(("cuenta",))
        self._en_hilo(trabajo)

    def _cerrar_sesion(self):
        if not messagebox.askyesno("Cerrar sesión", "Se detendrá el monitoreo y se quitará el permiso del "
                                   "bot en tu cuenta de Google. ¿Continuar?"):
            return
        self.evento_detener.set()
        self._poner_monitoreo(False)
        email = self.cfg.get("usuario")

        def trabajo():
            try:
                segundo_plano.desactivar()  # sin sesión no tiene sentido seguir revisando
                self.cola.put(("segundo", False))
            except (RuntimeError, OSError) as e:
                self.cola.put(("log", f"⚠️ No se pudo quitar la revisión en segundo plano ({e})."))
            google_oauth.cerrar_sesion(email)
            self.cola.put(("log", "Sesión cerrada."))
            self.cola.put(("cuenta",))
        self._en_hilo(trabajo)

    def _cargar_credenciales(self):
        ruta = filedialog.askopenfilename(title="Elige el archivo JSON de credenciales de Google",
                                          filetypes=[("Archivo JSON", "*.json"), ("Todos", "*.*")])
        if not ruta:
            return
        try:
            google_oauth.instalar_cliente(ruta)
            self._log("Credenciales de Google cargadas.")
        except google_oauth.ErrorOAuth as e:
            messagebox.showerror("Credenciales no válidas", str(e))
        self._refrescar_cuenta()

    # ------------------------------------------------------------------ panel, segundo plano y listas
    def _abrir_panel(self):
        try:
            url = servidor_web.iniciar_en_hilo(al_actuar=lambda t: self.cola.put(("log", "Panel: " + t)),
                                               candado=self.candado)
        except OSError:
            self._log("⚠️ No se pudo abrir el panel: el puerto 8765 está ocupado. Cierra el otro panel abierto.")
            return
        self._log("Panel AEGIS abierto.")
        self._en_hilo(lambda: servidor_web.abrir_ventana(url))

    def _revisar_segundo_plano(self):
        """Al abrir: marca la casilla si la tarea ya existe y la deja apuntando a la aplicación."""
        if segundo_plano.activa():
            self.cola.put(("segundo", True))
            segundo_plano.activar(configuracion.cargar().get("minutos_segundo_plano", 5))

    def _cambiar_segundo_plano(self):
        activar, minutos = self.var_segundo.get(), int(self._minutos())
        if activar and not (self.fuente == "gmail" and self.conectado):
            self.var_segundo.set(False)
            messagebox.showinfo("Segundo plano", "Primero elige Gmail como fuente e inicia sesión con Google.")
            return

        def trabajo():
            try:
                if activar:
                    configuracion.actualizar(minutos_segundo_plano=minutos)
                    segundo_plano.activar(minutos)
                    self.cola.put(("log", f"Listo: revisará Gmail cada {minutos} min aunque cierres la aplicación."))
                else:
                    segundo_plano.desactivar()
                    self.cola.put(("log", "La revisión en segundo plano quedó apagada."))
            except (RuntimeError, OSError) as e:
                self.cola.put(("segundo", not activar))
                self.cola.put(("aviso", "Segundo plano", str(e), True))
        self._en_hilo(trabajo)

    # ------------------------------------------------------------------ monitoreo
    def _minutos(self):
        try:
            return max(1.0, min(120.0, float(self.var_min.get())))
        except ValueError:
            return 5.0

    def _alternar_monitoreo(self):
        if self.monitoreando:
            self.evento_detener.set()
            self._poner_monitoreo(False)
            self._log("Monitoreo detenido.")
            return
        self.minutos_activos = self._minutos()
        self.evento_detener = threading.Event()  # uno nuevo por cada inicio
        self._poner_monitoreo(True)
        self._en_hilo(lambda: self._bucle(self.minutos_activos, self.evento_detener))

    def _bucle(self, minutos, detener):
        self.cola.put(("log", f"Monitoreo iniciado: revisa cada {minutos:g} min."))
        while not detener.is_set():
            if not self._revisar():
                self.cola.put(("monitoreo", False))
                break
            if detener.wait(minutos * 60):
                break

    def _cambiar_fuente(self):
        nueva = self.var_fuente.get()
        if nueva == self.fuente:
            return
        if self.monitoreando:
            self.evento_detener.set()
            self._poner_monitoreo(False)
        self.fuente = nueva
        configuracion.actualizar(fuente=nueva)
        self._log("Fuente: " + ("carpeta de correos .eml (no necesita cuenta)." if nueva == "carpeta" else "Gmail."))
        self._refrescar_cuenta()
        if nueva == "carpeta" and not self.carpeta:
            self._elegir_carpeta()

    def _elegir_carpeta(self):
        ruta = filedialog.askdirectory(title="Elige la carpeta donde estarán los correos (.eml)")
        if not ruta:
            return
        self.carpeta = ruta
        configuracion.actualizar(carpeta_vigilada=ruta)
        self._log(f"Carpeta vigilada: {ruta}")
        self._refrescar_cuenta()

    def _cambiar_autoinicio(self):
        try:
            (autoinicio.activar if self.var_auto_win.get() else autoinicio.desactivar)()
        except RuntimeError as e:
            self.var_auto_win.set(autoinicio.activo())
            messagebox.showerror("Inicio con Windows", str(e))
            return
        self._log("La aplicación " + ("se abrirá al iniciar Windows." if self.var_auto_win.get()
                                      else "ya no se abrirá al iniciar Windows."))

    def _arranque_automatico(self):
        """Al abrir la aplicación: si ya hay fuente lista, el monitoreo empieza solo."""
        if self.monitoreando:
            return
        if self.listo and self.cfg.get("monitoreo_automatico", True):
            self._log("Inicio automático: el monitoreo empieza solo.")
            self._alternar_monitoreo()
        elif not self.listo:
            self._log("Para monitorear automáticamente: inicia sesión con Google una sola vez, "
                      "o elige el modo carpeta (no necesita cuenta).")

    def _cambiar_alertas(self):
        self.alertas_activas = self.var_alertas.get()
        configuracion.actualizar(alertas_telegram=self.alertas_activas)
        self._log("Alertas por Telegram " + ("activadas." if self.alertas_activas else "desactivadas."))
        self._dibujar_sistema()

    def _poner_auto(self, activo):
        """Enciende o apaga la respuesta automática (casilla de la aplicación o del Centro de respuesta)."""
        self.auto_activa = bool(activo)
        self.var_auto.set(self.auto_activa)
        configuracion.actualizar(respuesta_automatica=self.auto_activa)
        self._log("Respuesta automática " + ("activada: el bot contiene y bloquea solo el phishing confirmado."
                                             if self.auto_activa else "desactivada: el bot solo analiza y avisa."))
        self._dibujar_sistema()

    def _enviar_prueba(self):
        tipo = self.var_tipo.get()
        if self.fuente == "carpeta":  # sin cuenta: se crea un correo de prueba en la carpeta vigilada
            def crear():
                try:
                    msg = enviar_prueba.construir_mensaje(tipo, "prueba@ejemplo.com")
                    ruta = Path(self.carpeta) / f"prueba_{tipo}_{datetime.now():%H%M%S}.eml"
                    ruta.write_bytes(msg.as_bytes())
                except OSError as e:
                    self.cola.put(("log", f"⚠️ No se pudo crear el correo de prueba ({e})."))
                    return
                self.cola.put(("log", f"Se creó {ruta.name} en la carpeta vigilada. El monitoreo lo detectará "
                                      "solo; o pulsa «Revisar ahora»."))
            return self._en_hilo(crear)

        def trabajo():
            try:
                usuario, metodo = enviar_prueba.enviar(tipo)
            except enviar_prueba.ErrorEnvio as e:
                self.cola.put(("log", f"⚠️ {e}"))
                return self.cola.put(("aviso", "No se pudo enviar la prueba", str(e), True))
            if metodo == "smtp":
                self.cola.put(("log", f"Correo de prueba «{tipo}» enviado a {usuario}. Cuando llegue a la "
                                      "Bandeja de entrada (si no, mira Spam), pulsa «Revisar ahora»."))
            else:
                self.cola.put(("log", f"Correo de prueba «{tipo}» dejado directamente en la Bandeja de entrada "
                                      f"de {usuario} (tu red no permite el envío por SMTP). Pulsa «Revisar ahora»."))
        self._en_hilo(trabajo)

    def _cantidad(self):
        try:
            return int(max(1, min(200, float(self.var_cant.get()))))
        except ValueError:
            return 20

    def _limpiar(self):
        if not messagebox.askyesno(
                "Limpiar resultados",
                "Se vaciarán la tabla, el resumen y la actividad, y se detendrá el monitoreo si está activo.\n\n"
                "No se borra nada: el Excel, las alertas y la cuarentena se guardan en reportes/archivo/.\n\n"
                "La próxima revisión volverá a analizar tus últimos correos desde cero. ¿Continuar?"):
            return
        self.evento_detener.set()
        self._poner_monitoreo(False)

        def trabajo():
            with self.candado:  # espera a que termine una revisión en curso
                try:
                    destino = limpieza.archivar_y_limpiar(configuracion.BASE)
                except limpieza.ErrorLimpieza as e:
                    self.cola.put(("log", f"⚠️ {e}"))
                    return self.cola.put(("aviso", "No se pudo limpiar", str(e), True))
                self.estado.clear()
            self.cola.put(("limpiado", str(destino) if destino else ""))
        self._en_hilo(trabajo)

    def _tras_limpiar(self, destino):
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.ids.clear()
        self.registros.clear()
        self._detalle_vacio()
        self.ultima_revision, self.hora_revision = "Aún no se ha revisado el correo.", ""
        self._actualizar_resumen()
        self._actualizar_estado()
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.configure(state="disabled")
        self._log("Resultados limpiados." + (f" Lo anterior quedó guardado en {destino}." if destino else "")
                  + " Ya puedes probar con otros correos y pulsar «Revisar ahora».")

    def _revisar_ahora(self):
        self._en_hilo(self._revisar)

    def _args(self):
        auto = bool(configuracion.cargar().get("respuesta_automatica", True))
        return argparse.Namespace(proveedor="gmail", servidor=None, usuario=self.cfg["usuario"],
                                  carpeta="INBOX", cantidad=self.cant, solo_no_leidos=False,
                                  mover=auto, respuesta_auto=auto, fuente="imap", carpeta_eml=None,
                                  vigilar=None, tarea=False, config=True, oauth=True, estado=None,
                                  client_id=None, notificar=self.alertas_activas)

    def _revisar(self):
        """Una revisión del buzón. Devuelve False si hay que detener el monitoreo."""
        with self.candado:
            try:
                if self.fuente == "carpeta":
                    resultados, inicial = carpeta_vigilada.revisar(self.carpeta, self.estado,
                                                                   configuracion.BASE, cantidad=500)
                    RUTA_ESTADO.write_text(json.dumps(self.estado), encoding="utf-8")
                    auto = bool(configuracion.cargar().get("respuesta_automatica", True))
                    bot_imap.procesar_resultados(
                        resultados, inicial,
                        argparse.Namespace(notificar=self.alertas_activas, respuesta_auto=auto,
                                           fuente="carpeta", carpeta_eml=self.carpeta, usuario=""),
                        configuracion.BASE)
                else:
                    resultados, _ = bot_imap.ciclo(self._args(), None, configuracion.BASE, self.estado, RUTA_ESTADO)
                self.cola.put(("filas", resultados))
                if (any(r["veredicto"] != "LEGÍTIMO" for r in resultados)
                        and configuracion.cargar().get("abrir_panel", True)):
                    self.cola.put(("panel",))
                self.cola.put(("ultima", f"Última revisión {datetime.now():%H:%M:%S}: "
                                         f"{len(resultados)} correo(s) nuevo(s)", f"{datetime.now():%H:%M:%S}"))
                return True
            except google_oauth.SesionExpirada as e:
                self.cola.put(("log", f"⚠️ {e}"))
                self.cola.put(("aviso", "Sesión de Google vencida", f"{e}\n\nMientras la app de Google esté "
                               "en modo de prueba, la sesión dura 7 días.", True))
                self.cola.put(("cuenta",))
                if self.alertas_activas:  # que se entere aunque no esté frente a la PC
                    notificador.avisar("⚠️ La sesión de Google venció y el monitoreo se detuvo. Abre la aplicación "
                                       "e inicia sesión de nuevo (pasa cada 7 días mientras la app de Google "
                                       "esté en modo de prueba).")
                return False
            except google_oauth.ErrorOAuth as e:
                self.cola.put(("log", f"⚠️ {e}"))
            except imaplib.IMAP4.error as e:
                self.cola.put(("log", f"⚠️ Gmail rechazó el acceso ({e}). Si se repite, cierra sesión y vuelve a entrar."))
            except FileNotFoundError as e:
                self.cola.put(("log", f"⚠️ {e}"))
            except OSError as e:
                self.cola.put(("log", f"⚠️ Sin conexión con Gmail ({e}). Se reintenta en el próximo ciclo."))
            return True

    # ------------------------------------------------------------------ tabla, detalle y gráficos
    def _cargar_tabla(self):
        """Carga el historial guardado; los correos del Excel de versiones anteriores se muestran sin detalle."""
        previos = historial.cargar(configuracion.BASE, 1000)
        conocidos = {r["id"] for r in previos}
        if RUTA_EXCEL.exists():
            try:
                from openpyxl import load_workbook
                wb = load_workbook(RUTA_EXCEL, read_only=True)
                ws = wb["Correos"] if "Correos" in wb.sheetnames else wb.worksheets[0]
                filas = [f for f in ws.iter_rows(min_row=2, max_col=5, values_only=True) if f and f[0]]
                wb.close()
            except Exception as e:
                self._log(f"No pude leer el Excel existente ({type(e).__name__}).")
                filas = []
            for f in filas[-500:]:
                if len(f) > 4 and f[4] and f[4] in conocidos:
                    continue
                self._insertar({"fecha": "", "id": f[4] if len(f) > 4 else "", "remitente": f[0], "nombre": f[1] or "",
                                "asunto": f[2], "veredicto": "SOSPECHOSO" if f[3] == "Sí" else "LEGÍTIMO",
                                "puntaje": None, "dominio": detector.dominio(f[0] or ""), "hallazgos": [], "tipos": [],
                                "acciones": [], "legado": True})
            self.ids.update(f[4] for f in filas if len(f) > 4 and f[4])
        for reg in previos:
            self.ids.add(reg["id"])
            self._insertar(reg)
        self._actualizar_resumen()

    def _agregar_filas(self, resultados):
        for r in resultados:
            clave = r.get("id", r["archivo"])
            if clave in self.ids:
                continue
            self.ids.add(clave)
            self._insertar(historial.desde_resultado(r))
        self._actualizar_resumen()

    def _det_informe(self, pestana):
        if self.sel is not None:
            informe_correo.abrir(self, self.registros[self.sel], pestana)

    def _generar_informe(self):
        """Informe PDF + Excel con las estadísticas y amenazas de los últimos 30 días."""
        try:
            self.configure(cursor="watch")
            self.update_idletasks()
            salida = reportes.generar(configuracion.BASE, 30)
        except Exception as e:
            messagebox.showerror("Informe", f"No se pudo generar el informe ({type(e).__name__}: {e}).")
            return
        finally:
            self.configure(cursor="")
        principal = salida["pdf"] or salida["html"]
        self._log(f"📄 Informe generado en reportes/informes/ ({principal.name} y {salida['excel'].name}).")
        if salida["html"]:
            messagebox.showinfo("Informe", "No está instalada la librería reportlab, así que el informe se creó en HTML "
                                           "(ábrelo y usa Imprimir → Guardar como PDF).\nVuelve a abrir la aplicación con internet para "
                                           "que instale lo que falta.")
        try:
            os.startfile(str(principal))  # noqa: S606 (Windows)
        except (AttributeError, OSError):
            subprocess.run(["xdg-open", str(principal)])

    def _det_bloquear(self):
        if self.sel is None:
            return
        reg = self.registros[self.sel]
        dom = reg.get("dominio")
        motivo = respuesta_automatica.motivo_no_bloqueo(dom, self.cfg.get("usuario", ""))
        if motivo:
            return messagebox.showinfo("No se puede bloquear", f"El dominio {dom or '?'} no se bloquea: {motivo}.")
        if messagebox.askyesno("Bloquear dominio", f"¿Bloquear {dom}?\n\nSus próximos correos se marcarán como "
                                                   "PHISHING automáticamente."):
            respuesta_automatica.bloquear_dominio(dom)
            self._log(f"🚫 Dominio {dom} bloqueado.")

    def _det_legitimo(self):
        if self.sel is None:
            return
        dom = self.registros[self.sel].get("dominio")
        if dom and messagebox.askyesno("Marcar como legítimo", f"¿Confiar en {dom}?\n\nSe desbloquea y pasa a tu "
                                                               "lista de dominios confiables."):
            respuesta_automatica.marcar_legitimo(dom)
            self._log(f"✅ Dominio {dom} marcado como legítimo.")

    # --- gráficos
    def _abrir_excel(self):
        if not RUTA_EXCEL.exists():
            messagebox.showinfo("Excel", "Todavía no hay un reporte. Pulsa «Revisar ahora» primero.")
            return
        if os.name == "nt":
            os.startfile(str(RUTA_EXCEL))  # noqa: S606
        else:
            subprocess.run(["open" if sys.platform == "darwin" else "xdg-open", str(RUTA_EXCEL)])

    # ------------------------------------------------------------------ Telegram
    def _token_actual(self):
        return notificador.limpiar_token(self.ent_token.get()) or configuracion.obtener_secreto("telegram_token")

    def _mensaje_tg(self, texto, ok):
        self.cola.put(("tg", texto, VERDE if ok else ROJO))
        self.cola.put(("log", texto))

    def _probar_token(self):
        token = self._token_actual()

        def trabajo():
            if not token:
                return self._mensaje_tg("✖ Pega primero el token que te dio @BotFather.", False)
            if not notificador.FORMATO_TOKEN.match(token):
                return self._mensaje_tg("✖ Eso no parece un token. Debe verse así: 123456789:AAH... "
                                        "(números, dos puntos y letras).", False)
            try:
                usuario = notificador.validar_token(token)
            except Exception as e:
                return self._mensaje_tg(f"✖ Telegram rechazó el token: {notificador.describir_error(e)}", False)
            try:
                configuracion.guardar_secreto("telegram_token", token)
                self.cola.put(("token_guardado",))
            except RuntimeError as e:
                return self._mensaje_tg(f"✖ El token es válido (@{usuario}) pero no se pudo guardar: {e}", False)
            self._mensaje_tg(f"✔ Token válido: es el bot @{usuario}. Ahora abre tu bot en Telegram, pulsa "
                             "Iniciar y escríbele «hola»; luego pulsa «2. Detectar mi chat».", True)
        self._en_hilo(trabajo)

    def _detectar_chat(self):
        token = self._token_actual()

        def trabajo():
            if not token:
                return self._mensaje_tg("✖ Primero prueba el token (paso 1).", False)
            try:
                chat = notificador.obtener_chat_id(token)
            except Exception as e:
                return self._mensaje_tg(f"✖ No pude consultar Telegram: {notificador.describir_error(e)}", False)
            if not chat:
                return self._mensaje_tg("✖ Aún no veo ningún mensaje en tu bot. Ábrelo, pulsa Iniciar, escríbele "
                                        "«hola» y vuelve a pulsar este botón.", False)
            configuracion.actualizar(telegram_chat_id=str(chat))
            self.cola.put(("chat", str(chat)))
            self._mensaje_tg(f"✔ Chat detectado ({chat}). Ya puedes enviar el mensaje de prueba.", True)
        self._en_hilo(trabajo)

    def _probar_mensaje(self):
        token, chat = self._token_actual(), self.ent_chat.get().strip()

        def trabajo():
            if not token:
                return self._mensaje_tg("✖ Primero prueba el token (paso 1).", False)
            if not chat.lstrip("-").isdigit():
                return self._mensaje_tg("✖ Falta el chat ID: pulsa «2. Detectar mi chat» o escríbelo.", False)
            try:
                ok = notificador.enviar_telegram(token, chat, "✅ Prueba del bot de correos: las notificaciones funcionan.")
            except Exception as e:
                return self._mensaje_tg(f"✖ No se pudo enviar el mensaje: {notificador.describir_error(e)}", False)
            if ok:
                configuracion.actualizar(telegram_chat_id=chat)
                self._mensaje_tg("✔ Mensaje enviado. Revisa tu Telegram.", True)
            else:
                self._mensaje_tg("✖ Telegram no aceptó el mensaje.", False)
        self._en_hilo(trabajo)

    # ------------------------------------------------------------------ cierre
    def _cerrar(self):
        self.evento_detener.set()
        respuesta_telegram.detener_escucha()
        self.destroy()


def _instancia_unica():
    """Evita abrir la aplicación dos veces (dos copias se pisarían al guardar). Devuelve el candado o None."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 47653))
    except OSError:
        s.close()
        return None
    return s


def main():
    if "--tarea" in sys.argv:  # revisión en segundo plano que lanza Windows
        libre = _instancia_unica()
        if libre is None:
            return  # la ventana está abierta y ya se encarga
        libre.close()
        sys.argv = [sys.argv[0], "--tarea"]
        bot_imap.main()
        return
    if os.name == "nt":
        try:  # pantallas de alta resolución: evita que la ventana se vea borrosa
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    candado = _instancia_unica()
    if candado is None:
        raiz = tk.Tk()
        raiz.withdraw()
        messagebox.showinfo("Bot de correos", "La aplicación ya está abierta. Búscala en la barra de tareas.")
        return
    dependencias.preparar()
    app = App()
    if "--minimizado" in sys.argv:  # así se abre al iniciar Windows
        app.iconify()
    app.mainloop()


if __name__ == "__main__":
    main()
