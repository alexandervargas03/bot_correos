"""
Abre EmailShield Pro con correos de ejemplo para ver el diseño, sin conectarse a Gmail.
Los datos viven solo en memoria: no se guarda nada en reportes/ ni en config.json.

    python vista_previa.py
"""
import sys
from datetime import datetime, timedelta

import configuracion
import respuesta_telegram


def _reg(minutos, remitente, asunto, veredicto, puntaje, tipos, hallazgos, dias_atras=0):
    fecha = datetime.now() - timedelta(days=dias_atras, minutes=minutos)
    return {"fecha": f"{fecha:%Y-%m-%d %H:%M:%S}", "id": f"demo{minutos}{dias_atras}{remitente}", "remitente": remitente,
            "nombre": "", "asunto": asunto, "veredicto": veredicto, "puntaje": puntaje,
            "dominio": remitente.split("@")[-1], "claves": [], "hallazgos": hallazgos,
            "tipos": [{"nombre": n, "icono": i, "mitre": m} for n, i, m in tipos],
            "acciones": ["Movido a cuarentena"] if veredicto == "PHISHING" else [], "contenido": veredicto == "PHISHING",
            "bloqueado": False, "nota": ""}


SUPL = ("Suplantación de identidad", "🎭", "T1656")
ENLACE = ("Enlace malicioso", "🔗", "T1566.002")
CRED = ("Robo de credenciales", "🔑", "T1598")
PAGO = ("Fraude de pago (BEC)", "💸", "T1657")
SOCIAL = ("Ingeniería social", "⏱", "T1566")


def ejemplos():
    r = []
    for d, (leg, sos, phi) in enumerate(((14, 2, 1), (18, 1, 2), (11, 2, 0), (20, 1, 1), (16, 3, 1), (22, 2, 1), (9, 1, 0))):
        dias = 6 - d
        for k in range(leg):
            r.append(_reg(30 + k * 7, f"contacto{k}@empresa{d}.com", "Factura mensual", "LEGÍTIMO", 5, [], [], dias))
        for k in range(sos):
            r.append(_reg(40 + k * 9, f"promo{k}@descuentos-ya.com", "¡Oferta exclusiva por tiempo limitado!", "SOSPECHOSO", 45,
                          [SOCIAL], ["Te presiona para actuar rápido"], dias))
        for k in range(phi):
            r.append(_reg(50 + k * 11, "soporte@amazon-security.com", "Tu cuenta será suspendida", "PHISHING", 88,
                          [SUPL, ENLACE, CRED], ["Dominio sospechoso", "Contenido con enlaces maliciosos",
                                                  "Coincidencia con patrones de phishing"], dias))
    r.append(_reg(1, "soporte@amazon-security.com", "Tu cuenta será suspendida", "PHISHING", 91,
                  [SUPL, ENLACE], ["Dominio sospechoso", "Contenido con enlaces maliciosos",
                                   "Coincidencia con patrones de phishing"]))
    r.append(_reg(2, "noreply@banco-continental.com", "Verifica tu cuenta ahora", "SOSPECHOSO", 52, [CRED, SOCIAL],
                  ["Pide o menciona datos sensibles"]))
    r.append(_reg(3, "facturación@evertran.com", "Factura N° 78421", "LEGÍTIMO", 4, [], []))
    r.append(_reg(5, "actualizaciones@google.com", "Nuevas funciones disponibles", "LEGÍTIMO", 3, [], []))
    r.append(_reg(6, "promo@descuentos-ya.com", "¡Oferta exclusiva por tiempo limitado!", "SOSPECHOSO", 48, [SOCIAL, PAGO],
                  ["Te presiona para actuar rápido"]))
    return sorted(r, key=lambda x: x["fecha"])


def main():
    respuesta_telegram.iniciar_escucha = lambda *a, **k: None   # sin conexiones
    configuracion.actualizar = lambda **campos: configuracion.cargar()  # no escribe config.json
    import app
    ventana = app.App()
    ventana.cfg = dict(ventana.cfg, nombre=ventana.cfg.get("nombre") or "Alexander")
    ventana._saludar()
    for i in ventana.tree.get_children():
        ventana.tree.delete(i)
    ventana.registros.clear()
    ventana.ids.clear()
    for reg in ejemplos():
        ventana._insertar(reg)
    ventana.hora_revision = f"{datetime.now():%H:%M:%S}"
    ventana.tg_listo = True
    ventana.conectado = True
    ventana.chip_g_icono.configure(text="✉", fg="#EA4335")
    ventana.chip_g1.configure(text="Conectado a Gmail")
    ventana.chip_g2.configure(text="tu.correo@gmail.com")
    ventana.monitoreando = True
    ventana._actualizar_resumen()
    ventana._actualizar_estado()
    ventana._seleccionar(max(i for i, r in enumerate(ventana.registros) if r["veredicto"] == "PHISHING"))
    for texto in ("Monitoreo automático iniciado. Revisando nuevos correos...",
                  "Se detectó 1 correo sospechoso (Phishing).", "Análisis completado. Correos procesados."):
        ventana._log(texto)
    if "--captura" in sys.argv:
        ventana.after(1500, lambda: (__import__("subprocess").run(["import", "-window", "root", sys.argv[-1]]), ventana.destroy()))
    ventana.mainloop()


if __name__ == "__main__":
    main()
