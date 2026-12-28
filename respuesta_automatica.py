"""
Respuesta automática a incidentes: el playbook, ejecutado de verdad.

Cada vez que el bot analiza correos reales, este módulo actúa solo sobre los que son una amenaza:

    Detección     Se analiza el correo y se guardan las señales encontradas.
    Contención    Copia de evidencia en cuarentena/; el phishing se saca de la bandeja
                  (Gmail: carpeta Cuarentena_Bot · modo carpeta: subcarpeta _cuarentena).
    Erradicación  El dominio del phishing confirmado se agrega a dominios_bloqueados.txt:
                  sus próximos correos se marcan como PHISHING sin análisis.
    Recuperación  Se avisa al responsable por Telegram, con las acciones ya ejecutadas.
    Lecciones     El incidente queda registrado en reportes/incidentes.jsonl.

Seguridad: se puede apagar con la casilla «Respuesta automática» (config.json: respuesta_automatica).
Todo es reversible. El correo se mueve a una carpeta, no se borra, y un bloqueo se deshace desde el
Centro de respuesta o con el botón «Es legítimo» de Telegram. Nunca se bloquea un proveedor de correo
público (gmail.com, outlook.com…), tu propio dominio ni un dominio de tu lista de confiables.
Los correos SOSPECHOSOS solo se copian como evidencia y se avisan: decide una persona.
"""
import json
import shutil
import threading
from datetime import datetime
from pathlib import Path

import clasificacion
import configuracion
import detector
import respuesta_telegram

FASES = [("Detección", "🔍"), ("Contención", "🧱"), ("Erradicación", "🧹"),
         ("Recuperación", "♻"), ("Lecciones", "📝")]
_PREFIJOS = {"CONTENCIÓN": 1, "ERRADICACIÓN": 2, "RECUPERACIÓN": 3, "LECCIONES": 4}

ESTADOS = ["Abierto", "En revisión", "Resuelto", "Falso positivo"]
UMBRAL_BLOQUEO = 80  # puntaje mínimo para bloquear el dominio solo (PHISHING empieza en 60)
PROVEEDORES_PUBLICOS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com",
    "yahoo.es", "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com",
    "mail.com", "yandex.com", "zoho.com",
}

_observadores = []
_candado = threading.Lock()


# ---------------------------------------------------------------- configuración y avisos
def activa(args=None):
    """¿Está encendida la respuesta automática? Manda el valor de `args` si lo trae; si no, config.json."""
    valor = getattr(args, "respuesta_auto", None)
    if valor is None:
        valor = configuracion.cargar().get("respuesta_automatica", False)
    return bool(valor)


def suscribir(fn):
    """fn(incidente) se llama (desde otro hilo) cada vez que se registra un incidente."""
    if fn not in _observadores:
        _observadores.append(fn)


def desuscribir(fn):
    if fn in _observadores:
        _observadores.remove(fn)


def clave_incidente(inc):
    """Identifica un incidente para su seguimiento (los antiguos, sin id, usan fecha y asunto)."""
    return str(inc.get("id") or f"{inc.get('fecha', '')}|{inc.get('asunto', '')}")


def ruta_registro(base):
    return Path(base) / "reportes" / "incidentes.jsonl"


# ---------------------------------------------------------------- decisiones
def motivo_no_bloqueo(dom, usuario=""):
    """Devuelve por qué NO se debe bloquear este dominio, o '' si se puede bloquear."""
    if not dom or "." not in dom:
        return "no se pudo identificar el dominio"
    base = detector.dominio_base(dom)
    if base in PROVEEDORES_PUBLICOS or dom in PROVEEDORES_PUBLICOS:
        return "es un proveedor de correo público"
    propio = detector.dominio_base(detector.dominio(usuario)) if usuario else ""
    if propio and base == propio:
        return "es tu propio dominio"
    if dom in detector.DOMINIOS_CONFIABLES or base in detector.DOMINIOS_CONFIABLES:
        return "está en tu lista de dominios confiables"
    return ""


def _mover_en_carpeta(carpeta_eml, nombre):
    """Modo carpeta: saca el .eml de la carpeta vigilada hacia la subcarpeta _cuarentena."""
    origen = Path(carpeta_eml) / nombre
    if not origen.is_file():
        return "El archivo ya no estaba en la carpeta vigilada."
    destino_dir = origen.parent / "_cuarentena"
    try:
        destino_dir.mkdir(exist_ok=True)
        destino = destino_dir / origen.name
        if destino.exists():
            destino = destino_dir / f"{origen.stem}_{datetime.now():%H%M%S}{origen.suffix}"
        shutil.move(str(origen), str(destino))
    except OSError as e:
        return f"No se pudo mover el correo de la carpeta ({type(e).__name__})."
    return "Movido a la subcarpeta _cuarentena de la carpeta vigilada."


def bloquear_dominio(dom):
    """Agrega el dominio a dominios_bloqueados.txt y lo aplica de inmediato."""
    base = detector.dominio_base(dom)
    with _candado:
        respuesta_telegram._agregar_linea("dominios_bloqueados.txt", base)
        detector.DOMINIOS_BLOQUEADOS.add(base)
    return base


def marcar_legitimo(dom):
    """El usuario confirma que el dominio es legítimo: se desbloquea y pasa a la lista de confiables."""
    base = detector.dominio_base(dom)
    with _candado:
        respuesta_telegram._quitar_linea("dominios_bloqueados.txt", base)
        detector.DOMINIOS_BLOQUEADOS.discard(base)
        respuesta_telegram._agregar_linea("dominios_confiables.txt", base)
        detector.DOMINIOS_CONFIABLES.add(base)
    return base


def cambiar_estado(inc, estado, nota="", base_dir=None, autor="Analista"):
    """Seguimiento de un incidente: guarda el nuevo estado y una nota. Queda en el registro como un evento."""
    if estado not in ESTADOS:
        raise ValueError(f"Estado desconocido: {estado}")
    evento = {"evento": "seguimiento", "clave": clave_incidente(inc), "estado": estado, "nota": nota.strip(),
              "autor": autor, "fecha": f"{datetime.now():%Y-%m-%d %H:%M:%S}"}
    ruta = ruta_registro(base_dir or configuracion.BASE)
    ruta.parent.mkdir(exist_ok=True)
    with open(ruta, "a", encoding="utf-8") as f:
        f.write(json.dumps(evento, ensure_ascii=False) + "\n")
    _aplicar_evento(inc, evento)
    return evento


def _aplicar_evento(inc, e):
    inc["estado"] = e["estado"]
    inc.setdefault("seguimiento", []).append({k: e[k] for k in ("fecha", "estado", "nota", "autor")})


def deshacer_bloqueo(dom, base_dir=None):
    """Quita el dominio de la lista de bloqueados y deja constancia en el registro."""
    base = detector.dominio_base(dom)
    with _candado:
        respuesta_telegram._quitar_linea("dominios_bloqueados.txt", base)
        detector.DOMINIOS_BLOQUEADOS.discard(base)
    ruta = ruta_registro(base_dir or configuracion.BASE)
    ruta.parent.mkdir(exist_ok=True)
    with open(ruta, "a", encoding="utf-8") as f:
        f.write(json.dumps({"evento": "deshacer_bloqueo", "dominio": base,
                            "fecha": f"{datetime.now():%Y-%m-%d %H:%M:%S}"}, ensure_ascii=False) + "\n")
    return base


# ---------------------------------------------------------------- aplicar el playbook
def aplicar(resultados, base, auto=True, fuente="imap", carpeta_eml=None, usuario=""):
    """Ejecuta contención y erradicación sobre los correos no legítimos.
    Modifica cada resultado (accion_automatica, acciones) y devuelve la lista de incidentes
    (todavía sin registrar: falta saber si el aviso por Telegram salió; ver registrar())."""
    incidentes = []
    for r in resultados:
        if r["veredicto"] == "LEGÍTIMO":
            continue
        acciones = list(r.get("acciones", []))  # lo ya hecho al analizar (copia de evidencia, mover en Gmail)
        erradicacion, bloqueado = [], ""
        dom = detector.dominio(r["remitente"])
        if not auto:
            erradicacion.append("Respuesta automática desactivada: solo se registró y se avisó.")
        elif r["veredicto"] == "SOSPECHOSO":
            erradicacion.append("Sin bloqueo: un correo sospechoso lo decide una persona "
                                "(botones de Telegram o Centro de respuesta).")
        else:  # PHISHING con la respuesta automática encendida
            if fuente == "carpeta" and carpeta_eml:
                texto = _mover_en_carpeta(carpeta_eml, r["archivo"])
                acciones.append(texto)
                r["movido_auto"] = texto.startswith("Movido")
            if r["puntaje"] < UMBRAL_BLOQUEO:
                erradicacion.append(f"Dominio {dom or '?'} sin bloquear: riesgo {r['puntaje']}/100, "
                                    f"se bloquea solo desde {UMBRAL_BLOQUEO}.")
            else:
                motivo = motivo_no_bloqueo(dom, usuario)
                if motivo:
                    erradicacion.append(f"Dominio {dom or '?'} sin bloquear: {motivo}.")
                elif detector.dominio_base(dom) in detector.DOMINIOS_BLOQUEADOS:
                    bloqueado = detector.dominio_base(dom)
                    erradicacion.append(f"El dominio {bloqueado} ya estaba bloqueado.")
                    r["dominio_bloqueado_auto"] = True
                else:
                    bloqueado = bloquear_dominio(dom)
                    erradicacion.append(f"Dominio {bloqueado} bloqueado: sus próximos correos serán PHISHING.")
                    r["dominio_bloqueado_auto"] = True
        partes = [a.rstrip(".") for a in acciones]
        if bloqueado:
            partes.append(f"dominio {bloqueado} bloqueado")
        if partes:
            r["accion_automatica"] = " + ".join(partes)
        r["acciones"] = acciones
        incidentes.append({
            "fecha": f"{datetime.now():%Y-%m-%d %H:%M:%S}", "id": r.get("id", r["archivo"]),
            "veredicto": r["veredicto"], "puntaje": r["puntaje"],
            "remitente": r["remitente"], "asunto": r["asunto"], "dominio": dom,
            "hallazgos": list(r["hallazgos"]), "playbook": list(r["playbook"]),
            "tipos": clasificacion.clasificar(r.get("claves", [])), "claves": list(r.get("claves", [])),
            "nota": r.get("nota", ""),
            "acciones": acciones, "erradicacion": erradicacion,
            "bloqueado": bloqueado,
            "contenido": any(a.startswith("Movido") for a in acciones),
            "automatico": bool(auto),
        })
    return incidentes


def _fases(inc, aviso):
    """Arma el texto de cada fase con lo que realmente pasó."""
    f = {"0": [], "1": [], "2": [], "3": [], "4": []}
    f["0"].append(f"Correo analizado: {inc['veredicto']} ({inc['puntaje']}/100).")
    if inc.get("tipos"):
        f["0"].append("Clasificación: " + " · ".join(clasificacion.etiqueta(t) for t in inc["tipos"]))
    f["0"] += [f"Señal: {h}" for h in inc["hallazgos"][:5]]
    if len(inc["hallazgos"]) > 5:
        f["0"].append(f"…y {len(inc['hallazgos']) - 5} señal(es) más.")
    f["1"] += inc["acciones"] or ["Sin acciones de contención."]
    f["2"] += inc["erradicacion"]
    if aviso is True:
        f["3"].append("Responsable avisado por Telegram, con botones para actuar desde el celular.")
    elif aviso is False:
        f["3"].append("No se pudo avisar por Telegram (revisa la pestaña Configuración).")
    else:
        f["3"].append("Aviso por Telegram desactivado.")
    f["3"].append("Reportes Excel, JSON y Markdown actualizados.")
    f["4"].append("Incidente registrado en reportes/incidentes.jsonl.")
    if inc["bloqueado"]:
        f["4"].append(f"Regla aprendida: el dominio {inc['bloqueado']} ya queda bloqueado para siempre.")
    for accion in inc.get("playbook", []):  # lo que solo una persona puede hacer
        etiqueta, _, resto = accion.partition(":")
        fase = _PREFIJOS.get(etiqueta.strip().upper())
        if fase in (3, 4):
            texto = resto.strip()
            f[str(fase)].append("Recomendado (persona): " + texto[:1].lower() + texto[1:])
    return f


def registrar(incidentes, base, aviso=None):
    """Completa las fases de cada incidente, lo guarda en reportes/incidentes.jsonl y avisa a la ventana.
    aviso: True si el aviso de Telegram salió, False si falló, None si estaba desactivado."""
    if not incidentes:
        return
    ruta = ruta_registro(base)
    ruta.parent.mkdir(exist_ok=True)
    for inc in incidentes:
        inc["fases"] = _fases(inc, aviso)
        inc.pop("playbook", None)
        try:
            with open(ruta, "a", encoding="utf-8") as f:
                f.write(json.dumps(inc, ensure_ascii=False) + "\n")
        except OSError as e:
            print(f"⚠️  No se pudo registrar el incidente ({type(e).__name__}).")
        partes = [inc["veredicto"]]
        if inc["contenido"]:
            partes.append("contenido")
        if inc["bloqueado"]:
            partes.append(f"dominio {inc['bloqueado']} bloqueado")
        print("🛡 Respuesta automática: " + " · ".join(partes) + f" — {inc['asunto'][:50]}")
        for fn in list(_observadores):
            try:
                fn(inc)
            except Exception:
                pass


def cargar_historial(base, maximo=200):
    """Lee los últimos incidentes guardados (los más recientes al final)."""
    ruta = ruta_registro(base)
    if not ruta.exists():
        return []
    incidentes = []
    try:
        lineas = ruta.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    for linea in lineas:
        try:
            d = json.loads(linea)
        except ValueError:
            continue
        if d.get("evento") == "seguimiento":
            for inc in incidentes:
                if clave_incidente(inc) == d.get("clave"):
                    _aplicar_evento(inc, d)
        elif d.get("evento") == "deshacer_bloqueo":
            for inc in incidentes:
                if inc.get("bloqueado") == d.get("dominio"):
                    inc["deshecho"] = True
        elif d.get("veredicto"):
            incidentes.append(d)
    return incidentes[-maximo:]
