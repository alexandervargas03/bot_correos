"""
Asistente de ciberseguridad: explica en lenguaje sencillo por qué un correo es sospechoso y qué debe hacer
la persona. Funciona sin internet (reglas); si la persona lo activa y pone su clave, puede redactar la
explicación con la API de Claude (solo se envían dominio del remitente, asunto y señales; nunca el cuerpo
del correo ni los adjuntos).
"""
import json
import urllib.error
import urllib.request

# clave del detector -> (nombre claro, explicación para cualquier persona)
NOMBRES = {
    "auth_fallida": ("Remitente no verificado",
                     "El correo no pasó las pruebas técnicas (SPF, DKIM, DMARC) que confirman que viene de quien dice."),
    "replyto_distinto": ("Las respuestas van a otro lado",
                         "Si respondes, tu mensaje llegaría a una dirección distinta a la del remitente."),
    "returnpath_distinto": ("Enviado desde un servidor ajeno",
                            "El servidor que lo envió no pertenece al dominio del remitente."),
    "suplantacion_nombre": ("Aparenta ser otra empresa",
                            "El nombre visible menciona un sitio o empresa, pero el correo sale de otro dominio."),
    "dominio_parecido": ("Dirección que imita a una marca",
                         "La dirección se parece a la de una empresa conocida para que no notes la diferencia."),
    "dominio_bloqueado": ("Dominio bloqueado por ti", "Ese remitente está en tu lista de bloqueo."),
    "urgencia": ("Te presiona para actuar rápido",
                 "Usa frases como «actúa ya» o «cuenta suspendida» para que no pienses ni verifiques."),
    "credenciales": ("Pide o menciona datos sensibles",
                     "Habla de claves, tarjetas o de «verificar tu cuenta»; ninguna empresa seria lo pide por correo."),
    "url_ip": ("Enlace con números en vez de nombre",
               "Los sitios reales usan un nombre; una dirección de números suele ser un servidor improvisado."),
    "url_acortada": ("Enlace acortado", "Un enlace acortado esconde a dónde te lleva realmente."),
    "url_tld_riesgo": ("Terminación de sitio de riesgo",
                       "Terminaciones como .xyz o .top son baratas y muy usadas en estafas."),
    "url_arroba": ("Enlace con «@» engañoso", "Lo que aparece antes del «@» no es el sitio al que irás."),
    "url_punycode": ("Letras que imitan otras", "El sitio usa caracteres parecidos a letras conocidas para engañarte."),
    "enlace_engañoso": ("El enlace miente",
                        "El texto del enlace muestra un sitio, pero al hacer clic irías a otro distinto."),
    "url_marca_falsa": ("Enlace que usa el nombre de una marca",
                        "El enlace menciona a un banco o servicio conocido, pero no es su sitio oficial."),
    "url_redireccion": ("Enlace que te desvía", "El enlace esconde otro sitio de destino dentro de su dirección."),
    "fraude_pago": ("Posible fraude de pago",
                    "Pide cambiar una cuenta bancaria o hacer un pago urgente y en secreto: así se estafa a las empresas."),
    "imita_confiable": ("Dirección casi igual a la de un contacto de confianza",
                        "Cambia una letra de un dominio que tú ya conoces para que no notes la diferencia."),
    "contacto_suplantado": ("Un contacto conocido escribe desde otra dirección",
                            "El nombre es el de alguien con quien ya hablaste, pero el correo sale de un dominio nuevo."),
    "contacto_nuevo": ("Primer correo de esta dirección", "Nunca antes había escrito y además pide algo delicado."),
    "adjunto_peligroso": ("Adjunto peligroso", "Los archivos de este tipo pueden instalar programas maliciosos."),
    "doble_extension": ("Archivo con doble extensión",
                        "Un nombre como «factura.pdf.exe» parece un documento pero es un programa."),
    "adjunto_disfrazado": ("Archivo disfrazado",
                           "El nombre dice una cosa, pero por dentro el archivo es un programa o una página web."),
}

RESUMEN = {
    "PHISHING": "Este correo casi seguro es un intento de engaño (phishing). Suelen buscar tu clave, tus datos "
                "bancarios o que instales un virus.",
    "SOSPECHOSO": "Este correo tiene señales raras. Puede ser legítimo, pero conviene verificarlo antes de hacer clic "
                  "o responder.",
    "LEGÍTIMO": "No encontramos señales de riesgo en este correo.",
}


def nombre_senal(clave):
    return NOMBRES.get(clave, (clave, ""))[0]


def explicar(reg):
    """Explicación en lenguaje sencillo, sin internet.
    Devuelve {resumen, por_que: [{titulo, explicacion, detalle, puntos}], que_hacer: [str]}."""
    v = reg["veredicto"]
    desglose = reg.get("desglose") or [{"clave": c, "puntos": 0, "detalle": ""} for c in reg.get("claves", [])]
    por_que = []
    for d in desglose[:6]:
        nombre, texto = NOMBRES.get(d["clave"], (d["clave"], ""))
        por_que.append({"titulo": nombre, "explicacion": texto, "detalle": d.get("detalle", ""),
                        "puntos": d.get("puntos", 0)})
    if v == "LEGÍTIMO":
        que_hacer = ["Puedes continuar con normalidad.",
                     "Ante cualquier duda, confirma por otro medio (por ejemplo, una llamada) antes de enviar dinero o datos."]
    else:
        claves = set(reg.get("claves", []))
        que_hacer = ["No hagas clic en ningún enlace ni abras los adjuntos.",
                     "No respondas ni reenvíes el correo.",
                     "Si necesitas confirmar algo, entra tú mismo a la página oficial escribiendo su dirección "
                     "(no uses el enlace del correo) o llama a la empresa."]
        if claves & {"adjunto_peligroso", "doble_extension", "adjunto_disfrazado"}:
            que_hacer.append("Si ya abriste el archivo adjunto: desconecta el equipo de internet, pasa un antivirus y "
                             "avisa a soporte técnico.")
        if claves & {"credenciales", "enlace_engañoso", "url_marca_falsa", "url_ip", "dominio_parecido"}:
            que_hacer.append("Si ya escribiste tu clave o datos de tarjeta: cámbialos de inmediato desde el sitio "
                             "oficial y avisa a tu banco o a soporte.")
        if claves & {"fraude_pago", "contacto_suplantado", "imita_confiable"}:
            que_hacer.insert(0, "No pagues ni cambies datos de cuenta por lo que dice este correo: llama al proveedor o "
                             "jefe a un teléfono que ya tengas registrado y confirma antes de mover dinero.")
        if "comprometida" in (reg.get("nota") or ""):
            que_hacer.append("El remitente parece alguien de confianza cuya cuenta pudo ser hackeada: avísale por otro "
                             "medio (llamada o WhatsApp) para que cambie su contraseña.")
        que_hacer.append("Reporta el correo como phishing en tu servicio de correo y bórralo cuando termines.")
    return {"resumen": RESUMEN[v], "por_que": por_que, "que_hacer": que_hacer}


def texto_plano(reg):
    """La explicación como texto para copiar o enviar."""
    e = explicar(reg)
    lineas = [f"{reg['veredicto']} ({reg.get('puntaje', '?')}/100) — {reg.get('asunto', '')}", "", e["resumen"]]
    if e["por_que"]:
        lineas += ["", "¿Por qué?"]
        lineas += [f"• {p['titulo']}: {p['explicacion']}" for p in e["por_que"]]
    lineas += ["", "¿Qué hacer?"] + [f"{n}. {t}" for n, t in enumerate(e["que_hacer"], 1)]
    return "\n".join(lineas)


# ---------------------------------------------------------------- explicación con IA (opcional)
MODELO_IA = "claude-haiku-5-5"
URL_IA = "https://api.anthropic.com/v1/messages"
SISTEMA = ("Eres un asistente de ciberseguridad para personas sin conocimientos técnicos. Explicas en español "
           "sencillo, en máximo 150 palabras, por qué un correo es sospechoso y qué debe hacer la persona, en "
           "pasos cortos. Usa solo las señales que te doy; no inventes datos.")


class ErrorIA(Exception):
    """Fallo al consultar la IA (mensaje pensado para mostrarse a la persona)."""


def datos_a_enviar(reg):
    """Lo ÚNICO que sale del equipo hacia la IA: sin cuerpo del correo ni adjuntos."""
    return {"veredicto": reg["veredicto"], "riesgo": reg.get("puntaje"), "dominio_remitente": reg.get("dominio"),
            "asunto": reg.get("asunto", "")[:150], "señales": list(reg.get("hallazgos", []))[:8],
            "tipos": [t["nombre"] for t in reg.get("tipos", [])]}


def explicar_con_ia(reg, clave_api, timeout=30, abrir=urllib.request.urlopen):
    cuerpo = {"model": MODELO_IA, "max_tokens": 500, "system": SISTEMA,
              "messages": [{"role": "user", "content": "Explica este caso:\n" +
                            json.dumps(datos_a_enviar(reg), ensure_ascii=False)}]}
    pedido = urllib.request.Request(
        URL_IA, data=json.dumps(cuerpo).encode("utf-8"), method="POST",
        headers={"x-api-key": clave_api, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    try:
        with abrir(pedido, timeout=timeout) as r:
            datos = json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise ErrorIA("La clave de la API no es válida o no tiene permiso.")
        if e.code == 429:
            raise ErrorIA("Se alcanzó el límite de uso de la API. Intenta en unos minutos.")
        raise ErrorIA(f"El servicio de IA respondió con error {e.code}.")
    except (urllib.error.URLError, TimeoutError, OSError):
        raise ErrorIA("No hay conexión con el servicio de IA. Se muestra la explicación sin internet.")
    except ValueError:
        raise ErrorIA("La respuesta del servicio de IA no se pudo leer.")
    texto = "".join(b.get("text", "") for b in datos.get("content", []) if b.get("type") == "text").strip()
    if not texto:
        raise ErrorIA("La IA no devolvió ninguna explicación.")
    return texto
