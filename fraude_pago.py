"""
Detector de fraude de pago (BEC: Business Email Compromise).

Es el fraude por correo más costoso para empresas que compran y venden a crédito: no trae virus ni enlaces,
solo un mensaje convincente que pide pagar a otra cuenta. Por eso se analiza el TEXTO del pedido y no solo
las cabeceras. Funciona sin internet, con reglas (español e inglés).

Se activa cuando el correo:
  1) pide cambiar los datos bancarios o de pago («nueva cuenta», «actualizamos nuestro CCI»), o
  2) exige un pago o transferencia urgente Y pide mantenerlo en secreto, o
  3) pide pagar con tarjetas de regalo.
Un correo normal con una factura o un aviso de pago NO activa la señal.
"""
import re

_CAMBIO_DATOS = re.compile(
    r"(?:nuev[oa]s?|cambi\w+|actualiz\w+|modific\w+)\s+(?:de\s+|en\s+)?(?:(?:su|sus|nuestr[oa]s?|la|el|los|las|mi)\s+)?"
    r"(?:n[uú]mero\s+de\s+cuenta|cuentas?(?:\s+bancaria)?|cci|iban|swift|datos\s+bancarios|datos\s+de\s+pago|"
    r"informaci[oó]n\s+bancaria)"
    r"|(?:new|changed?|updated?)\s+(?:bank|banking|payment)\s+(?:account|details|information)"
    r"|(?:bank|banking|payment)\s+(?:details|account)\s+(?:have\s+)?(?:changed|been\s+updated)", re.I)
_PAGO = re.compile(r"(?<!\w)(?:transferencia|transfiere|transferir|dep[oó]sito|deposita|abona\w*|pago|pagar|cancelar|"
                   r"wire|transfer|payment|pay)(?!\w)", re.I)
_PRESION = re.compile(r"(?<!\w)(?:urgente|hoy\s+mismo|de\s+inmediato|inmediatamente|ahora\s+mismo|antes\s+de\s+las|"
                      r"hoy|cuanto\s+antes|asap|urgent|immediately|today)(?!\w)", re.I)
_SECRETO = re.compile(r"confidencial|no\s+(?:lo\s+)?(?:comentes|comente|compartas|comparta)|no\s+se\s+lo\s+(?:digas|diga)|"
                      r"sin\s+(?:avisar|informar)|solo\s+entre\s+nosotros|(?:keep|between)\s+(?:this|us)|do\s+not\s+tell",
                      re.I)
_REGALO = re.compile(r"tarjetas?\s+de\s+regalo|gift\s*cards?", re.I)


def analizar(texto):
    """Devuelve la lista de motivos (vacía si el correo no parece fraude de pago)."""
    texto = " ".join(str(texto or "").split())
    motivos = []
    m = _CAMBIO_DATOS.search(texto)
    if m:
        motivos.append(f"Pide cambiar datos de pago: «{m.group(0)[:60]}»")
    pago, presion, secreto = _PAGO.search(texto), _PRESION.search(texto), _SECRETO.search(texto)
    if pago and presion and secreto:
        motivos.append("Exige un pago urgente y pide mantenerlo en secreto")
    if _REGALO.search(texto) and (pago or presion):
        motivos.append("Pide pagar con tarjetas de regalo")
    return motivos
