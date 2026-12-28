"""
Clasificación de amenazas: convierte las señales que encuentra el detector en tipos de ataque
y los relaciona con las técnicas de MITRE ATT&CK (https://attack.mitre.org).
"""

# (nombre, icono, técnica MITRE ATT&CK, señales del detector que lo activan)
TIPOS = [
    ("Suplantación de identidad", "🎭", "T1656",
     {"suplantacion_nombre", "dominio_parecido", "replyto_distinto", "returnpath_distinto",
      "imita_confiable", "contacto_suplantado"}),
    ("Fraude de pago (BEC)", "💸", "T1657", {"fraude_pago"}),
    ("Enlace malicioso", "🔗", "T1566.002",
     {"url_ip", "url_acortada", "url_tld_riesgo", "url_arroba", "url_punycode", "enlace_engañoso",
      "url_marca_falsa", "url_redireccion"}),
    ("Adjunto peligroso", "📎", "T1566.001", {"adjunto_peligroso", "doble_extension", "adjunto_disfrazado"}),
    ("Robo de credenciales", "🔑", "T1598", {"credenciales"}),
    ("Ingeniería social", "⏱", "T1566", {"urgencia"}),
    ("Remitente sin autenticar", "🛂", "", {"auth_fallida"}),
    ("Dominio en lista negra", "⛔", "", {"dominio_bloqueado"}),
]

NOMBRES_MITRE = {
    "T1566": "Phishing",
    "T1566.001": "Phishing: adjunto",
    "T1566.002": "Phishing: enlace",
    "T1598": "Phishing para obtener información",
    "T1656": "Suplantación (Impersonation)",
    "T1657": "Robo financiero (Financial Theft)",
}


def clasificar(claves):
    """Devuelve los tipos de amenaza presentes, en orden de gravedad: [{nombre, icono, mitre}]."""
    claves = set(claves or ())
    return [{"nombre": n, "icono": i, "mitre": m} for n, i, m, cs in TIPOS if claves & cs]


def etiqueta(tipo):
    """Texto corto para mostrar: '🔗 Enlace malicioso · T1566.002'."""
    return f"{tipo['icono']} {tipo['nombre']}" + (f" · {tipo['mitre']}" if tipo.get("mitre") else "")
