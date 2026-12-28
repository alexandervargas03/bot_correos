# Documentación técnica – Detector de correos sospechosos
Proyecto Expotec: Playbook Automatizado para la Respuesta a Incidentes (IR)

## 1. Objetivo
Analizar correos electrónicos (.eml), detectar señales de phishing y ejecutar de forma automática los pasos iniciales de un playbook de respuesta a incidentes.

## 2. Qué está implementado
- **Análisis de cabeceras:** SPF/DKIM/DMARC, diferencias entre From, Reply-To y Return-Path.
- **Suplantación:** nombre visible que menciona otro dominio; dominios parecidos a marcas (ej. `micros0ft-support.com`).
- **Contenido:** palabras de urgencia y solicitud de datos sensibles (español e inglés).
- **URLs:** direcciones con IP, acortadores, TLD de riesgo, `@` engañoso, punycode y enlaces cuyo texto no coincide con su destino.
- **Adjuntos:** extensiones peligrosas y dobles extensiones (ej. `factura.pdf.exe`).
- **Conexión a buzón por IMAP (`bot_imap.py`):** lee los últimos correos de Gmail u Outlook sin marcarlos como leídos; con `--mover` pasa los PHISHING a la carpeta `Cuarentena_Bot`. La clave no se guarda en el código.
- **Modo automático (`--vigilar`):** revisa el buzón cada X minutos, analiza solo los correos nuevos, avisa en la terminal y registra las alertas en `reportes/alertas.log`.
- **Aplicación de escritorio (`app.py`):** ventana con inicio de sesión con Google, monitoreo automático, tabla de correos con su resultado (Sí/No), resumen visual (contadores y gráfico), botón para enviar correos de prueba y configuración de Telegram con mensajes de error claros. Se puede abrir con `iniciar_app.pyw` o convertir en `.exe` con `construir_exe.bat`.
- **Alerta automática por Telegram y limpieza de resultados:** al terminar cada revisión, la aplicación envía un solo mensaje con los correos sospechosos o maliciosos (se puede apagar con una casilla). El botón «Limpiar resultados» vacía la tabla y el resumen, guarda los reportes anteriores en `reportes/archivo/` sin borrarlos y reinicia la memoria de lo revisado, para probar con otros correos; se puede elegir cuántos correos recientes revisar.
- **Monitoreo automático sin intervención:** la aplicación empieza a monitorear sola al abrirse y puede iniciarse con Windows (minimizada), con una sola copia abierta a la vez. Si la sesión de Google vence, avisa en la ventana y por Telegram.
- **Modo «carpeta de correos» (`carpeta_vigilada.py`):** monitorea automáticamente una carpeta de archivos `.eml` sin necesitar ninguna cuenta ni inicio de sesión; cada correo se analiza una sola vez y los sospechosos se copian a cuarentena.
- **Inicio de sesión con Google (OAuth 2.0, `google_oauth.py`):** reemplaza la contraseña de aplicación. El usuario inicia sesión en su navegador y el bot entra al correo por IMAP con XOAUTH2. La sesión se guarda en el Administrador de credenciales de Windows.
- **Tarea programada de Windows (`instalar_tarea.py`):** el bot corre solo cada X minutos, sin terminal ni ventanas (`pythonw.exe`), con el registro en `reportes/bot.log`. La contraseña y el token se guardan en el Administrador de credenciales de Windows (`configurar.py`), no en archivos de texto.
- **Notificaciones por Telegram (`notificador.py`):** al detectar un correo Sospechoso o Phishing, envía un mensaje con el remitente, el asunto y los motivos.
- **Reporte en Excel (`reportes/reporte_correos.xlsx`):** tabla con Correo, Nombre, Asunto y si es sospechoso (Sí/No). Se va completando en cada ejecución, sin repetir correos. Incluye una hoja `Resumen` con indicadores y dos gráficos (sospechosos vs. legítimos, y sospechosos por tipo) que se actualizan solos.
- **Respuesta desde el celular (`respuesta_telegram.py`):** cada alerta de phishing llega a Telegram con botones «🚫 Bloquear dominio», «🗑 Cuarentena» y «✅ Es legítimo». Al tocarlos, el bot actúa: agrega el dominio a `dominios_bloqueados.txt` (sus próximos correos son PHISHING), mueve el correo a cuarentena (Gmail o carpeta) o aprende que el dominio es confiable. Solo responde al chat configurado.
- **Panel web AEGIS (`servidor_web.py` + `web/`):** centro de operaciones de seguridad que se abre en pantalla completa (doble clic en `iniciar_panel.pyw`). Simula un ataque con las fases del playbook IR, mide el tiempo real de análisis y permite arrastrar un `.eml` para analizarlo con el detector real. Solo escucha en este equipo (127.0.0.1).
- **Informe forense (`forense.py`, `enlaces.py`, `informe_correo.py`):** por cada correo se guarda la autenticación SPF/DKIM/DMARC, la coherencia de Reply-To y Return-Path, el recorrido (Received), los adjuntos (SHA-256 y tipo real por firma de bytes, con la señal `adjunto_disfrazado`) y cada enlace con su riesgo y sus motivos. El detector expone además el desglose del puntaje (`desglose`).
- **Asistente (`explicador.py`):** traduce las señales a lenguaje sencillo y a pasos de acción sin internet; con una clave propia puede pedir a la API de Claude (modelo `claude-haiku-5-5`) una explicación redactada, enviando solo veredicto, riesgo, dominio, asunto y señales.
- **Seguimiento e informes (`respuesta_automatica.py`, `reportes.py`):** los incidentes tienen estado y notas (eventos en `incidentes.jsonl`); `reportes.generar()` crea el PDF (reportlab, con HTML de respaldo) y un Excel de tres hojas en `reportes/informes/`.
- **Panel de control (`app.py`, `historial.py`, `clasificacion.py`):** cada correo analizado se guarda en `reportes/historial.jsonl` con riesgo, señales, tipo de amenaza (con su técnica MITRE ATT&CK) y acciones del bot. El panel dibuja indicadores, actividad de 7 días, tipos de amenaza y dominios más peligrosos, y muestra el detalle de cada correo.
- **Cuenta de confianza comprometida (`detector.py`):** si un remitente confiable con SPF/DKIM válidos activa 4 o más señales de contenido (suplantación, enlaces engañosos, urgencia, pedido de credenciales…), deja de aplicarse el descuento por confianza y se marca como posible cuenta comprometida.
- **Respuesta automática (`respuesta_automatica.py`, `centro_respuesta.py`):** el playbook IR se ejecuta de verdad sobre los correos reales. PHISHING: copia de evidencia, movido a `Cuarentena_Bot` (Gmail) o `_cuarentena` (carpeta), dominio bloqueado si el puntaje es ≥ 80 y no es público, propio ni confiable, aviso por Telegram con lo ya hecho e incidente guardado en `reportes/incidentes.jsonl`. SOSPECHOSO: solo evidencia y aviso. Se apaga con la casilla «Respuesta automática» (`config.json`) y el Centro de respuesta permite deshacer bloqueos.
- **Fraude de pago / BEC (`fraude_pago.py`):** analiza el texto (español e inglés) buscando cambio de datos bancarios, pago urgente y secreto o tarjetas de regalo (señal `fraude_pago`, 35 puntos, técnica MITRE T1657). Cuenta también para remitentes de confianza y agrega al playbook los pasos «retener el pago» y «verificar por un teléfono ya registrado».
- **Suplantación de dominios de confianza (`suplantacion.py`):** compara el dominio del remitente con `dominios_confiables.txt` y el dominio del propio usuario usando homoglifos (0/o, rn/m, vv/w, 1/l), distancia de Levenshtein ≤ 1 (nombres de 6+ letras) y el mismo nombre con terminación de riesgo (señal `imita_confiable`, 30 puntos).
- **Perfil del remitente (`perfil_remitente.py`):** lee `reportes/historial.jsonl` (solo correos LEGÍTIMOS) para saber si una dirección es nueva y si un nombre visible conocido llega desde otro dominio (`contacto_suplantado`, 25 puntos; no se aplica a dominios de confianza). `contacto_nuevo` (10 puntos, señal débil) solo se suma cuando además hay `fraude_pago`.
- **Puntaje por reglas (0–100):** < 30 Legítimo · 30–59 Sospechoso · ≥ 60 Phishing.
- **Playbook automatizado:** copia a `cuarentena/`, lista de acciones de contención, erradicación y recuperación, y reportes en `reportes/reporte.json` y `reporte.md`.

## 3. Cómo ejecutarlo
```
python detector.py correos_prueba/                          # archivos .eml
python bot_imap.py --proveedor gmail --usuario tu@gmail.com  # buzón real (ver GUIA_CONEXION.md)
python configurar.py && python instalar_tarea.py             # automático sin terminal + Telegram
```
Requiere Python 3.8+. Librerías extra: `openpyxl` (Excel) y `keyring` (claves guardadas); ambas vienen con Anaconda.

## 4. Pruebas realizadas
- **Correos de ejemplo (6 archivos .eml creados para el avance):** 1 legítimo, 1 phishing bancario, 1 con adjunto .exe, 1 con dominio parecido a Microsoft, 1 legítimo con estilo AWS y 1 que suplanta un dominio de confianza. Resultado: Legítimo, Phishing, Phishing, Sospechoso, Legítimo y Phishing.
- **Buzón real (Gmail, 20 correos recientes):** la conexión IMAP funcionó. La primera ejecución marcó 3 correos legítimos (AWS) como Sospechosos: falsos positivos. Se corrigieron así:
  - Return-Path y Reply-To se comparan por dominio base (ya no se marcan subdominios como `bounces.signup.aws`).
  - Las palabras de urgencia o de claves, por sí solas, ya no bastan para marcar un correo.
  - Se añadió `dominios_confiables.txt`: un remitente de esa lista solo se considera confiable si además pasa DMARC (o DKIM y SPF).
  - Las palabras se buscan completas ("verifica" ya no coincide con "verificación").
- Esos 20 correos no incluían phishing real, por lo que la detección de ataques solo se probó con los correos de ejemplo.
- **Monitoreo automático y modo carpeta:** se probaron con la ventana abierta en una pantalla virtual: arranque automático sin pulsar nada, correos nuevos en la carpeta, archivos aún en copia, correo de prueba creado desde la app, vencimiento de la sesión con aviso por Telegram, copia única de la aplicación y creación del acceso directo de inicio (solo la orden; no se ejecutó en Windows).
- **Aplicación, inicio de sesión con Google y envío de pruebas:** se probaron con simulaciones (Google, navegador, Gmail por IMAP y SMTP con XOAUTH2, y la ventana ejecutada en una pantalla virtual). Se comprobó el flujo OAuth con PKCE, la renovación y el vencimiento de la sesión, la tabla y el resumen, y los mensajes de error de Telegram.
- **Tarea programada, Telegram y Excel:** se probaron con simulaciones (servidor IMAP, Administrador de credenciales y API de Telegram simulados). Se comprobó que la primera revisión no envía avisos de correos antiguos, que un phishing nuevo genera un solo aviso, y que el Excel no repite filas ni se rompe si está abierto.

- **Pruebas de las funciones nuevas (`test_innovacion.py`):** cubren aciertos y falsos positivos con correos creados para la prueba (factura normal, proveedor legítimo, dominio real y subdominios) y confirman que los 6 correos originales conservan su veredicto. No se validaron con fraudes reales.

## 5. Limitaciones conocidas
- Las reglas y los puntajes son manuales; no se han validado con un conjunto grande de correos reales.
- Las reglas se ajustaron con una muestra pequeña de un solo buzón; falta probar con más correos, incluidos phishing reales. Para Outlook se necesita OAuth2 (registro de app en Azure) y no está probado.
- La tarea programada y las notificaciones por Telegram aún no se probaron en Windows ni con Telegram reales, solo con simulaciones. La tarea corre mientras la sesión de Windows esté iniciada y el computador encendido.
- El modo automático está disponible solo para Gmail. Las notificaciones son solo por Telegram (WhatsApp no está implementado).
- Las alertas de Telegram incluyen remitente y asunto, que pasan por los servidores de Telegram.
- El inicio de sesión con Google no se probó con Google real ni el `.exe` en Windows. Mientras la app de Google esté en modo de prueba, solo entran los usuarios de prueba, aparece el aviso de aplicación no verificada y la sesión dura 7 días. El permiso que exige Google para leer el correo por IMAP (`https://mail.google.com/`) es amplio.
- No consulta servicios externos de reputación de URLs o dominios.

## 6. Hoja de ruta
- Probar con más correos y ajustar puntajes y umbrales.
- Ampliar el modo automático a Outlook y probar la tarea programada de forma prolongada.
- Consulta de reputación de URLs/dominios (VirusTotal u otro).
- Notificaciones por WhatsApp (requiere un servicio externo como Twilio).
