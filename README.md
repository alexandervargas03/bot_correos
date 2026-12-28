# 🛡 Detector de correos sospechosos

Protección automática contra **phishing y fraude por correo** para pequeñas y medianas empresas.
Analiza cada mensaje que llega, lo clasifica como **Legítimo, Sospechoso o Phishing**, aísla lo peligroso
y avisa al celular del responsable, con botones para actuar en un toque.

> Proyecto Expotec: *Playbook Automatizado para la Respuesta a Incidentes (IR)*.

## ¿Qué hace?

| Función | Descripción |
|---|---|
| **Fraude de pago (BEC)** | Detecta la estafa más costosa para mayoristas y minoristas: correos sin virus ni enlaces que piden cambiar la cuenta bancaria, un pago urgente y secreto o tarjetas de regalo. Aunque venga de un proveedor de confianza queda como Sospechoso y el playbook exige verificar por teléfono antes de pagar (MITRE T1657). |
| **Suplantación de tus dominios** | Protege a TUS proveedores, clientes y tu propio dominio: `proveed0r.com` o `autonorna.edu.pe` se marcan si el original está en `dominios_confiables.txt` (0↔o, rn↔m, una letra de más o la misma marca con `.xyz`). |
| **Perfil del remitente** | El bot aprende de tu historial de correos legítimos: avisa si un contacto conocido escribe desde otro dominio («soy Carlos, este es mi correo nuevo») y refuerza la alerta si es la primera vez que esa dirección pide un pago. Todo local. |
| **Análisis de correos** | Revisa autenticación (SPF/DKIM/DMARC), remitentes falsos, dominios que imitan marcas, palabras de urgencia, enlaces engañosos y adjuntos peligrosos (incluidas dobles extensiones como `factura.pdf.exe`). |
| **Análisis forense** | Informe por correo con autenticación SPF/DKIM/DMARC, coherencia del remitente (Reply-To, Return-Path), cabeceras, IP de origen y adjuntos con su SHA-256 y su tipo real: detecta un «.pdf» que por dentro es un programa. |
| **Detector de enlaces** | Analiza cada enlace sin abrirlo: IP en vez de nombre, acortadores, marcas imitadas (`paypal.com.cuenta-verificar.xyz`), texto que miente, redirecciones escondidas y caracteres engañosos. Cada enlace recibe su propio riesgo. |
| **Puntuación explicada** | El puntaje de 0 a 100 se desglosa señal por señal (+25 enlace engañoso, +20 suplantación…) para entender por qué. |
| **Asistente de ciberseguridad** | Explica en lenguaje sencillo por qué el correo es peligroso y qué hacer, sin internet. Opcional: explicación redactada con IA (API de Claude, con tu propia clave; solo envía dominio, asunto y señales). |
| **Seguimiento de incidentes** | En el Centro de respuesta cada incidente tiene estado (Abierto, En revisión, Resuelto, Falso positivo), notas e historial, y recomendaciones. |
| **Informes PDF y Excel** | Botón «Informe PDF»: estadísticas, actividad diaria, tipos de ataque, dominios peligrosos, lista de amenazas con su estado y recomendaciones. Excel con hojas de resumen, amenazas y todos los correos. |
| **Panel de control** | Indicadores en vivo, actividad de los últimos 7 días, tipos de amenaza, dominios más peligrosos y un detalle por correo: por qué se marcó, qué tipo de ataque es y qué hizo el bot. |
| **Clasificación MITRE ATT&CK** | Cada amenaza se etiqueta con su tipo (suplantación, enlace malicioso, adjunto peligroso, robo de credenciales, ingeniería social) y su técnica del marco MITRE ATT&CK (T1566, T1598, T1656). |
| **Cuentas de confianza comprometidas** | Un remitente conocido y autenticado que de pronto escribe como phishing (varias señales a la vez) se marca como posible cuenta hackeada, algo habitual en universidades y empresas. |
| **Puntaje de riesgo** | De 0 a 100: menos de 30 Legítimo · 30 a 59 Sospechoso · 60 o más Phishing. Cada resultado explica el motivo. |
| **Monitoreo automático** | Revisa el buzón de Gmail cada pocos minutos, o una carpeta de archivos `.eml`, sin intervención. |
| **Respuesta automática** | El phishing se contiene solo: se mueve a cuarentena (Gmail: carpeta `Cuarentena_Bot`) y su dominio se bloquea si el riesgo es 80 o más. Nunca bloquea Gmail/Outlook, tu propio dominio ni tus dominios confiables. Se apaga con una casilla y todo es reversible. |
| **Centro de respuesta** | Ventana con el historial de incidentes reales y las acciones que el bot ejecutó en cada fase (detección, contención, erradicación, recuperación, lecciones). Permite deshacer un bloqueo. |
| **Alertas por Telegram** | Un solo aviso por revisión, con remitente, asunto y motivo. Botones para *Bloquear dominio*, *Cuarentena* o *Es legítimo*. |
| **Reportes** | Excel con resumen y gráficos, más `reporte.md` y `reporte.json` para auditoría. |
| **Playbook de respuesta** | Contención, erradicación, recuperación y lecciones aprendidas, basado en NIST SP 800-61. |
| **Panel AEGIS** | Centro de operaciones web para demostrar el flujo completo y analizar un `.eml` arrastrándolo. Por cada correo muestra un aviso rojo si es fraude de pago o suplantación, los tipos de amenaza con su técnica MITRE, el desglose «¿Por qué este puntaje?» y el asistente con los pasos a seguir. |

## Inicio rápido

1. Instala Python 3.8 o superior y las librerías: `pip install -r requirements.txt`
2. Abre la aplicación con doble clic en **`iniciar_app.pyw`** (o `python app.py`).
3. Elige la fuente: **carpeta de correos `.eml`** (no necesita cuenta) o **Gmail** (inicio de sesión con Google, ver `GUIA_APP.md`).
4. Pulsa **Revisar ahora** o **Iniciar monitoreo**.
5. Para ver la respuesta completa: **Crear correo de prueba** y abre **🛡 Centro de respuesta**. El bot lo detecta, lo contiene y lo registra solo.

Para generar un programa de Windows: doble clic en `construir_exe.bat`.

## Pensado para mayoristas y minoristas

Las empresas que compran y venden a crédito reciben a diario facturas, órdenes de compra y avisos de
proveedores, y ahí es donde entra el fraude por correo.

- **Facturas y órdenes falsas** con adjuntos ejecutables o con doble extensión.
- **Suplantación de proveedores, bancos y paquetería** con dominios casi idénticos (`micros0ft-support.com`).
- **Enlaces que dicen una cosa y llevan a otra**, o apuntan a una dirección IP.
- **Lista de dominios confiables propia** (`dominios_confiables.txt`): se agregan los proveedores y clientes habituales y solo cuentan si el correo además pasa la autenticación.
- **Aviso inmediato al responsable**, aunque no esté frente al computador.

## Estructura del proyecto

| Archivo | Función |
|---|---|
| `app.py` | Aplicación de escritorio. |
| `interfaz.py`, `tema.py`, `graficos.py` | Diseño de la aplicación (EmailShield Pro): menú lateral, dashboard, tarjetas, gráficos y tema oscuro. La lógica del bot sigue en `app.py`. |
| `vista_previa.py` | Abre la aplicación con correos de ejemplo para ver el diseño sin conectar Gmail (`python vista_previa.py`). |
| `detector.py` | Motor de análisis, puntaje, playbook y reportes. |
| `enlaces.py`, `forense.py` | Análisis de enlaces y análisis forense (cabeceras, adjuntos). |
| `fraude_pago.py`, `suplantacion.py`, `perfil_remitente.py` | Fraude de pago (BEC), dominios que imitan a los tuyos y perfil del remitente según tu historial. |
| `explicador.py` | Asistente: explicación sencilla y opción con IA. |
| `informe_correo.py` | Ventana del informe forense de un correo. |
| `reportes.py` | Informes PDF y Excel. |
| `clasificacion.py` | Tipos de amenaza y técnicas MITRE ATT&CK. |
| `historial.py` | Historial detallado de correos analizados y estadísticas del panel. |
| `bot_imap.py`, `google_oauth.py` | Conexión segura con Gmail. |
| `carpeta_vigilada.py` | Modo sin cuenta: vigila una carpeta de `.eml`. |
| `notificador.py`, `respuesta_telegram.py` | Alertas y botones de acción por Telegram. |
| `servidor_web.py`, `web/` | Panel web AEGIS. |
| `respuesta_automatica.py` | Motor que ejecuta el playbook: contención, bloqueo de dominios y registro de incidentes. |
| `centro_respuesta.py` | Ventana del Centro de respuesta. |
| `demo_ir.py` | Guion de presentación del panel web AEGIS. |
| `dominios_confiables.txt`, `dominios_bloqueados.txt` | Listas editables. |
| `correos_prueba/` | Correos de ejemplo (`avanzados/`: fraude de pago, dominio casi igual y factura normal). |
| `test_*.py` | Pruebas con simulaciones (`python test_oauth_simulado.py`, `python test_innovacion.py`). |

## Privacidad y seguridad

- Las claves y sesiones se guardan en el Administrador de credenciales de Windows, no en archivos de texto.
- El panel web solo escucha en este equipo (`127.0.0.1`).
- `google_client.json`, `config.json` y las carpetas `reportes/` y `cuarentena/` contienen datos propios: no los subas a internet ni los compartas.
- Las alertas de Telegram incluyen remitente y asunto, que pasan por los servidores de Telegram.

## Limitaciones conocidas y hoja de ruta

- Las reglas de fraude de pago se probaron solo con correos de ejemplo creados por nosotros; el texto de un fraude real puede variar y habrá que ampliarlas.
- El perfil del remitente depende de tu historial: al inicio todo remitente es «nuevo», y la señal mejora con el uso.
- Las reglas y los puntajes son manuales; falta validarlos con un conjunto grande de correos reales.
- El modo automático con cuenta funciona solo con Gmail. Outlook requiere registrar una app en Azure y aún no está probado.
- Mientras la app de Google esté en modo de prueba, la sesión dura 7 días y solo entran usuarios de prueba.
- El análisis de enlaces es estático: no consulta bases de reputación ni sigue redirecciones por internet. La explicación con IA se probó con respuestas simuladas, no con una clave real.
- Hoja de ruta: consulta de reputación de enlaces y archivos (VirusTotal), soporte para Outlook y notificaciones por WhatsApp.

Más detalle técnico en `DOCUMENTACION_TECNICA.md`.
