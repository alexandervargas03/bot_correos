# Aplicación de escritorio – Bot detector de correos

La aplicación reúne todo en una ventana: inicio de sesión con Google (sin la contraseña larga de aplicación), monitoreo del correo, tabla de correos con su resultado, resumen visual y notificaciones por Telegram.

## 1. Cómo abrirla
- **Doble clic en `iniciar_app.pyw`** (usa el Python que ya tienes), o `python app.py`.
- **Como programa de Windows:** doble clic en `construir_exe.bat`. Crea `dist\BotCorreos\BotCorreos.exe`. Para compartirla, copia toda la carpeta `dist\BotCorreos`.

Necesita Python 3.8+ con `openpyxl` y `keyring` (vienen con Anaconda; si no: `pip install openpyxl keyring`).

## 2. Preparar Google (una sola vez)
Para que la gente pueda iniciar sesión "directo", la aplicación necesita identificarse ante Google. Eso se crea una vez en Google Cloud (es gratis). Los nombres de los menús pueden variar un poco.

1. Entra a **console.cloud.google.com** con tu cuenta de Gmail. En el selector de proyectos elige **Proyecto nuevo**, ponle un nombre (por ejemplo `bot-correos`) y crea.
2. Abre **console.cloud.google.com/auth** (Google Auth Platform) y pulsa **Comenzar**. Escribe el nombre de la app (`Bot de correos`), tu correo de asistencia, elige público **Externo** y tu correo de contacto.
3. En **Público** (Audience) → **Usuarios de prueba** → agrega tu Gmail y el de cualquier persona que vaya a probarla (por ejemplo, tu profesor).
4. En **Acceso a los datos** (Data Access) → **Agregar o quitar permisos** → en "Agregar permisos manualmente" pega `https://mail.google.com/` → Agregar a la tabla → Actualizar → Guardar. Google avisará que requiere verificación: es normal mientras la app está en modo de prueba. (Si no te deja agregarlo, habilita primero **Gmail API** en *APIs y servicios → Biblioteca*.)
5. En **Clientes** (Clients) → **Crear cliente** → tipo **Aplicación de escritorio** → Crear → **Descargar JSON**.

## 3. Primer uso
1. Abre la aplicación → pestaña **Configuración** → **Cargar credenciales de Google…** → elige el JSON descargado.
2. Pestaña **Monitoreo** → **Iniciar sesión con Google**. Se abre el navegador: elige tu cuenta. Saldrá "Google no ha verificado esta aplicación": pulsa **Configuración avanzada → Ir a Bot de correos (no seguro)**, marca el permiso del correo y continúa. Cuando diga "Listo", vuelve a la aplicación.
3. Pulsa **Revisar ahora** (analiza tus últimos 20 correos) o **Iniciar monitoreo** (revisa cada X minutos mientras la ventana esté abierta).
4. Para probar: elige un tipo, pulsa **Crear correo de prueba**, espera a que llegue y pulsa **Revisar ahora**.
   Si tu red bloquea el envío por SMTP (pasa en algunas redes de universidades), el bot deja el correo directamente en tu Bandeja de entrada y el cuadro de actividad lo indica.

## 4. Telegram
En **Configuración**, sigue los 4 pasos que aparecen en pantalla. Cada botón muestra el motivo exacto si algo falla (por ejemplo, "chat not found" significa que falta pulsar **Iniciar** en tu bot). Si ves un error de conexión, la red (por ejemplo la de la universidad) puede estar bloqueando Telegram: prueba con los datos del celular.

## Todo desde la aplicación
Solo abres `iniciar_app.pyw`. No hace falta ningún otro comando.
- **Librerías:** si falta alguna, se instala sola la primera vez (con internet).
- **Panel AEGIS:** se abre solo cuando una revisión encuentra correos sospechosos o phishing, con botones para bloquear el dominio, mandar a cuarentena o marcar como legítimo. También está el botón **Panel AEGIS** arriba. Los botones funcionan mientras la aplicación está abierta.
- **Revisar con la aplicación cerrada:** Configuración → Inicio automático → **Seguir revisando Gmail aunque cierre la aplicación**.
- **Dominios confiables y bloqueados:** Configuración → Mis dominios.

## 5. Datos y seguridad
- La sesión de Google y el token de Telegram se guardan en el Administrador de credenciales de Windows, no en archivos de texto.
- `google_client.json` identifica tu aplicación: no lo subas a GitHub ni lo publiques.
- El permiso que se pide (`https://mail.google.com/`) es amplio, porque es el que Google exige para leer el correo por IMAP. El bot solo lee y, con el modo por defecto, no mueve ni borra nada.
- Para quitarle el permiso al bot: botón **Cerrar sesión**, o myaccount.google.com/permissions.
- La carpeta `reportes/` (Excel, registros) guarda remitentes y asuntos reales: bórrala antes de compartir el proyecto.

## 6. Cosas que debes saber
- **Modo de prueba de Google:** mientras la app esté en modo de prueba, solo entran los usuarios de prueba y Google pide **iniciar sesión de nuevo cada 7 días**. Si venció, la aplicación lo avisa. Publicar la app para evitarlo exige la verificación de Google, que es un trámite largo para este permiso.
- **Cuentas de la universidad:** el administrador puede bloquear aplicaciones externas. Usa una cuenta personal de Gmail.
- Para que revise con la aplicación cerrada, marca la casilla de segundo plano en Configuración. Mientras la ventana está abierta, la tarea no hace nada, así que no se pisan.

## 7. Alertas de Telegram y limpiar para volver a probar
- **Alerta automática:** al terminar cada revisión (con «Revisar ahora» o con el monitoreo), el bot envía **un solo mensaje** a Telegram con los correos sospechosos o maliciosos: remitente, asunto y motivo. Si no hay ninguno, no envía nada. También avisa en la primera revisión (el mensaje dice «Revisión inicial»).
- Se activa o apaga con la casilla **Alertas por Telegram** de la pestaña Monitoreo. Si Telegram no está configurado, el cuadro de actividad lo avisa.
- **Limpiar resultados:** vacía la tabla, el resumen y la actividad, y reinicia la memoria de lo ya revisado. **No borra nada:** el Excel, las alertas y la cuarentena anteriores se guardan en `reportes/archivo/<fecha>/`. Si tienes el Excel abierto, pide que lo cierres y no limpia nada.
- **Revisar los últimos N correos:** después de limpiar, la siguiente revisión analiza ese número de correos recientes (por defecto 20). Así puedes enviarte otros correos de prueba, limpiar y revisar de nuevo.

## 8. Monitoreo automático, sin iniciar sesión cada vez
**Se monitorea solo.** Al abrir la aplicación, si ya hay una fuente lista, el monitoreo empieza sin pulsar nada (se puede apagar en Configuración → Inicio automático). Con la casilla **Abrir la aplicación al iniciar Windows (minimizada)**, el bot arranca con el computador y se queda trabajando en la barra de tareas. Solo se permite una copia abierta a la vez.

**Dos fuentes de correos** (arriba, en la pestaña Monitoreo):
- **Gmail:** hay que dar permiso a Google **una sola vez** (es la única forma de que cualquier programa lea un Gmail). La aplicación recuerda la sesión y no la vuelve a pedir, salvo cuando vence (cada 7 días mientras la app de Google esté en modo de prueba). Si vence, te avisa en la ventana **y por Telegram**.
- **Carpeta de correos .eml (sin cuenta):** no necesita iniciar sesión en ningún sitio. Eliges una carpeta y el bot analiza solo cada correo `.eml` que aparezca en ella. Para llenarla: en Gmail abre el correo → tres puntos → **Descargar mensaje**; en Outlook o Thunderbird, **Guardar como .eml**. También puedes pulsar **Crear correo de prueba** para generar uno ahí mismo.

Detalles del modo carpeta: cada archivo se analiza una sola vez; si un archivo se está copiando todavía, el bot espera a que termine; y los correos sospechosos se copian a `cuarentena/`. Alertas de Telegram, Excel y botón **Limpiar resultados** funcionan igual que con Gmail.
