# Guía de conexión al correo (IMAP)

> **Novedad:** la forma más fácil ahora es la aplicación de escritorio, con inicio de sesión directo con Google y sin contraseña de aplicación. Ver `GUIA_APP.md`. Esta guía describe el uso por terminal.

## Gmail (lo más fácil)
1. Activa la **verificación en 2 pasos** en tu cuenta de Google.
2. Crea una **contraseña de aplicación**: Cuenta de Google → Seguridad → Contraseñas de aplicaciones (16 caracteres).
3. Verifica que IMAP esté activado: Gmail → Configuración → Reenvío y POP/IMAP → Habilitar IMAP.
4. Ejecuta:
```
python bot_imap.py --proveedor gmail --usuario tucorreo@gmail.com
```
   Pega la contraseña de aplicación cuando la pida (no se ve al escribir). **No uses tu contraseña normal.**

## Outlook / Hotmail
Microsoft ya no acepta usuario + contraseña por IMAP; exige OAuth2, por lo que hay un paso extra:
1. `pip install msal`
2. En portal.azure.com → Registros de aplicaciones → Nuevo registro. Tipo de cuenta: *cuentas personales de Microsoft*.
3. En Autenticación activa **"Permitir flujos de cliente público"**; en Permisos de API agrega `IMAP.AccessAsUser.All`.
4. Copia el **Id. de aplicación (cliente)** y ejecuta:
```
python bot_imap.py --proveedor outlook --usuario tucorreo@outlook.com --client-id TU_ID
```
   Te mostrará un código para iniciar sesión en la página de Microsoft.

## Opciones útiles
- `--cantidad 50` revisa los últimos 50 correos (por defecto 20).
- `--solo-no-leidos` revisa solo los no leídos.
- `--mover` mueve los PHISHING a la carpeta `Cuarentena_Bot` del buzón. Sin esta opción el bot **solo lee**.

## Reporte en Excel
Cada vez que el bot analiza correos, los agrega a `reportes/reporte_correos.xlsx`, en una tabla con estas columnas:

| Correo | Nombre | Asunto | ¿Es sospechoso? |
|---|---|---|---|

- **¿Es sospechoso?** dice **Sí** (en rojo) si el correo es Sospechoso o Phishing, y **No** (en verde) si es Legítimo.
- Los correos nuevos se agregan al final y nunca se repiten, aunque ejecutes el bot varias veces.
- La tabla tiene filtros en los encabezados, así que puedes filtrar por "Sí".
- Si tienes el Excel abierto cuando el bot guarda, se crea una copia con la hora en el nombre; cierra el Excel para que use el archivo principal.
- Necesita `openpyxl` (viene con Anaconda; si no, `pip install openpyxl`).

## Modo automático
Para que el bot revise tu buzón solo, cada cierto tiempo:
```
python bot_imap.py --proveedor gmail --usuario tucorreo@gmail.com --vigilar 5
```
- Revisa cada 5 minutos (el mínimo es 1). La primera vez analiza los últimos 20 correos; después, solo los nuevos.
- Recuerda el último correo revisado en `estado_vigilancia.json`.
- Si llega un correo Sospechoso o Phishing, suena un aviso en la terminal y se anota en `reportes/alertas.log`.
- Si se cae el internet, reintenta en el siguiente ciclo. Se detiene con `Ctrl + C`.
- Funciona mientras la terminal esté abierta y el computador encendido. Pide la contraseña una sola vez y no la guarda en disco.
- Por ahora solo está disponible para Gmail (no para Outlook). Si quieres que corra sin tener la terminal abierta, usa la tarea programada (más abajo).

## Automático sin terminal (tarea programada de Windows) + Telegram
Primero mueve la carpeta `bot_correos` a un lugar fijo, por ejemplo `C:\bot_correos` (no la dejes en Descargas), y ábrela en VS Code.

**1. Crea tu bot de Telegram (2 minutos)**
- En Telegram busca **@BotFather**, escribe `/newbot`, elige un nombre y un usuario que termine en `bot`.
- BotFather te dará un **token**. Cópialo.

**2. Configura el bot (una sola vez)**
```
python configurar.py
```
Te pregunta tu correo de Gmail, la contraseña de aplicación y el token de Telegram. Cuando te lo pida, abre tu bot en Telegram y envíale un mensaje ("hola"); el asistente detecta tu chat y manda un mensaje de prueba. Las contraseñas se guardan en el **Administrador de credenciales de Windows**, no en archivos.

**3. Instala la tarea programada**
```
python instalar_tarea.py
```
Desde ese momento el bot revisa tu correo cada 5 minutos, sin terminal ni ventanas. Otras opciones:
- `python instalar_tarea.py --minutos 10` cambia el intervalo.
- `python instalar_tarea.py --estado` muestra la última y la próxima ejecución.
- `python instalar_tarea.py --desinstalar` quita la tarea.
- `python configurar.py --probar` envía un mensaje de prueba a Telegram.

**Cómo funciona**
- La primera revisión analiza tus últimos 20 correos para llenar el Excel, pero **no te envía avisos de correos antiguos**. Desde la segunda, solo analiza los correos nuevos.
- Si llega un Sospechoso o Phishing, recibes un mensaje en Telegram con remitente, asunto y motivos, y queda anotado en `reportes/alertas.log`.
- Lo que hace el bot queda en `reportes/bot.log`. Si algo falla, ahí aparece el motivo.
- La tarea corre mientras tu sesión de Windows esté iniciada y el computador encendido. Si mueves la carpeta, vuelve a ejecutar `python instalar_tarea.py`.
- Si tienes el Excel abierto, las filas nuevas quedan pendientes y se agregan en la siguiente ejecución, cuando lo cierres.
- Si te falta una librería: `pip install keyring openpyxl`.

**Resumen visual**
Abre `reportes/reporte_correos.xlsx` y ve a la hoja **Resumen**: muestra el total de correos, cuántos son sospechosos y los gráficos, que se actualizan solos.

## Probar el bot con un correo sospechoso
1. Ejecuta `python bot_imap.py --tarea` una vez (la primera revisión no envía avisos). Mira `reportes/bot.log`.
2. Envíate un correo de prueba a tu propio buzón:
```
python enviar_prueba.py                    # tipo phishing (debe salir PHISHING)
python enviar_prueba.py --tipo sospechoso  # debe salir SOSPECHOSO
python enviar_prueba.py --tipo adjunto     # adjunto .html de riesgo (SOSPECHOSO)
```
   Los enlaces apuntan a una IP privada y a un dominio inventado; no llevan a ningún sitio real. Solo se envía a tu propio correo.
3. Espera a que llegue a la Bandeja de entrada (si no aparece, mira Spam) y ejecuta de nuevo `python bot_imap.py --tarea`, o espera a la tarea programada.
4. Revisa tu Telegram, el Excel (hoja Correos y hoja Resumen) y `reportes/bot.log`.

## Lista de remitentes de confianza
Edita `dominios_confiables.txt` para añadir dominios que recibes siempre (tu universidad, tu banco, etc.). Solo cuentan si el correo pasa la autenticación.

## Probar sin tu cuenta
```
python test_imap_simulado.py      # una revisión
python test_vigilar_simulado.py  # modo automático
python test_tarea_simulada.py    # tarea programada + Telegram
```
Simulan un servidor IMAP con los correos de `correos_prueba/`.

## Recomendación
Para la demostración usa una cuenta de prueba, no tu correo principal.
