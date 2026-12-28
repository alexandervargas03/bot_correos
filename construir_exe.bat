@echo off
REM Crea la aplicacion como programa de Windows (carpeta dist\BotCorreos).
cd /d "%~dp0"
echo Instalando herramientas...
python -m pip install pyinstaller keyring openpyxl reportlab
echo.
echo Creando la aplicacion (puede tardar unos minutos)...
python -m PyInstaller --noconfirm --clean --onedir --windowed --name BotCorreos ^
  --collect-all keyring --collect-all reportlab --collect-submodules win32ctypes app.py
copy /y dominios_confiables.txt dist\BotCorreos\ >nul
xcopy /e /i /y correos_prueba dist\BotCorreos\correos_prueba >nul
xcopy /e /i /y web dist\BotCorreos\web >nul
if exist dominios_bloqueados.txt copy /y dominios_bloqueados.txt dist\BotCorreos\ >nul
if exist google_client.json copy /y google_client.json dist\BotCorreos\ >nul
echo.
echo Listo. Abre:  dist\BotCorreos\BotCorreos.exe
echo (Para compartirla, copia toda la carpeta dist\BotCorreos)
pause
