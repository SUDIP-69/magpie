@echo off
cd /d "%~dp0"
if not exist node_modules\ws\package.json goto install
if not exist node_modules\node-forge\package.json goto install
if not exist node_modules\tweetnacl\nacl-fast.min.js goto install
if exist node_modules\qrcode-generator\qrcode.js goto run
:install
call npm.cmd ci --ignore-scripts
if errorlevel 1 goto failed
:run
node wifi\server.js --open
if not errorlevel 1 exit /b 0
:failed
pause
