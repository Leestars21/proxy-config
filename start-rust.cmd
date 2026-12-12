@echo off
setlocal
set "APP=%~dp0dist\ProxyConfigRust\ProxyConfig.exe"
if not exist "%APP%" (
  echo Rust app not found. See docs/quick-start.md and docs/development.md.
  echo Build with scripts\build-rust.ps1 and package with scripts\package-rust.ps1 first.
  pause
  exit /b 1
)
start "" "%APP%"
