@echo off
title LagDoctor
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0LagDoctor.ps1" %*
echo.
pause
