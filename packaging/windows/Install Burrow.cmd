@echo off
rem Double-click to install. Asks for Administrator rights once.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-burrow.ps1"
pause
