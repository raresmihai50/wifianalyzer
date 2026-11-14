@echo off
cd /d "%~dp0app"
call mvn javafx:run
if errorlevel 1 pause
