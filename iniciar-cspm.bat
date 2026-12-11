@echo off
rem Abre a interface do CSPM AWS no navegador. Clique duas vezes neste arquivo.
cd /d "%~dp0"
if not exist ".venv\Scripts\cspm-aws.exe" (
  echo Primeira execucao: criando o ambiente Python...
  py -3 -m venv .venv || python -m venv .venv
  ".venv\Scripts\python.exe" -m pip install -q -e .
)
".venv\Scripts\cspm-aws.exe" ui
pause
