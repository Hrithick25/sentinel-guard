@echo off
rem Runs training detached from any terminal; writes the exit code to ml\train.exit.
cd /d %~dp0..
set HF_HUB_DISABLE_SYMLINKS_WARNING=1
ml\.venv\Scripts\python.exe -u ml\train.py %* > ml\train.log 2>&1
echo %ERRORLEVEL% > ml\train.exit
