@echo off
cd /d "%~dp0"
echo.
echo  Avelin Shop
echo  -----------
echo  Server: http://127.0.0.1:8000
echo  Keep this window open while using the site.
echo.
if exist "venv\Scripts\python.exe" (
    "venv\Scripts\python.exe" -m uvicorn app:app --host 127.0.0.1 --port 8000 --reload
) else (
    python -m uvicorn app:app --host 127.0.0.1 --port 8000 --reload
)
pause
