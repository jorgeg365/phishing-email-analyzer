@echo off
echo ===================================
echo   Phishing Email Analyzer Setup
echo ===================================
echo.

echo Installing required packages...
pip install -r requirements.txt

echo.
echo Testing the analyzer...
python test_analyzer.py

echo.
echo Starting the web application...
echo The application will be available at: http://localhost:5000
echo Press Ctrl+C to stop the server
echo.
python app.py

pause