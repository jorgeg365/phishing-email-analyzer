# Quick start script for Phishing Email Analyzer
# Run this after Python and packages are installed

Write-Host "Starting Phishing Email Analyzer..." -ForegroundColor Green
Write-Host "Opening browser to http://localhost:5000" -ForegroundColor Yellow
Write-Host "Press Ctrl+C to stop the server" -ForegroundColor Yellow
Write-Host ""

# Open browser after a short delay
Start-Job -ScriptBlock {
    Start-Sleep -Seconds 3
    Start-Process "http://localhost:5000"
} | Out-Null

# Start the Flask application
python app.py