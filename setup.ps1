# Phishing Email Analyzer - PowerShell Setup Script
# This script sets up the phishing email analyzer application

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "   Phishing Email Analyzer Setup" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Check if Python is installed
Write-Host "Checking Python installation..." -ForegroundColor Yellow
$pythonVersion = $null
try {
    $pythonVersion = python --version 2>&1
    if ($pythonVersion -match "Python \d+\.\d+\.\d+") {
        Write-Host "✓ Python found: $pythonVersion" -ForegroundColor Green
    } else {
        throw "Python not found"
    }
} catch {
    Write-Host "❌ Python is not installed or not in PATH" -ForegroundColor Red
    Write-Host ""
    Write-Host "Please install Python from one of these sources:" -ForegroundColor Yellow
    Write-Host "1. Microsoft Store (recommended for Windows 11)" -ForegroundColor White
    Write-Host "2. https://www.python.org/downloads/" -ForegroundColor White
    Write-Host "3. Anaconda: https://www.anaconda.com/products/distribution" -ForegroundColor White
    Write-Host ""
    Write-Host "After installing Python, run this script again." -ForegroundColor Yellow
    Read-Host "Press Enter to exit"
    exit 1
}

# Check if we're in the right directory
$currentDir = Get-Location
if (-not (Test-Path "app.py")) {
    Write-Host "❌ app.py not found in current directory" -ForegroundColor Red
    Write-Host "Please run this script from the phishing_email_analyzer directory" -ForegroundColor Yellow
    Read-Host "Press Enter to exit"
    exit 1
}

Write-Host "✓ Found project files" -ForegroundColor Green

# Install required packages
Write-Host ""
Write-Host "Installing required Python packages..." -ForegroundColor Yellow
try {
    pip install -r requirements.txt
    Write-Host "✓ Packages installed successfully" -ForegroundColor Green
} catch {
    Write-Host "❌ Failed to install packages. Please check your internet connection." -ForegroundColor Red
    Write-Host "You can try installing manually with: pip install -r requirements.txt" -ForegroundColor Yellow
    Read-Host "Press Enter to continue anyway"
}

# Test the analyzer
Write-Host ""
Write-Host "Testing the email analyzer..." -ForegroundColor Yellow
try {
    python test_analyzer.py
    Write-Host "✓ Test completed successfully!" -ForegroundColor Green
} catch {
    Write-Host "⚠️  Test failed, but continuing with setup..." -ForegroundColor Yellow
}

# Provide instructions
Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "           Setup Complete!" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "To start the Phishing Email Analyzer:" -ForegroundColor Green
Write-Host "1. Run: python app.py" -ForegroundColor White
Write-Host "2. Open your web browser" -ForegroundColor White
Write-Host "3. Go to: http://localhost:5000" -ForegroundColor White
Write-Host ""
Write-Host "Example files are available in the 'examples' folder:" -ForegroundColor Yellow
Write-Host "- phishing_example.eml (high-risk phishing email)" -ForegroundColor White
Write-Host "- legitimate_example.eml (low-risk legitimate email)" -ForegroundColor White
Write-Host ""
Write-Host "Press Enter to start the application now, or Ctrl+C to exit..." -ForegroundColor Green
$null = Read-Host

# Start the application
Write-Host "Starting the web application..." -ForegroundColor Yellow
Write-Host "The application will be available at: http://localhost:5000" -ForegroundColor Green
Write-Host "Press Ctrl+C to stop the server" -ForegroundColor Yellow
Write-Host ""

try {
    python app.py
} catch {
    Write-Host ""
    Write-Host "Application stopped." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Thank you for using Phishing Email Analyzer!" -ForegroundColor Green
Read-Host "Press Enter to exit"