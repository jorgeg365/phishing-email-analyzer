@echo off
echo =========================================
echo   GitHub Setup for Phishing Email Analyzer
echo =========================================
echo.

echo This script will help you push your project to GitHub.
echo.
echo Before running this script, please:
echo 1. Go to https://github.com/new
echo 2. Create a new repository named: phishing-email-analyzer
echo 3. Keep it PUBLIC (recommended)
echo 4. Do NOT initialize with README, .gitignore, or license
echo 5. Copy the repository URL when created
echo.

set /p username="Enter your GitHub username: "
set /p reponame="Enter repository name (or press Enter for 'phishing-email-analyzer'): "

if "%reponame%"=="" set reponame=phishing-email-analyzer

echo.
echo Setting up remote repository...
git remote add origin https://github.com/%username%/%reponame%.git

echo.
echo Pushing to GitHub...
git push -u origin main

echo.
echo =========================================
echo   Setup Complete!
echo =========================================
echo.
echo Your repository should now be available at:
echo https://github.com/%username%/%reponame%
echo.
pause