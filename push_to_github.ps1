# GitHub Setup Script for Phishing Email Analyzer
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host "  GitHub Setup for Phishing Email Analyzer" -ForegroundColor Cyan  
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "This script will help you push your project to GitHub." -ForegroundColor Green
Write-Host ""
Write-Host "Before running this script, please:" -ForegroundColor Yellow
Write-Host "1. Go to https://github.com/new" -ForegroundColor White
Write-Host "2. Create a new repository named: phishing-email-analyzer" -ForegroundColor White
Write-Host "3. Keep it PUBLIC (recommended for portfolio)" -ForegroundColor White
Write-Host "4. Do NOT initialize with README, .gitignore, or license" -ForegroundColor White
Write-Host "5. Copy the repository URL when created" -ForegroundColor White
Write-Host ""

$username = Read-Host "Enter your GitHub username"
$reponame = Read-Host "Enter repository name (or press Enter for 'phishing-email-analyzer')"

if ([string]::IsNullOrWhiteSpace($reponame)) {
    $reponame = "phishing-email-analyzer"
}

Write-Host ""
Write-Host "Setting up remote repository..." -ForegroundColor Yellow
try {
    git remote add origin "https://github.com/$username/$reponame.git"
    Write-Host "✓ Remote repository added successfully" -ForegroundColor Green
} catch {
    Write-Host "⚠️  Remote might already exist, continuing..." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Pushing to GitHub..." -ForegroundColor Yellow
try {
    git push -u origin main
    Write-Host "✓ Successfully pushed to GitHub!" -ForegroundColor Green
} catch {
    Write-Host "❌ Push failed. Please check:" -ForegroundColor Red
    Write-Host "- Repository exists on GitHub" -ForegroundColor White
    Write-Host "- Username is correct" -ForegroundColor White
    Write-Host "- You have push permissions" -ForegroundColor White
    exit 1
}

Write-Host ""
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host "           Setup Complete!" -ForegroundColor Cyan
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Your repository is now available at:" -ForegroundColor Green
Write-Host "https://github.com/$username/$reponame" -ForegroundColor White
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "1. Visit your repository on GitHub" -ForegroundColor White
Write-Host "2. Add a repository description" -ForegroundColor White
Write-Host "3. Add topics/tags (cybersecurity, email-analysis, phishing-detection)" -ForegroundColor White
Write-Host "4. Consider adding screenshots to the README" -ForegroundColor White
Write-Host ""

Read-Host "Press Enter to exit"