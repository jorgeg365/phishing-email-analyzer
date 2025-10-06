#!/usr/bin/env python3
"""
Test script for the Phishing Email Analyzer
"""

from email_analyzer import EmailAnalyzer

def test_analyzer():
    """Test the email analyzer with a sample email"""
    
    # Sample phishing email content
    sample_email = """Return-Path: <phisher@suspicious-bank.tk>
From: "Security Team" <noreply@suspicious-bank.tk>
To: victim@example.com
Subject: URGENT: Your Account Has Been Suspended - Immediate Action Required!
Date: Mon, 05 Oct 2025 10:30:00 +0000
Message-ID: <20251005103000.12345@suspicious-bank.tk>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8
Reply-To: support@different-domain.com
X-Originating-IP: [185.234.219.123]
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=suspicious-bank.tk

Dear Customer,

Your account has been temporarily suspended due to unusual activity detected on your account. 
To prevent permanent closure, you must verify your account within 24 hours.

Immediate Action Required:
- Click the link below to verify your identity
- Provide your social security number for verification
- Enter your online banking password

http://bit.ly/verify-account-urgent

Failure to act within 24 hours will result in permanent account closure.

Security Team
Trusted Bank Security"""

    # Initialize analyzer
    analyzer = EmailAnalyzer()
    
    try:
        # Parse email
        print("Parsing email...")
        parsed_email = analyzer.parse_email(sample_email)
        
        print(f"Sender: {parsed_email['sender']}")
        print(f"Subject: {parsed_email['subject']}")
        print(f"Links found: {len(parsed_email['links'])}")
        
        # Analyze for phishing
        print("\nAnalyzing for phishing indicators...")
        result = analyzer.analyze_phishing_indicators(parsed_email)
        
        print(f"Suspicion Score: {result['suspicion_score']}/100")
        print(f"Risk Level: {result['risk_level']}")
        print(f"Sender IPs: {result['sender_ips']}")
        
        print("\nSummary:")
        for item in result['summary']:
            print(f"  {item}")
            
        print("\nTest completed successfully! ✅")
        
    except Exception as e:
        print(f"Test failed: {e}")
        return False
    
    return True

if __name__ == "__main__":
    print("=== Phishing Email Analyzer Test ===\n")
    success = test_analyzer()
    
    if success:
        print("\n=== Ready to start the web application! ===")
        print("Run: python app.py")
        print("Then open: http://localhost:5000")
    else:
        print("\n=== Please install required dependencies first ===")
        print("Run: pip install -r requirements.txt")