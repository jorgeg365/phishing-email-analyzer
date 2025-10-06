# 🛡️ Phishing Email Analyzer

[![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Flask](https://img.shields.io/badge/Flask-2.3.3-green.svg)](https://flask.palletsprojects.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Security](https://img.shields.io/badge/Security-Email%20Analysis-red.svg)](https://github.com/)

A comprehensive web-based tool for analyzing email files and detecting phishing attempts. This tool extracts sender information, analyzes headers, identifies suspicious links, and provides a detailed suspicion score with an intuitive web interface.

![Phishing Email Analyzer Screenshot](https://via.placeholder.com/800x400/667eea/ffffff?text=Phishing+Email+Analyzer+Web+Interface)

## ✨ Features

- 📧 **Email Parsing**: Supports .eml files and raw email text input
- 🌐 **IP Extraction**: Identifies sender IP addresses from email headers  
- 🔐 **Header Analysis**: Checks SPF, DKIM, and other authentication results
- 🔍 **Content Analysis**: Scans for phishing keywords and suspicious patterns
- 🔗 **Link Analysis**: Examines URLs for shorteners and suspicious domains
- 📎 **Attachment Analysis**: Flags potentially dangerous file types
- 💻 **Modern Web Interface**: Drag-and-drop upload with responsive design
- 📊 **Risk Scoring**: Provides a 0-100 suspicion score with detailed breakdown
- 🎯 **Real-time Analysis**: Instant results with interactive visualizations

## 🚀 Demo

Try the analyzer with the included sample files:
- `examples/phishing_example.eml` - High-risk phishing email (Score: ~61%)
- `examples/legitimate_example.eml` - Low-risk legitimate email (Score: ~5%)

## 🚀 Quick Start

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/phishing-email-analyzer.git
cd phishing-email-analyzer

# Install dependencies
pip install -r requirements.txt

# Run the application
python app.py

# Open browser to http://localhost:5000
```

## 📋 Installation

### Prerequisites
- Python 3.11 or higher
- pip package manager

### Step-by-Step Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/YOUR_USERNAME/phishing-email-analyzer.git
   cd phishing-email-analyzer
   ```

2. **Create virtual environment (recommended):**
   ```bash
   python -m venv .venv
   
   # Windows
   .venv\Scripts\activate
   
   # macOS/Linux  
   source .venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Run the application:**
   ```bash
   python app.py
   ```

5. **Open your browser:**
   Navigate to `http://localhost:5000`

## Usage

### Web Interface

1. **Upload Email File**: Drag and drop a .eml file or click to browse
2. **Paste Email Content**: Alternatively, paste raw email content including headers
3. **Click Analyze**: Get detailed analysis results with suspicion score

### Analysis Categories

The tool analyzes emails across six main categories:

#### 1. Sender Analysis (30 points max)
- Suspicious sender patterns (noreply, admin, security domains)
- Reply-To address mismatches
- Domain spoofing indicators

#### 2. Subject Analysis (20 points max)
- Phishing keywords (urgent, verify, suspended, etc.)
- Urgency indicators and excessive punctuation

#### 3. Body Analysis (25 points max)
- Phishing keyword density
- Pressure tactics and urgency language
- Personal information requests

#### 4. Link Analysis (15 points max)
- URL shorteners (bit.ly, tinyurl, etc.)
- Misleading link text
- Suspicious top-level domains

#### 5. Header Analysis (10 points max)
- SPF authentication failures
- Missing DKIM signatures
- Authentication result failures

#### 6. Attachment Analysis (10 points max)
- Executable files (.exe, .scr, .bat)
- Macro-enabled documents (.docm, .xlsm)
- Compressed archives with suspicious content

### Risk Levels

- **MINIMAL (0-19)**: Email appears relatively safe
- **LOW (20-39)**: Some suspicious elements detected
- **MEDIUM (40-69)**: Several suspicious elements present
- **HIGH (70-100)**: Strong indicators of phishing

## Example Files

The `examples/` directory contains sample email files:

- `phishing_example.eml`: High-risk phishing email example
- `legitimate_example.eml`: Low-risk legitimate email example

## API Endpoints

### POST /analyze
Analyzes an email file or text content.

**Parameters:**
- `email_file`: .eml file upload (optional)
- `email_text`: Raw email content (optional)

**Response:**
```json
{
  "success": true,
  "suspicion_score": 85,
  "risk_level": "HIGH",
  "summary": ["Analysis summary items"],
  "sender_ips": ["192.168.1.100"],
  "email_details": {
    "sender": "sender@example.com",
    "subject": "Email subject",
    "date": "Mon, 05 Oct 2025 10:30:00 +0000",
    "recipient": "recipient@example.com",
    "links_count": 3,
    "attachments_count": 1
  },
  "detailed_analysis": {
    "sender_analysis": {...},
    "subject_analysis": {...},
    "body_analysis": {...},
    "link_analysis": {...},
    "header_analysis": {...},
    "attachment_analysis": {...}
  },
  "links": [...],
  "attachments": [...]
}
```

### GET /api/health
Health check endpoint.

## Configuration

### Suspicious Domains
The analyzer includes a list of suspicious domains (URL shorteners) that can be customized in `email_analyzer.py`:

```python
self.suspicious_domains = [
    'bit.ly', 'tinyurl.com', 'short.link', 'ow.ly', 't.co',
    'goo.gl', 'is.gd', 'buff.ly', 'rebrand.ly'
]
```

### Phishing Keywords
Phishing keywords are also customizable:

```python
self.phishing_keywords = [
    'urgent', 'immediate action', 'verify account', 'suspended',
    'click here', 'act now', 'limited time', 'congratulations',
    'winner', 'prize', 'free money', 'inheritance', 'lottery'
]
```

## Security Considerations

- This tool is for educational and analysis purposes
- Always handle suspicious emails in a secure environment
- Do not click on links or open attachments from suspicious emails
- The tool provides analysis but should not be the only security measure

## Dependencies

- **Flask**: Web framework for the interface
- **BeautifulSoup4**: HTML parsing for link extraction
- **dnspython**: DNS resolution capabilities
- **email-validator**: Email address validation
- **requests**: HTTP requests for link analysis

## Limitations

- Analysis is heuristic-based and may not catch all phishing attempts
- Some legitimate emails may score high due to similar patterns
- Advanced phishing techniques may bypass detection
- Real-time threat intelligence is not included

## Contributing

To add new detection patterns or improve analysis:

1. Modify the relevant analysis methods in `EmailAnalyzer` class
2. Update the scoring weights as needed
3. Test with various email samples
4. Update the documentation

## License

This project is for educational purposes. Use responsibly and in accordance with applicable laws and regulations.

## Troubleshooting

### Common Issues

1. **"Module not found" error**: Ensure all dependencies are installed with `pip install -r requirements.txt`

2. **Port already in use**: Change the port in `app.py`:
   ```python
   app.run(debug=True, host='0.0.0.0', port=5001)
   ```

3. **File upload issues**: Check that the file is a valid .eml format with proper email headers

4. **High memory usage**: Large email files may consume significant memory during parsing

### Debug Mode

To enable debug logging, modify `app.py`:
```python
import logging
logging.basicConfig(level=logging.DEBUG)
```

## ☁️ Cloud Deployment (Vercel)

### Deploy to Vercel (Recommended)

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https://github.com/jorgeg365/phishing-email-analyzer)

**One-Click Deployment:**
1. Click the "Deploy with Vercel" button above
2. Connect your GitHub account
3. Import the repository
4. Deploy automatically

**Manual Deployment:**
1. Install Vercel CLI: `npm i -g vercel`
2. Login to Vercel: `vercel login`
3. Deploy: `vercel --prod`

### Environment Configuration
No environment variables required - the app works out of the box!

### Alternative Cloud Platforms
- **Heroku:** Add `Procfile` with `web: python app.py`
- **Railway:** Connect GitHub repo directly
- **PythonAnywhere:** Upload files and configure WSGI
- **AWS/Google Cloud:** Use container deployment

## Contact

For issues or questions, please refer to the source code comments and documentation.