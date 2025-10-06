from flask import Flask, render_template, request, jsonify
import os
import tempfile
from email_analyzer import EmailAnalyzer
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Initialize the email analyzer
analyzer = EmailAnalyzer()

@app.route('/')
def index():
    """Main page with email input interface"""
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze_email():
    """Analyze uploaded email or pasted content"""
    try:
        email_content = None
        
        # Check if file was uploaded
        if 'email_file' in request.files:
            file = request.files['email_file']
            if file.filename != '':
                if file.filename.lower().endswith('.eml'):
                    email_content = file.read().decode('utf-8', errors='ignore')
                else:
                    return jsonify({
                        'error': 'Please upload a .eml file'
                    }), 400
        
        # Check if email was pasted
        elif 'email_text' in request.form:
            email_content = request.form['email_text']
        
        if not email_content:
            return jsonify({
                'error': 'Please provide email content either by uploading a .eml file or pasting email text'
            }), 400
        
        # Parse and analyze the email
        parsed_email = analyzer.parse_email(email_content)
        analysis_result = analyzer.analyze_phishing_indicators(parsed_email)

        # Optional: AV scan and sandbox lookups for attachments
        av_results = []
        vt_api_key = os.getenv('VIRUSTOTAL_API_KEY')
        for att in parsed_email.get('attachments', []):
            # We don't persist attachments; decode from original content if available
            att_scan = {
                'filename': att.get('filename'),
                'sha256': att.get('sha256'),
                'size': att.get('size'),
                'clamav': None,
                'virustotal': None
            }
            att_bytes = att.get('content_bytes')
            if att_bytes:
                att_scan['clamav'] = analyzer.scan_buffer_with_clamav(att_bytes)
                att_scan['virustotal'] = analyzer.virustotal_lookup(att_bytes, vt_api_key)
            else:
                att_scan['clamav'] = {'engine': 'ClamAV', 'status': 'skipped', 'signature': None}
                att_scan['virustotal'] = {'engine': 'VirusTotal', 'status': 'skipped', 'positives': None, 'link': None}
            av_results.append(att_scan)
        
        # Prepare response data
        response_data = {
            'success': True,
            'suspicion_score': analysis_result['suspicion_score'],
            'risk_level': analysis_result['risk_level'],
            'summary': analysis_result['summary'],
            'sender_ips': analysis_result['sender_ips'],
            'email_details': {
                'sender': parsed_email.get('sender', 'Unknown'),
                'subject': parsed_email.get('subject', 'No Subject'),
                'date': parsed_email.get('date', 'Unknown'),
                'recipient': parsed_email.get('recipient', 'Unknown'),
                'links_count': len(parsed_email.get('links', [])),
                'attachments_count': len(parsed_email.get('attachments', []))
            },
            'detailed_analysis': {
                'sender_analysis': analysis_result['indicators']['sender_analysis'],
                'subject_analysis': analysis_result['indicators']['subject_analysis'],
                'body_analysis': analysis_result['indicators']['body_analysis'],
                'link_analysis': analysis_result['indicators']['link_analysis'],
                'header_analysis': analysis_result['indicators']['header_analysis'],
                'attachment_analysis': analysis_result['indicators']['attachment_analysis']
            },
            'links': parsed_email.get('links', [])[:10],  # Limit to first 10 links
            'attachments': parsed_email.get('attachments', []),
            'mitigations': analysis_result.get('mitigations', []),
            'av_results': av_results
        }
        
        return jsonify(response_data)
        
    except Exception as e:
        return jsonify({
            'error': f'Analysis failed: {str(e)}'
        }), 500

@app.route('/api/health')
def health_check():
    """Health check endpoint"""
    return jsonify({'status': 'healthy'})

@app.route('/check_url', methods=['POST'])
def check_url():
    try:
        payload = request.get_json(silent=True) or {}
        url = payload.get('url') or request.form.get('url')
        if not url:
            return jsonify({'error': 'Missing url parameter'}), 400
        vt_api_key = os.getenv('VIRUSTOTAL_API_KEY')
        result = analyzer.analyze_url(url, vt_api_key=vt_api_key)
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# Create directories if they don't exist (for local development)
try:
    if not os.path.exists('templates'):
        os.makedirs('templates', exist_ok=True)
    if not os.path.exists('static'):
        os.makedirs('static', exist_ok=True)
except:
    # Skip directory creation in serverless environment
    pass

# For Vercel deployment - expose the app instance
def application(environ, start_response):
    return app(environ, start_response)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)