import email
import re
import socket
import urllib.parse
from typing import Dict, List, Tuple
from email.message import EmailMessage
from email.parser import BytesParser
import dns.resolver
import requests
from bs4 import BeautifulSoup


class EmailAnalyzer:
    def __init__(self):
        # Common phishing domains and keywords
        self.suspicious_domains = [
            'bit.ly', 'tinyurl.com', 'short.link', 'ow.ly', 't.co',
            'goo.gl', 'is.gd', 'buff.ly', 'rebrand.ly'
        ]
        
        self.phishing_keywords = [
            'urgent', 'immediate action', 'verify account', 'suspended',
            'click here', 'act now', 'limited time', 'congratulations',
            'winner', 'prize', 'free money', 'inheritance', 'lottery',
            'security alert', 'unusual activity', 'confirm identity',
            'update payment', 'expired', 'refund', 'tax refund'
        ]
        
        self.suspicious_sender_patterns = [
            r'.*noreply.*@.*',
            r'.*no-reply.*@.*',
            r'.*admin.*@.*',
            r'.*security.*@.*',
            r'.*support.*@.*',
            r'.*service.*@.*'
        ]

    def parse_email(self, email_content: str) -> Dict:
        """Parse email content and extract headers and body"""
        try:
            # Parse the email
            if isinstance(email_content, str):
                msg = email.message_from_string(email_content)
            else:
                msg = email.message_from_bytes(email_content)
            
            # Extract basic information
            parsed_data = {
                'sender': msg.get('From', ''),
                'recipient': msg.get('To', ''),
                'subject': msg.get('Subject', ''),
                'date': msg.get('Date', ''),
                'return_path': msg.get('Return-Path', ''),
                'reply_to': msg.get('Reply-To', ''),
                'message_id': msg.get('Message-ID', ''),
                'received_headers': msg.get_all('Received', []),
                'x_originating_ip': msg.get('X-Originating-IP', ''),
                'x_sender_ip': msg.get('X-Sender-IP', ''),
                'authentication_results': msg.get('Authentication-Results', ''),
                'dkim_signature': msg.get('DKIM-Signature', ''),
                'spf_result': msg.get('Received-SPF', ''),
                'body_text': '',
                'body_html': '',
                'links': [],
                'attachments': []
            }
            
            # Extract body content
            if msg.is_multipart():
                for part in msg.walk():
                    content_type = part.get_content_type()
                    if content_type == 'text/plain':
                        parsed_data['body_text'] = part.get_payload(decode=True).decode('utf-8', errors='ignore')
                    elif content_type == 'text/html':
                        parsed_data['body_html'] = part.get_payload(decode=True).decode('utf-8', errors='ignore')
                    elif part.get_filename():
                        parsed_data['attachments'].append({
                            'filename': part.get_filename(),
                            'content_type': content_type,
                            'size': len(part.get_payload(decode=True) or b'')
                        })
            else:
                content_type = msg.get_content_type()
                payload = msg.get_payload(decode=True)
                if payload:
                    content = payload.decode('utf-8', errors='ignore')
                    if content_type == 'text/plain':
                        parsed_data['body_text'] = content
                    elif content_type == 'text/html':
                        parsed_data['body_html'] = content
            
            # Extract links from both text and HTML
            parsed_data['links'] = self._extract_links(parsed_data['body_text'], parsed_data['body_html'])
            
            return parsed_data
            
        except Exception as e:
            raise ValueError(f"Failed to parse email: {str(e)}")

    def _extract_links(self, text_body: str, html_body: str) -> List[Dict]:
        """Extract all links from email body"""
        links = []
        
        # Extract from text body using regex
        url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        text_links = re.findall(url_pattern, text_body)
        
        for link in text_links:
            links.append({
                'url': link,
                'display_text': link,
                'source': 'text'
            })
        
        # Extract from HTML body using BeautifulSoup
        if html_body:
            try:
                soup = BeautifulSoup(html_body, 'html.parser')
                for a_tag in soup.find_all('a', href=True):
                    links.append({
                        'url': a_tag['href'],
                        'display_text': a_tag.get_text(strip=True),
                        'source': 'html'
                    })
            except Exception:
                pass
        
        return links

    def extract_sender_ip(self, parsed_email: Dict) -> List[str]:
        """Extract sender IP addresses from headers"""
        ips = []
        
        # Check X-Originating-IP header
        if parsed_email.get('x_originating_ip'):
            ips.append(parsed_email['x_originating_ip'].strip('[]'))
        
        # Check X-Sender-IP header
        if parsed_email.get('x_sender_ip'):
            ips.append(parsed_email['x_sender_ip'].strip('[]'))
        
        # Parse Received headers for IP addresses
        received_headers = parsed_email.get('received_headers', [])
        ip_pattern = r'\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?'
        
        for header in received_headers:
            matches = re.findall(ip_pattern, header)
            ips.extend(matches)
        
        # Remove duplicates and filter out private IPs
        unique_ips = list(set(ips))
        public_ips = [ip for ip in unique_ips if self._is_public_ip(ip)]
        
        return public_ips

    def _is_public_ip(self, ip: str) -> bool:
        """Check if IP address is public (not private/local)"""
        try:
            parts = [int(x) for x in ip.split('.')]
            if len(parts) != 4:
                return False
            
            # Private IP ranges
            if parts[0] == 10:
                return False
            if parts[0] == 172 and 16 <= parts[1] <= 31:
                return False
            if parts[0] == 192 and parts[1] == 168:
                return False
            if parts[0] == 127:
                return False
            
            return True
        except:
            return False

    def analyze_phishing_indicators(self, parsed_email: Dict) -> Dict:
        """Analyze email for phishing indicators and calculate suspicion score"""
        indicators = {
            'sender_analysis': self._analyze_sender(parsed_email),
            'subject_analysis': self._analyze_subject(parsed_email),
            'body_analysis': self._analyze_body(parsed_email),
            'link_analysis': self._analyze_links(parsed_email),
            'header_analysis': self._analyze_headers(parsed_email),
            'attachment_analysis': self._analyze_attachments(parsed_email)
        }
        
        # Calculate overall suspicion score (0-100)
        total_score = 0
        max_score = 0
        
        for category, analysis in indicators.items():
            total_score += analysis['score']
            max_score += analysis['max_score']
        
        suspicion_score = int((total_score / max_score) * 100) if max_score > 0 else 0
        
        return {
            'suspicion_score': suspicion_score,
            'risk_level': self._get_risk_level(suspicion_score),
            'indicators': indicators,
            'sender_ips': self.extract_sender_ip(parsed_email),
            'summary': self._generate_summary(indicators, suspicion_score)
        }

    def _analyze_sender(self, parsed_email: Dict) -> Dict:
        """Analyze sender information for suspicious patterns"""
        score = 0
        max_score = 30
        flags = []
        
        sender = parsed_email.get('sender', '').lower()
        reply_to = parsed_email.get('reply_to', '').lower()
        
        # Check for suspicious sender patterns
        for pattern in self.suspicious_sender_patterns:
            if re.match(pattern, sender):
                score += 5
                flags.append(f"Suspicious sender pattern: {sender}")
        
        # Check if sender and reply-to are different
        if reply_to and reply_to != sender:
            score += 10
            flags.append("Reply-To address differs from sender")
        
        # Check for domain spoofing (basic check)
        if '@' in sender:
            domain = sender.split('@')[1]
            if any(char in domain for char in ['xn--', '..', '--']):
                score += 15
                flags.append("Suspicious domain encoding or format")
        
        return {
            'score': min(score, max_score),
            'max_score': max_score,
            'flags': flags
        }

    def _analyze_subject(self, parsed_email: Dict) -> Dict:
        """Analyze subject line for phishing keywords"""
        score = 0
        max_score = 20
        flags = []
        
        subject = parsed_email.get('subject', '').lower()
        
        # Check for phishing keywords
        keyword_count = 0
        for keyword in self.phishing_keywords:
            if keyword in subject:
                keyword_count += 1
                flags.append(f"Phishing keyword found: {keyword}")
        
        score = min(keyword_count * 5, max_score)
        
        # Check for excessive urgency indicators
        urgency_words = ['urgent', '!', 'asap', 'immediate', 'now']
        urgency_count = sum(1 for word in urgency_words if word in subject)
        if urgency_count >= 2:
            score += 5
            flags.append("Multiple urgency indicators in subject")
        
        return {
            'score': min(score, max_score),
            'max_score': max_score,
            'flags': flags
        }

    def _analyze_body(self, parsed_email: Dict) -> Dict:
        """Analyze email body for suspicious content"""
        score = 0
        max_score = 25
        flags = []
        
        body_text = parsed_email.get('body_text', '').lower()
        body_html = parsed_email.get('body_html', '').lower()
        body_combined = body_text + ' ' + body_html
        
        # Check for phishing keywords in body
        keyword_count = 0
        for keyword in self.phishing_keywords:
            if keyword in body_combined:
                keyword_count += 1
        
        if keyword_count > 3:
            score += 10
            flags.append(f"Multiple phishing keywords found ({keyword_count})")
        
        # Check for urgency and pressure tactics
        pressure_phrases = [
            'act now', 'limited time', 'expires today', 'immediate action',
            'verify within', 'suspended until', 'click within'
        ]
        
        for phrase in pressure_phrases:
            if phrase in body_combined:
                score += 3
                flags.append(f"Pressure tactic detected: {phrase}")
        
        # Check for personal information requests
        info_requests = [
            'social security', 'ssn', 'password', 'pin', 'credit card',
            'bank account', 'routing number', 'date of birth'
        ]
        
        for request in info_requests:
            if request in body_combined:
                score += 5
                flags.append(f"Personal information request: {request}")
        
        return {
            'score': min(score, max_score),
            'max_score': max_score,
            'flags': flags
        }

    def _analyze_links(self, parsed_email: Dict) -> Dict:
        """Analyze links for suspicious characteristics"""
        score = 0
        max_score = 15
        flags = []
        
        links = parsed_email.get('links', [])
        
        for link in links:
            url = link.get('url', '')
            display_text = link.get('display_text', '')
            
            # Check for URL shorteners
            for domain in self.suspicious_domains:
                if domain in url:
                    score += 3
                    flags.append(f"URL shortener detected: {domain}")
            
            # Check for misleading links
            if display_text and url:
                if 'http' in display_text and display_text != url:
                    score += 5
                    flags.append("Misleading link text detected")
            
            # Check for suspicious TLDs
            suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.click', '.download']
            for tld in suspicious_tlds:
                if tld in url:
                    score += 4
                    flags.append(f"Suspicious TLD detected: {tld}")
        
        return {
            'score': min(score, max_score),
            'max_score': max_score,
            'flags': flags
        }

    def _analyze_headers(self, parsed_email: Dict) -> Dict:
        """Analyze email headers for authentication failures"""
        score = 0
        max_score = 10
        flags = []
        
        # Check SPF results
        spf_result = parsed_email.get('spf_result', '').lower()
        if 'fail' in spf_result:
            score += 5
            flags.append("SPF authentication failed")
        
        # Check DKIM signature
        dkim_signature = parsed_email.get('dkim_signature', '')
        if not dkim_signature:
            score += 2
            flags.append("No DKIM signature found")
        
        # Check authentication results
        auth_results = parsed_email.get('authentication_results', '').lower()
        if 'fail' in auth_results:
            score += 3
            flags.append("Authentication failure detected")
        
        return {
            'score': min(score, max_score),
            'max_score': max_score,
            'flags': flags
        }

    def _analyze_attachments(self, parsed_email: Dict) -> Dict:
        """Analyze attachments for suspicious types"""
        score = 0
        max_score = 10
        flags = []
        
        attachments = parsed_email.get('attachments', [])
        
        suspicious_extensions = [
            '.exe', '.scr', '.bat', '.cmd', '.pif', '.vbs', '.js',
            '.jar', '.zip', '.rar', '.docm', '.xlsm', '.pptm'
        ]
        
        for attachment in attachments:
            filename = attachment.get('filename', '').lower()
            
            for ext in suspicious_extensions:
                if filename.endswith(ext):
                    score += 5
                    flags.append(f"Suspicious attachment: {filename}")
                    break
        
        return {
            'score': min(score, max_score),
            'max_score': max_score,
            'flags': flags
        }

    def _get_risk_level(self, score: int) -> str:
        """Determine risk level based on suspicion score"""
        if score >= 70:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        elif score >= 20:
            return "LOW"
        else:
            return "MINIMAL"

    def _generate_summary(self, indicators: Dict, score: int) -> List[str]:
        """Generate a summary of key findings"""
        summary = []
        
        # Collect all flags
        all_flags = []
        for category, analysis in indicators.items():
            all_flags.extend(analysis['flags'])
        
        # Prioritize most important flags
        if score >= 70:
            summary.append("⚠️ HIGH RISK: This email shows strong indicators of phishing")
        elif score >= 40:
            summary.append("⚠️ MEDIUM RISK: This email contains several suspicious elements")
        elif score >= 20:
            summary.append("⚠️ LOW RISK: Some suspicious elements detected")
        else:
            summary.append("✅ MINIMAL RISK: Email appears relatively safe")
        
        # Add top 3 most concerning flags
        if all_flags:
            summary.append("Key concerns:")
            for flag in all_flags[:3]:
                summary.append(f"• {flag}")
        
        return summary