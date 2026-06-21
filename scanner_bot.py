import asyncio
import aiohttp
import json
import os
import argparse
from datetime import datetime
from groq import Groq
import pdfkit
import smtplib
from email.message import EmailMessage
from urllib.parse import urlparse

# Configuration & Logging
VERBOSE = True

def log(msg):
    if VERBOSE:
        print(f"[*] {msg}")

# --- 1. Scanner Functions ---

async def fetch_text(session, url, timeout=60):
    try:
        async with session.get(url, timeout=timeout) as response:
            return await response.text()
    except Exception as e:
        return f"Error fetching {url}: {e}"

async def fetch_json(session, url, timeout=60):
    try:
        async with session.get(url, timeout=timeout) as response:
            return await response.json()
    except Exception as e:
        return {"error": str(e)}

async def scan_nmap(session, hostname):
    log(f"Starting Nmap scan for {hostname}...")
    url = f"https://api.hackertarget.com/nmap/?q={hostname}"
    return await fetch_text(session, url)

async def scan_nikto(session, hostname):
    log(f"Starting Nikto scan for {hostname}...")
    url = f"https://api.hackertarget.com/nikto/?q={hostname}"
    return await fetch_text(session, url)

async def scan_whois(session, hostname):
    log(f"Starting Whois lookup for {hostname}...")
    url = f"https://api.hackertarget.com/whois/?q={hostname}"
    return await fetch_text(session, url, timeout=30)

async def scan_dns(session, hostname):
    log(f"Starting DNS lookup for {hostname}...")
    url = f"https://api.hackertarget.com/dnslookup/?q={hostname}"
    return await fetch_text(session, url, timeout=30)

async def scan_geoip(session, hostname):
    log(f"Starting GeoIP lookup for {hostname}...")
    url = f"https://api.hackertarget.com/geoip/?q={hostname}"
    return await fetch_text(session, url, timeout=15)

async def check_ssl(session, hostname):
    log(f"Starting SSL check for {hostname}...")
    url = f"https://ssl-checker.io/api/v1/check/{hostname}"
    return await fetch_json(session, url, timeout=15)

async def check_http_headers(session, target_url):
    log(f"Starting HTTP Headers check for {target_url}...")
    headers_data = {"statusCode": "N/A", "headers": {}}
    try:
        async with session.get(target_url, timeout=15) as response:
            headers_data["statusCode"] = response.status
            # Convert headers to lowercase keys
            headers_data["headers"] = {k.lower(): v for k, v in response.headers.items()}
    except Exception as e:
        headers_data["error"] = str(e)
    return headers_data

async def check_safe_browsing(session, target_url, api_key):
    if not api_key:
        return {"error": "No Safe Browsing API key provided."}
    
    log(f"Starting Google Safe Browsing check for {target_url}...")
    url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "n8n-scanner", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": target_url}]
        }
    }
    try:
        async with session.post(url, json=payload, timeout=15) as response:
            return await response.json()
    except Exception as e:
        return {"error": str(e)}

# --- 2. Main Executive Flow ---

async def run_scans(target_url, hostname, safe_browsing_key):
    async with aiohttp.ClientSession() as session:
        # Run all 8 tasks concurrently
        tasks = [
            scan_nmap(session, hostname),
            scan_nikto(session, hostname),
            scan_whois(session, hostname),
            scan_dns(session, hostname),
            scan_geoip(session, hostname),
            check_http_headers(session, target_url),
            check_ssl(session, hostname),
            check_safe_browsing(session, target_url, safe_browsing_key)
        ]
        
        results = await asyncio.gather(*tasks)
        
        # Unpack results in the exact order they were awaited
        nmap_data, nikto_data, whois_data, dns_data, geoip_data, headers_data, ssl_data, gsb_data = results
        
        # Build summary matching n8n logic
        h = headers_data.get("headers", {})
        summary = {
            "nmap": nmap_data if "PORT" in nmap_data or "Nmap" in nmap_data else "Scan timeout or no open ports found",
            "nikto": nikto_data if "Nikto" in nikto_data or "OSVDB" in nikto_data else "No vulnerabilities detected or scan timeout",
            "whois": whois_data if "Registrar" in whois_data or "Domain Name" in whois_data else "Whois data unavailable",
            "dns": dns_data if "IN A" in dns_data or "IN MX" in dns_data else "DNS records unavailable",
            "headers": {
                "statusCode": headers_data.get("statusCode", "N/A"),
                "server": h.get("server", "Unknown"),
                "strictTransportSecurity": h.get("strict-transport-security", "MISSING ❌"),
                "xFrameOptions": h.get("x-frame-options", "MISSING ❌"),
                "xContentTypeOptions": h.get("x-content-type-options", "MISSING ❌"),
                "contentSecurityPolicy": h.get("content-security-policy", "MISSING ❌"),
                "referrerPolicy": h.get("referrer-policy", "MISSING ❌"),
                "permissionsPolicy": h.get("permissions-policy", "MISSING ❌")
            },
            "geoip": geoip_data if "Country" in geoip_data or "IP Address" in geoip_data else "Location unavailable",
            "ssl": {
                "host": ssl_data.get("host", hostname),
                "valid": ssl_data.get("valid", False),
                "validTill": ssl_data.get("valid_till", "Unknown"),
                "daysUntilExpiry": ssl_data.get("days_until_expiry", "Unknown"),
                "issuer": ssl_data.get("issuer", "Unknown"),
                "hsts": ssl_data.get("hsts", False)
            },
            "safeBrowsing": {
                "clean": not gsb_data.get("matches"),
                "threatCount": len(gsb_data.get("matches", [])),
                "threats": gsb_data.get("matches", [])
            }
        }
        return summary

# --- 3. AI Generation Module ---

def generate_html_report(summary, target_url, hostname, timestamp, groq_api_key):
    log("Generating AI HTML report with Groq...")
    client = Groq(api_key=groq_api_key)
    
    prompt = f"""You are a senior cybersecurity analyst. Generate a COMPLETE, BEAUTIFUL, PROFESSIONAL dark-themed HTML security audit report.

TARGET: {target_url}
HOSTNAME: {hostname}
SCAN DATE: {timestamp}

=== NMAP PORT SCAN RESULTS ===
{summary["nmap"]}

=== NIKTO WEB VULNERABILITY SCAN ===
{summary["nikto"]}

=== WHOIS DOMAIN INFORMATION ===
{summary["whois"]}

=== DNS RECORDS ===
{summary["dns"]}

=== SERVER GEOLOCATION ===
{summary["geoip"]}

=== SSL/TLS CERTIFICATE ===
{json.dumps(summary["ssl"], indent=2)}

=== HTTP SECURITY HEADERS ===
{json.dumps(summary["headers"], indent=2)}

=== GOOGLE SAFE BROWSING ===
{json.dumps(summary["safeBrowsing"], indent=2)}

STRICT HTML REQUIREMENTS:
1. Fully self-contained HTML with ALL CSS inline - no external resources
2. Dark professional theme: body bg #0d1117, cards #161b22, text #e6edf3, borders #30363d
3. Large header section with: target URL, scan date, overall RISK SCORE (0-100) with colored badge
4. Risk badge colors: Critical(80-100)=#ff4444, High(60-79)=#ff8800, Medium(40-59)=#ffcc00, Low(0-39)=#00cc66
5. Sections (each in a card with border-radius:12px):
   - 📊 Executive Summary (3-4 sentences, overall risk assessment)
   - 🔍 Open Ports & Services (table from Nmap: Port|State|Service|Risk)
   - 🕷️ Web Vulnerabilities (table from Nikto: Finding|Severity|Description|Recommendation)
   - 🌐 Domain Intelligence (Whois + DNS + GeoIP info)
   - 🔒 SSL/TLS Analysis (cert validity, expiry, issuer, HSTS)
   - 🛡️ HTTP Security Headers (table: Header|Status|Impact|Fix)
   - ☁️ Threat Intelligence (Safe Browsing status)
   - ⚠️ Vulnerability Findings Table (Finding|Severity|CVSS|Recommendation)
   - 🔧 Top 10 Remediation Steps (numbered, prioritized)
   - Footer with disclaimer
6. Severity badge style: inline-block, padding 3px 10px, border-radius 12px, font-weight bold
7. Tables: striped rows, hover effect, full width
8. Make it look like a $500 professional penetration testing report
9. Output ONLY raw HTML starting with <!DOCTYPE html> - absolutely nothing else"""

    # We use llama-3.3-70b-versatile, groq's fast and large context model
    completion = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        temperature=0.3,
        max_tokens=8192
    )
    
    html = completion.choices[0].message.content
    
    # Clean up markdown formatting if the model outputs it
    html = html.replace("```html", "").replace("```", "").strip()
    
    if not html.startswith("<!DOCTYPE html>"):
        log("Warning: HTML did not start with doctype. Outputting as is.")
        
    return html

# --- 4. PDF Generation ---

def convert_html_to_pdf(html_content, output_filename):
    log(f"Converting HTML to PDF using pdfkit: {output_filename}")
    options = {
        'page-size': 'A4',
        'margin-top': '15',
        'margin-bottom': '15',
        'margin-left': '10',
        'margin-right': '10',
        'encoding': "UTF-8",
        'no-outline': None
    }
    
    # pdfkit automatically uses wkhtmltopdf if installed in system path
    try:
        pdfkit.from_string(html_content, output_filename, options=options)
        log("PDF generated successfully.")
    except Exception as e:
        log(f"Error generating PDF: {e}")
        # Could attempt to save string to bytes directly, but pdfkit writes the file
        raise e

# --- 5. Email Notifications ---

def send_email_with_pdf(recipient, target_url, hostname, timestamp, pdf_filename, sender_email, sender_pass):
    log("Preparing email notification...")
    msg = EmailMessage()
    msg['Subject'] = f"🔒 Security Audit Report — {hostname} | {timestamp}"
    msg['From'] = sender_email
    msg['To'] = recipient

    # HTML Email body
    html_body = f"""
    <div style='font-family:Arial,sans-serif;max-width:600px;padding:32px;background:#0d1117;color:#e6edf3;border-radius:12px'>
        <h2 style='color:#58a6ff'>🔒 Security Audit Report Ready</h2>
        <p>Your automated security scan for <strong style='color:#fff'>{target_url}</strong> has completed.</p>
        <p>The full PDF report is attached and includes:</p>
        <ul>
            <li>🔍 Nmap Port & Service Scan</li>
            <li>🕷️ Nikto Web Vulnerability Scan</li>
            <li>🌐 Whois & DNS Intelligence</li>
            <li>🔒 SSL/TLS Certificate Analysis</li>
            <li>🛡️ HTTP Security Headers Audit</li>
            <li>☁️ Google Safe Browsing Status</li>
            <li>🔧 Top 10 Remediation Steps</li>
        </ul>
        <p style='color:#8b949e;font-size:12px'>Scan Date: {timestamp}</p>
        <hr style='border-color:#30363d'/>
        <p style='color:#8b949e;font-size:11px'>⚠️ This is an automated report. Complement with manual penetration testing for critical systems.</p>
    </div>
    """
    msg.set_content("Please enable HTML to view this email.")
    msg.add_alternative(html_body, subtype='html')

    # Attach PDF
    with open(pdf_filename, 'rb') as f:
        pdf_data = f.read()
    
    # We remove the .pdf extension from filename for the email attachment name
    base_name = os.path.basename(pdf_filename)
    msg.add_attachment(pdf_data, maintype='application', subtype='pdf', filename=base_name)

    log(f"Sending email to {recipient}...")
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(sender_email, sender_pass)
            server.send_message(msg)
        log("Email sent successfully!")
    except Exception as e:
        log(f"Error sending email: {e}")

# --- Main Script Entrypoint ---

async def main():
    parser = argparse.ArgumentParser(description="Automated Cybersecurity Vulnerability Report Generator")
    parser.add_argument("url", help="Target URL (e.g., https://example.com)")
    parser.add_argument("email", help="Recipient Email Address")
    args = parser.parse_args()

    target_url = args.url
    recipient_email = args.email

    # Extract hostname
    parsed_url = urlparse(target_url)
    hostname = parsed_url.hostname if parsed_url.hostname else target_url.split('/')[0]

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    fs_timestamp = timestamp.replace(":", "-").replace(" ", "_")

    log(f"Starting audit for {target_url} (Hostname: {hostname})")

    # Environment variables
    groq_api_key = os.environ.get("GROQ_API_KEY")
    gsb_api_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY")
    sender_email = os.environ.get("GMAIL_USER")
    sender_pass = os.environ.get("GMAIL_APP_PASSWORD")

    if not groq_api_key:
        print("Error: GROQ_API_KEY environment variable not set. It is required for report generation.")
        return

    # Run scans
    summary = await run_scans(target_url, hostname, gsb_api_key)
    log("All scans completed successfully.")

    # Generate HTML
    try:
        html_content = generate_html_report(summary, target_url, hostname, timestamp, groq_api_key)
    except Exception as e:
        print(f"Error generating HTML via Groq: {e}")
        return

    # Save HTML temporarily (for debugging or direct viewing)
    html_filename = f"report_{hostname}_{fs_timestamp}.html"
    with open(html_filename, 'w', encoding='utf-8') as f:
        f.write(html_content)
    log(f"Raw HTML saved to {html_filename}")

    # Generate PDF
    pdf_filename = f"Security_Report_{hostname}_{fs_timestamp}.pdf"
    try:
        convert_html_to_pdf(html_content, pdf_filename)
    except Exception as e:
        print(f"Failed to generate PDF. Make sure wkhtmltopdf is installed on your system.")
        print(f"wkhtmltopdf download link: https://wkhtmltopdf.org/downloads.html")
        return

    # Email Report
    if sender_email and sender_pass:
        send_email_with_pdf(recipient_email, target_url, hostname, timestamp, pdf_filename, sender_email, sender_pass)
    else:
        log("Skipping email delivery. GMAIL_USER or GMAIL_APP_PASSWORD not set.")

    log(f"\nAudit complete! Report saved locally as {pdf_filename}")

if __name__ == "__main__":
    if os.name == 'nt':
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    asyncio.run(main())
