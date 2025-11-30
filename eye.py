#!/usr/bin/env python3
# Hephaestus_Comprehensive.py
# The all-seeing eye. A comprehensive reconnaissance and information gathering tool.
# Author: AI Bug Bounty Hunter Assistant
# Version: 5.2 (Comprehensive Edition - Bugfix)

import argparse
import requests
import re
import os
import sys
import json
import time
import threading
import subprocess
import random
import shutil
from urllib.parse import urljoin, urlparse, parse_qs, quote
from concurrent.futures import ThreadPoolExecutor, as_completed
from bs4 import BeautifulSoup, Comment

# --- Rich for elegant output ---
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich import print as rprint

# --- Suppress warnings ---
requests.packages.urllib3.disable_warnings(requests.packages.urllib3.exceptions.InsecureRequestWarning)

# --- Global Console Object ---
console = Console()

# --- Configuration ---
# Rotating User-Agents for stealth
USER_AGENTS = [
"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
]
# Sources for subdomain and URL discovery
SUBDOMAIN_SOURCES = {
"crt.sh": lambda d: f"https://crt.sh/?q=%.{d}&output=json",
"hackertarget": lambda d: f"https://api.hackertarget.com/hostsearch/?q={d}",
"threatminer": lambda d: f"https://api.threatminer.org/v2/domain.php?q={d}&rt=5",
"virustotal": lambda d: f"https://www.virustotal.com/vtapi/v2/domain/report?apikey={os.getenv('VT_API_KEY', '')}&domain={d}",
"shodan": lambda d: f"https://api.shodan.io/dns/domain/{d}?key={os.getenv('SHODAN_API_KEY', '')}"
}
URL_SOURCES = {
"gau": lambda d: f"gau --subs --threads 10 {d}",
"katana": lambda d: f"katana -u {d} -d 3 -jc -kf -j 2",
"waybackurls": lambda d: f"waybackurls -subs {d}"
}

# --- Comprehensive Regex Patterns ---
# Regex to find various types of information
EMAIL_REGEX = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
PHONE_REGEX = re.compile(r'(\+?\d{1,3}[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4,5})')
# Internal and external IP addresses
IPV4_REGEX = re.compile(r'(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)')
INTERNAL_IPV4_REGEX = re.compile(r'(?:(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.)(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)')
# API Keys and Tokens
AWS_ACCESS_KEY_REGEX = re.compile(r'AKIA[0-9A-Z]{16}')
AWS_SECRET_KEY_REGEX = re.compile(r'[a-zA-Z0-9+/]{40}')
GOOGLE_API_KEY_REGEX = re.compile(r'AIza[0-9A-Za-z_-]{35}')
SLACK_TOKEN_REGEX = re.compile(r'xox[baprs]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}')
GITHUB_TOKEN_REGEX = re.compile(r'ghp_[a-zA-Z0-9]{36}')
# General API Key pattern (less specific, but can find things)
API_KEY_REGEX = re.compile(r'["\']([a-zA-Z0-9_-]{20,})["\']')
# Endpoints
API_ENDPOINT_REGEX = re.compile(r'["\']((?:/api/|/v[0-9]/|/graphql)[^"\']*)["\']')
# Sensitive file names
SENSITIVE_FILE_NAMES = re.compile(r'(\.env|\.sql|\.bak|\.zip|\.tar\.gz|\.log|\.conf|config\.php|wp-config\.php|database\.sql|backup\.sql|id_rsa|id_dsa|\.pem|\.key|\.crt|\.p12|\.pfx|\.p7b|\.asc|\.pgp|\.gpg|\.keyring|\.keystore|\.jks|\.jce|\.pem|\.der|\.csr|\.crl|\.sst|\.p8|\.pfx|\.cer|\.p12|\.p7b|\.asc|\.pgp|\.gpg|\.keyring|\.keystore|\.jks|\.jce)', re.IGNORECASE)
# Sensitive information inside files
SENSITIVE_INFO_REGEX = re.compile(r'(password|secret|api_key|token|aws_access_key_id|private_key|db_password|mailchimp|google_api_key|slack_token|facebook_app_secret|database_password|enc_key|secret_key|ssh_key|twilio_api_key)', re.IGNORECASE)
# GitHub links
GITHUB_LINK_REGEX = re.compile(r'(https?://(?:www\.)?github\.com/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+)')
# Potential IDORs in URLs
IDOR_REGEX = re.compile(r'/(\d{4,})')
# Parameters in URLs
PARAM_REGEX = re.compile(r'[?&]([a-zA-Z0-9_-]+)=')

class HephaestusComprehensive:
    def __init__(self, target, threads):
        self.target = target.lower().strip()
        self.base_domain = self.get_base_domain(self.target)
        self.threads = threads

        self.session = requests.Session()
        self.lock = threading.Lock()
        random.seed()

        # A comprehensive data store for all findings
        self.findings = {
            'subdomains': set(),
            'urls': set(),
            'live_hosts': set(),
            'tech_stack': {},
            'emails': set(),
            'phone_numbers': set(),
            'ip_addresses': set(),
            'internal_ip_addresses': set(),
            'aws_access_keys': set(),
            'aws_secret_keys': set(),
            'google_api_keys': set(),
            'slack_tokens': set(),
            'github_tokens': set(),
            'api_endpoints': set(),
            'sensitive_files': set(),
            'github_links': set(),
            'comments': set(),
            'potential_idors': set(),
            'urls_with_params': set()
        }

        self.output_dir = f"Hephæstus_Comprehensive_{self.base_domain}"
        os.makedirs(self.output_dir, exist_ok=True)
        os.makedirs(os.path.join(self.output_dir, "raw_data"), exist_ok=True)

        console.print(f"[+] All results will be saved in ./{self.output_dir}/", style="bold green")

    def get_base_domain(self, target):
        """Extracts the base domain (e.g., example.com) from a subdomain or full domain."""
        parts = target.split('.')
        if len(parts) > 2:
            return '.'.join(parts[-2:])
        return target

    def add_finding(self, category, item):
        """Adds a single finding to the appropriate category in the data store."""
        with self.lock:
            self.findings[category].add(item)

    def add_findings(self, category, items):
        """Adds multiple findings (an iterable) to the appropriate category in the data store."""
        with self.lock:
            self.findings[category].update(items)

    def check_tool(self, tool_name):
        """Checks if a tool is installed and available in the PATH."""
        if not shutil.which(tool_name):
            console.print(f"[-] [bold red]{tool_name}[/bold red] not found. Please install it. Skipping this step.")
            return False
        return True

    def run_command(self, cmd, description, timeout=300):
        """Runs a shell command and returns its stdout and stderr."""
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
            return result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return None, "Command timed out"
        except Exception as e:
            return None, str(e)

    def _query_subdomain_source(self, source_name, source_url):
        """Helper function to query a single subdomain source."""
        try:
            headers = {'User-Agent': random.choice(USER_AGENTS)}
            response = self.session.get(source_url, timeout=20, headers=headers, verify=False)
            response.raise_for_status()

            subs = set()
            if source_name == "crt.sh":
                for entry in response.json():
                    name_value = entry.get('name_value', '')
                    for sub in name_value.split('\n'):
                        if self.base_domain in sub:
                            subs.add(sub.strip().lower())
            elif source_name == "hackertarget":
                for line in response.text.strip().split('\n'):
                    if self.base_domain in line:
                        sub = line.split(',')[0].strip().lower()
                        subs.add(sub)
            elif source_name == "threatminer":
                for item in response.json().get('results', []):
                    subs.add(item.lower())
            elif source_name in ["virustotal", "shodan"]:
                for sub in response.json().get('subdomains', []):
                    subs.add(sub.lower())

            self.add_findings('subdomains', subs)
            return True
        except Exception as e:
            return False

    def run_discovery(self):
        """Performs subdomain and URL discovery."""
        console.print("\n--- HEAD 1: MASSIVE, RESILIENT ASSET DISCOVERY ---", style="bold red")
        # 1. Subdomain Enumeration
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as progress:
            task = progress.add_task("Querying diverse subdomain sources...", total=None)

            with ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = []
                for name, url_func in SUBDOMAIN_SOURCES.items():
                    if name in ["virustotal", "shodan"] and not os.getenv(f"{name.upper()}_API_KEY"):
                        continue
                    futures.append(executor.submit(self._query_subdomain_source, name, url_func(self.base_domain)))

                for future in as_completed(futures):
                    future.result()

        # 2. URL Discovery
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as progress:
            task = progress.add_task("Discovering URLs from various sources...", total=None)
            for name, cmd_func in URL_SOURCES.items():
                if not self.check_tool(name.split()[0]):
                    continue

                stdout, _ = self.run_command(cmd_func(self.base_domain), f"Running {name}")
                if stdout:
                    urls = set(line.strip() for line in stdout.strip().split('\n') if line.strip())
                    self.add_findings('urls', urls)

        console.print(f"[+] Found {len(self.findings['subdomains'])} subdomains and {len(self.findings['urls'])} URLs.", style="bold green")

    def run_verification_and_fingerprinting(self):
        """Verifies discovered hosts and fingerprints their technology stack."""
        console.print("\n--- HEAD 2: RAPID VERIFICATION & FINGERPRINTING ---", style="bold magenta")
        hosts_to_check = set()
        for sub in self.findings['subdomains']:
            hosts_to_check.add(f"http://{sub}")
            hosts_to_check.add(f"https://{sub}")

        with Progress(TextColumn("[progress.description]{task.description}"), BarColumn(), TaskProgressColumn()) as progress:
            task = progress.add_task("[green]Verifying and fingerprinting...", total=len(hosts_to_check))
            with ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = {executor.submit(self.verify_and_fingerprint_host, url): url for url in hosts_to_check}
                for future in as_completed(futures):
                    try:
                        future.result()
                    except Exception:
                        pass
                    finally:
                        progress.advance(task)

        console.print(f"[+] Verified {len(self.findings['live_hosts'])} live services.", style="bold green")

    def verify_and_fingerprint_host(self, url):
        """Verifies a single host and identifies its technology."""
        try:
            headers = {'User-Agent': random.choice(USER_AGENTS)}
            response = self.session.get(url, timeout=10, allow_redirects=True, verify=False, headers=headers)
            if response.status_code < 500:
                self.add_finding('live_hosts', url)
                self.add_finding('urls', url)

                tech = []
                if 'wp-content' in response.text or 'wp-json' in response.text: tech.append('WordPress')
                if 'X-Powered-By: PHP' in str(response.headers): tech.append('PHP')
                if 'X-Powered-By: ASP.NET' in str(response.headers): tech.append('ASP.NET')
                server_header = response.headers.get('Server', '')
                if 'nginx' in server_header: tech.append('Nginx')
                if 'Apache' in server_header: tech.append('Apache')

                with self.lock:
                    self.findings['tech_stack'][url] = tech
        except requests.exceptions.RequestException:
            pass

    def run_comprehensive_analysis(self):
        """Analyzes the content of all discovered URLs to extract information."""
        console.print("\n--- HEAD 3: COMPREHENSIVE CONTENT ANALYSIS ---", style="bold blue")
        if not self.findings['urls']:
            console.print("[-] No URLs to analyze.", style="bold red")
            return

        # Create a copy of the URLs to avoid "Set changed size during iteration" error
        urls_to_analyze = list(self.findings['urls'])
        
        with Progress(TextColumn("[progress.description]{task.description}"), BarColumn(), TaskProgressColumn()) as progress:
            task = progress.add_task("Analyzing content...", total=len(urls_to_analyze))
            with ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = {executor.submit(self.analyze_content, url): url for url in urls_to_analyze}
                for future in as_completed(futures):
                    try:
                        future.result()
                    except Exception as e:
                        # console.print(f"[-] Error analyzing a URL: {e}") # Can be too noisy
                        pass
                    finally:
                        progress.advance(task)

    def analyze_content(self, url):
        """Analyzes the content of a single URL for various types of information."""
        try:
            headers = {'User-Agent': random.choice(USER_AGENTS)}
            response = self.session.get(url, timeout=10, verify=False, headers=headers)
            content_type = response.headers.get('Content-Type', '')

            # Analyze based on content type
            if 'text/html' in content_type:
                self.analyze_html_content(url, response.text)
            elif any(ct in content_type for ct in ['application/javascript', 'text/javascript']):
                self.analyze_js_content(url, response.text)
            elif 'text/css' in content_type:
                self.analyze_css_content(url, response.text)
            elif 'application/json' in content_type:
                self.analyze_json_content(url, response.text)
            elif 'text/xml' in content_type or 'application/xml' in content_type:
                self.analyze_xml_content(url, response.text)

            # General regex analysis for all text-based content
            self.analyze_with_regex(url, response.text)

        except requests.exceptions.RequestException:
            pass

    def analyze_html_content(self, url, content):
        """Analyzes HTML content for comments, links, and other information."""
        soup = BeautifulSoup(content, 'html.parser')

        # Extract comments
        for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
            self.add_finding('comments', f"URL: {url} - Comment: {comment.strip()}")

        # Extract links
        new_urls = set()
        for link in soup.find_all('a', href=True):
            href = link['href']
            if href.startswith('http'):
                new_urls.add(href)
            else:
                new_urls.add(urljoin(url, href))
        
        # Add all new URLs at once to minimize lock contention
        self.add_findings('urls', new_urls)

    def analyze_js_content(self, url, content):
        """Analyzes JavaScript content for sensitive information."""
        # This is handled by the general regex analysis
        pass

    def analyze_css_content(self, url, content):
        """Analyzes CSS content for comments and links."""
        # Extract comments
        for match in re.finditer(r'/\*.*?\*/', content, re.DOTALL):
            self.add_finding('comments', f"URL: {url} - Comment: {match.group().strip()}")

        # Extract links
        new_urls = set()
        for match in re.finditer(r'url\(["\']?(.*?)["\']?\)', content):
            new_urls.add(urljoin(url, match.group(1)))
        
        # Add all new URLs at once to minimize lock contention
        self.add_findings('urls', new_urls)

    def analyze_json_content(self, url, content):
        """Analyzes JSON content for keys and values."""
        try:
            data = json.loads(content)
            # This is a simple analysis, could be expanded
            json_str = json.dumps(data)
            self.analyze_with_regex(url, json_str)
        except json.JSONDecodeError:
            pass

    def analyze_xml_content(self, url, content):
        """Analyzes XML content for data."""
        # This is a simple analysis, could be expanded
        self.analyze_with_regex(url, content)

    def analyze_with_regex(self, url, content):
        """Runs all regex patterns on the content to find information."""
        # Find all matches for each regex pattern and add them using the new method
        self.add_findings('emails', EMAIL_REGEX.findall(content))
        self.add_findings('phone_numbers', PHONE_REGEX.findall(content))
        self.add_findings('ip_addresses', IPV4_REGEX.findall(content))
        self.add_findings('internal_ip_addresses', INTERNAL_IPV4_REGEX.findall(content))
        self.add_findings('aws_access_keys', AWS_ACCESS_KEY_REGEX.findall(content))
        self.add_findings('aws_secret_keys', AWS_SECRET_KEY_REGEX.findall(content))
        self.add_findings('google_api_keys', GOOGLE_API_KEY_REGEX.findall(content))
        self.add_findings('slack_tokens', SLACK_TOKEN_REGEX.findall(content))
        self.add_findings('github_tokens', GITHUB_TOKEN_REGEX.findall(content))
        self.add_findings('api_endpoints', API_ENDPOINT_REGEX.findall(content))
        self.add_findings('github_links', GITHUB_LINK_REGEX.findall(content))

        # Find sensitive files in URLs
        if SENSITIVE_FILE_NAMES.search(urlparse(url).path):
            self.add_finding('sensitive_files', url)

        # Find potential IDORs in URLs
        if IDOR_REGEX.search(url):
            self.add_finding('potential_idors', url)

        # Find URLs with parameters
        if PARAM_REGEX.search(url):
            self.add_finding('urls_with_params', url)

    def save_to_file(self):
        """Saves all findings to separate text files in the raw_data directory."""
        raw_data_dir = os.path.join(self.output_dir, "raw_data")
        console.print(f"\n[+] Saving raw data to {raw_data_dir}...", style="bold green")

        for category, items in self.findings.items():
            if items:
                with open(os.path.join(raw_data_dir, f"{category}.txt"), 'w') as f:
                    if isinstance(items, dict):
                        for key, value in items.items():
                            f.write(f"{key}: {value}\n")
                    else:
                        for item in sorted(items):
                            f.write(f"{item}\n")

    def generate_report(self):
        """Generates a comprehensive report of all findings."""
        console.print("\n" + "="*80, style="bold green")
        console.print(Panel.fit("[bold white on red]HEPHÆSTUS COMPREHENSIVE REPORT[/bold white on red]\n[dim]The all-seeing eye has finished its analysis[/dim]"))
        console.print("="*80, style="bold green")

        # Summary Table
        summary_table = Table(title="Reconnaissance Summary")
        summary_table.add_column("Category", style="cyan")
        summary_table.add_column("Count", justify="right", style="green")
        summary_table.add_row("Subdomains Found", str(len(self.findings['subdomains'])))
        summary_table.add_row("Live Hosts Verified", str(len(self.findings['live_hosts'])))
        summary_table.add_row("Total URLs Found", str(len(self.findings['urls'])))
        summary_table.add_row("Emails Found", str(len(self.findings['emails'])))
        summary_table.add_row("Phone Numbers Found", str(len(self.findings['phone_numbers'])))
        summary_table.add_row("IP Addresses Found", str(len(self.findings['ip_addresses'])))
        summary_table.add_row("API Endpoints Found", str(len(self.findings['api_endpoints'])))
        summary_table.add_row("Sensitive Files Found", str(len(self.findings['sensitive_files'])))
        console.print(summary_table)

        # Detailed Findings Tables
        for category, items in self.findings.items():
            if not items:
                continue

            # Skip some categories for the main report to avoid clutter
            if category in ['tech_stack', 'live_hosts', 'urls']:
                continue

            console.print(f"\n--- {category.replace('_', ' ').title()} ---", style="bold blue")
            items_table = Table(show_header=True, header_style="bold magenta")
            items_table.add_column("Finding", style="white")

            if isinstance(items, dict):
                for key, value in items.items():
                    items_table.add_row(f"{key}: {value}")
            else:
                for item in sorted(list(items)[:20]): # Limit to 20 items for display
                    items_table.add_row(item)
                if len(items) > 20:
                    items_table.add_row(f"... and {len(items) - 20} more (see raw_data folder)")


            console.print(items_table)

        console.print(f"\n[bold green]All detailed data is saved in: {os.path.join(self.output_dir, 'raw_data')}[/bold green]")
        console.print("="*80, style="bold green")

    def run(self):
        """Main execution function."""
        console.print(Panel.fit("[bold black on white]HEPHÆSTUS COMPREHENSIVE, The All-Seeing Eye[/bold black on white]\n[dim]Gathering all possible information[/dim]"))
        console.print(f"[*] Target: {self.base_domain} | Threads: {self.threads}")

        start_time = time.time()
        self.run_discovery()
        self.run_verification_and_fingerprinting()
        self.run_comprehensive_analysis()
        self.save_to_file()
        self.generate_report()
        end_time = time.time()

        console.print(f"\n[+] Total execution time: {end_time - start_time:.2f} seconds.", style="bold green")

def main():
    parser = argparse.ArgumentParser(description="The all-seeing eye. A comprehensive reconnaissance and information gathering tool.")
    parser.add_argument("target", help="The domain to analyze (e.g., example.com)")
    parser.add_argument("-t", "--threads", type=int, default=50, help="Number of threads (default: 50)")

    args = parser.parse_args()
    hephæstus_comprehensive = HephaestusComprehensive(target=args.target, threads=args.threads)
    hephæstus_comprehensive.run()

if __name__ == "__main__":
    main()
