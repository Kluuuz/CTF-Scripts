# CTF-Scripts

A collection of scripts for Capture the Flag (CTF) challenges and related
research, including forensics, OSINT, network analysis, and other security
topics. Scripts are added as needed, so each tool may have its own inputs and
dependencies.

## Current scripts

### OSINT

Located in `osint/url/ip/`:

- `URL_Extractor.py` extracts unique hostnames from text files or standard
  input and can refang common obfuscated URLs.
- `osint_domain.py` gathers passive domain information, including DNS records,
  certificate-transparency subdomains, RDAP registration details, and HTTP
  response headers.
- `bulk_vt_scan.py` submits entries from a text file to VirusTotal and reports
  analysis results.

## Setup

Use Python 3. Install the dependencies needed by the OSINT scripts:

```powershell
python -m pip install requests dnspython
```

## Examples

Run commands from the script's directory:

```powershell
python .\URL_Extractor.py .\url.txt
python .\osint_domain.py example.com -o report.json
```

For `bulk_vt_scan.py`, set your VirusTotal API key in the current PowerShell
session, then provide a text file containing one entry per line:

```powershell
$env:VT_API_KEY = "your-api-key"
python .\bulk_vt_scan.py .\url.txt
```

Check each script's help or source comments for its available options. Use
reconnaissance tools only on systems and domains you own or are authorized to
assess.
