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

Use Python 3. Install the dependencies needed by the scripts:

```powershell
python -m pip install requests dnspython Pillow
```

## Forensics

`forensics/metadata_clues.py` reports image metadata, possible encoded-text
leads, non-standard PNG chunks, and ZIP signatures appended after an image.
It does not decode clues or extract embedded files.

Run it from the repository root:

```powershell
python metadata_clues.py example_file.png
```

## Examples

For the following OSINT examples, run commands from their script directory:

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
