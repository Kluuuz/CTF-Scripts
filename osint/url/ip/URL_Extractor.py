# Puropose: Used for extracting URLs from text files or stdin. 
# It will refang obfuscated URLs and strip the www prefix if requested.

# How to use:
#   python URL_Extractor.py urls.txt > domains.txt
#   cat urls.txt | python URL_Extractor.py
#   python URL_Extractor.py urls.txt --no-www    # drops the www. prefix

import re, sys
from urllib.parse import urlparse

def refang(s):
    s = re.sub(r'[\(\[\{]\s*\.\s*[\)\]\}]', '.', s)   # (.) [.] {.} -> .
    s = re.sub(r'[\(\[\{]\s*:\s*[\)\]\}]', ':', s)    # (:) [:] {:} -> :
    return re.sub(r'hxxp', 'http', s, flags=re.I)     # hxxp -> http

url_re = re.compile(r'(?:https?://|www\.)[^\s\[\]\(\)]+', re.I)
strip_www = '--no-www' in sys.argv
files = [a for a in sys.argv[1:] if not a.startswith('--')]

text = open(files[0]).read() if files else sys.stdin.read()
seen = set()
for u in url_re.findall(refang(text)):
    if not u.lower().startswith('http'):
        u = 'http://' + u
    host = urlparse(u).hostname
    if not host:
        continue
    if strip_www and host.startswith('www.'):
        host = host[4:]
    if host not in seen:
        seen.add(host)
        print(host)