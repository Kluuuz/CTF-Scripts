#!/usr/bin/env python3

"""Scan URLs from a text file with the VirusTotal API."""

import argparse
import ipaddress
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


BASE = "https://www.virustotal.com/api/v3"
DEFAULT_INTERVAL = 16
DEFAULT_TIMEOUT = 30
MAX_WORKERS = 4


class VirusTotalClient:
    def __init__(self, api_key, interval, timeout):
        self.headers = {"x-apikey": api_key}
        self.interval = interval
        self.timeout = timeout
        self._lock = Lock()
        self._window_start = time.monotonic()
        self._request_count = 0
        self.session = requests.Session()

        retry = Retry(
            total=3,
            connect=3,
            read=3,
            status=3,
            backoff_factor=2,
            status_forcelist=(429, 500, 502, 503, 504),
            respect_retry_after_header=True,
        )
        adapter = HTTPAdapter(
            max_retries=retry,
            pool_connections=MAX_WORKERS,
            pool_maxsize=MAX_WORKERS,
        )
        self.session.mount("https://", adapter)

    def request(self, method, path, **kwargs):
        with self._lock:
            elapsed = time.monotonic() - self._window_start
            if elapsed >= 60:
                self._window_start = time.monotonic()
                self._request_count = 0
            elif self._request_count >= 4:
                time.sleep(60 - elapsed)
                self._window_start = time.monotonic()
                self._request_count = 0

            self._request_count += 1

            try:
                response = self.session.request(
                    method,
                    f"{BASE}{path}",
                    headers=self.headers,
                    timeout=self.timeout,
                    **kwargs,
                )
                response.raise_for_status()
                return response
            except requests.RequestException:
                raise

    def submit(self, url):
        response = self.request("POST", "/urls", data={"url": url})
        return response.json()["data"]["id"]

    def get_stats(self, analysis_id):
        while True:
            response = self.request("GET", f"/analyses/{analysis_id}")
            data = response.json()["data"]["attributes"]
            if data["status"] == "completed":
                return data["stats"]
            time.sleep(self.interval)


def valid_url(url):
    parsed = urlsplit(url)
    if parsed.scheme.lower() in ("http", "https"):
        return bool(parsed.hostname)
    if "://" not in url:
        try:
            ipaddress.ip_address(url)
            return True
        except ValueError:
            return False
    return False


def read_urls(path):
    with open(path, "r", encoding="utf-8") as source:
        urls = []
        seen = set()
        for line_number, line in enumerate(source, 1):
            url = line.strip()
            if not url or url.startswith("#"):
                continue
            if not valid_url(url):
                raise ValueError(f"line {line_number}: invalid http/https URL")
            if url not in seen:
                seen.add(url)
                urls.append(url)
    return urls


def get_result(client, url, analysis_id):
    stats = client.get_stats(analysis_id)
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    bad = malicious + suspicious
    label = "MALICIOUS" if malicious else "SUSPICIOUS" if suspicious else "CLEAN"
    return f"{label:<10} ({bad} flags)  {url}"


def parse_args():
    parser = argparse.ArgumentParser(
        description="Scan URLs in a text file using the VirusTotal API."
    )
    parser.add_argument("input_file", help="text file containing one URL per line")
    parser.add_argument(
        "--workers",
        type=int,
        default=MAX_WORKERS,
        help=f"parallel scan workers (default: {MAX_WORKERS})",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_INTERVAL,
        help=f"minimum seconds between API calls (default: {DEFAULT_INTERVAL})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"HTTP timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    return parser, parser.parse_args()


def main():
    parser, args = parse_args()
    api_key = os.getenv("VT_API_KEY")
    if not api_key:
        parser.error("set VT_API_KEY to your VirusTotal API key")
    if args.workers < 1 or args.workers > 10:
        parser.error("--workers must be between 1 and 10")
    if args.interval < 1:
        parser.error("--interval must be at least 1 second")
    if args.timeout < 1:
        parser.error("--timeout must be at least 1 second")

    try:
        urls = read_urls(args.input_file)
    except (OSError, ValueError) as error:
        parser.error(str(error))

    if not urls:
        print("No URLs to scan.")
        return

    client = VirusTotalClient(api_key, args.interval, args.timeout)
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        submit_futures = {
            executor.submit(client.submit, url): url
            for url in urls
        }
        analyses = {}
        for future in as_completed(submit_futures):
            url = submit_futures[future]
            try:
                analyses[url] = future.result()
            except (requests.RequestException, KeyError, ValueError) as error:
                print(f"ERROR      {url}  ({error})", file=sys.stderr)

        result_futures = {
            executor.submit(get_result, client, url, analysis_id): url
            for url, analysis_id in analyses.items()
        }
        for future in as_completed(result_futures):
            url = result_futures[future]
            try:
                print(future.result())
            except (requests.RequestException, KeyError, ValueError) as error:
                print(f"ERROR      {url}  ({error})", file=sys.stderr)


if __name__ == "__main__":
    main()
