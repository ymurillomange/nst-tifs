#!/usr/bin/env python3
"""Headless Chrome crawler and NST measurement client using Selenium and CDP.

Supports single-page crawls with HAR v1.2 export as well as multi-visit TLS
resumption probes (flushing Chrome's socket pools via JavaScript between
loads so subsequent requests open fresh TCP connections and resume via NST).
"""
import argparse
import base64
from datetime import datetime
import json
import os
import sys
import threading
import time
from zoneinfo import ZoneInfo

try:
    import psutil
except ImportError:
    psutil = None


def parse_args(argv=None):
    """Parse CLI arguments for the Selenium Chrome client.

    Args:
        argv: Optional list of CLI argument strings (defaults to sys.argv).

    Returns:
        Populated argparse.Namespace with client options.
    """
    ap = argparse.ArgumentParser(description="Visit a URL with headless Chrome via Selenium + CDP and export SSL keys / HAR")
    ap.add_argument("--url", required=True, help="target URL to visit")
    ap.add_argument("--http", choices=["h1", "h2", "h3"], default="h3",
                    help="HTTP version to force: h1 (disable h2 and QUIC), h2 (disable QUIC), or h3 (default: h3)")
    ap.add_argument("--tls", choices=["1.2", "1.3"], default=None,
                    help="Pin minimum and maximum TLS version to 1.2 or 1.3")
    ap.add_argument("--sslkeyfile", required=True, help="Output path for Chrome SSLKEYLOGFILE")
    ap.add_argument("--har", default=None,
                    help="Optional base path to export a HAR v1.2 file (appends _<status>.har)")
    ap.add_argument("--idle-threshold", type=int, default=5000,
                    help="Network inactivity threshold in ms before ending HAR capture (default: 5000)")
    ap.add_argument("--timeout", type=int, default=30,
                    help="Page load timeout per visit in seconds (default: 30)")
    ap.add_argument("--download", action="store_true",
                    help="Fetch and embed response bodies into HAR entries")
    ap.add_argument("--screenshot", default=None,
                    help="Optional path to save a PNG screenshot before closing")
    ap.add_argument("--timezone", default="UTC",
                    help="IANA timezone name used in HAR timestamps (default: UTC)")
    ap.add_argument("--visits", type=int, default=1,
                    help="Number of sequential visits inside the same Chrome instance (default: 1)")
    ap.add_argument("--flush-sockets", action="store_true",
                    help="Open chrome://net-internals/#sockets and flush pooled connections after each visit")
    ap.add_argument("--wait-between", type=float, default=1.5,
                    help="Wait time in seconds after a page load and after socket flushing (default: 1.5)")
    ap.add_argument("--sni", default=None,
                    help="Map hostname to 127.0.0.1 via --host-resolver-rules and bypass proxies")
    ap.add_argument("--spki-list", default=None,
                    help="Comma-separated SHA-256 SPKI base64 pins (enables TLS resumption on self-signed certs)")
    ap.add_argument("--chrome-binary", default=os.environ.get("CHROME") or None,
                    help="Path to the Chrome executable (default: $CHROME or system Chrome)")
    ap.add_argument("--chromedriver", default=os.environ.get("CHROMEDRIVER") or None,
                    help="Path to chromedriver (default: $CHROMEDRIVER, /usr/bin/chromedriver, or Selenium Manager)")
    return ap.parse_args(argv)


def format_timestamp(ts, tz):
    """Format a POSIX epoch timestamp in the requested timezone.

    Args:
        ts: Numeric timestamp in seconds since Unix epoch.
        tz: ZoneInfo instance used for formatting.

    Returns:
        ISO 8601 timestamp string.
    """
    return datetime.fromtimestamp(ts, tz=tz).isoformat()


def estimate_headers_size(headers, start_line):
    """Estimate HTTP header byte size including CRLF line terminators.

    Args:
        headers: Mapping of HTTP header names to values.
        start_line: Request or status line string without trailing CRLF.

    Returns:
        Approximate header block size in bytes.
    """
    # account for start line + CRLF, each "Name: Value\r\n", and the final empty CRLF line
    size = len(start_line) + 2
    for k, v in headers.items():
        size += len(k) + len(str(v)) + 4
    return size + 2


def normalize_http_version(protocol):
    """Convert CDP protocol tokens into standard HAR httpVersion strings.

    Args:
        protocol: Raw CDP protocol identifier (for example 'h2', 'http/1.1', or 'quic').

    Returns:
        Normalized HAR httpVersion string.
    """
    if not protocol:
        return "unknown"
    p = protocol.lower()
    if p == "h2":
        return "HTTP/2.0"
    if p == "http/1.1":
        return "HTTP/1.1"
    if p == "quic":
        return "HTTP/3"
    return protocol.upper()


def build_har_entries(requests_map, time_offset, page_id, tz=None):
    """Convert collected CDP network requests into a list of HAR v1.2 entries.

    Args:
        requests_map: Mapping from CDP requestId to request/response state dicts.
        time_offset: Offset in seconds converting monotonic CDP timestamps to Unix wall time.
        page_id: HAR pageref identifier string.
        tz: Optional ZoneInfo instance (defaults to UTC).

    Returns:
        List of HAR v1.2 entry dictionaries for completed requests.
    """
    tz = tz or ZoneInfo("UTC")
    entries = []
    for item in requests_map.values():
        if not item.get("finished"):
            continue
        req = item["request"]
        res = item.get("response", {})
        body_data = item.get("body", {"body": ""})
        start_time = item["start_time"] + time_offset
        response_time = item.get("response_time", item["start_time"]) + time_offset
        total_time = (response_time - start_time) * 1000.0

        req_headers = req.get("headers", {})
        res_headers = res.get("headers", {})
        mime = res.get("mimeType", "").lower()

        req_line = f"{req['method']} {req['url']} HTTP/1.1"
        res_line = f"HTTP/1.1 {res.get('status', 0)} {res.get('statusText', '')}"
        protocol = normalize_http_version(res.get("protocol", "HTTP/1.1"))

        # Compute decoded payload byte size when body capture was enabled.
        try:
            if body_data.get("base64Encoded") or "image" in mime or "font" in mime or "application/octet-stream" in mime:
                real_size = len(base64.b64decode(body_data.get("body", "")))
            else:
                real_size = len(body_data.get("body", "").encode("utf-8"))
        except Exception:
            real_size = 0

        # fall back to Content-Length header if body decoding failed or was skipped
        content_len_hdr = res_headers.get("Content-Length") or res_headers.get("content-length")
        if real_size == 0 and content_len_hdr is not None:
            try:
                real_size = int(content_len_hdr)
            except (ValueError, TypeError):
                real_size = 0

        raw_timing = res.get("timing", {})
        dns = connect = send = wait = receive = -1.0
        if raw_timing:
            dns = max(0.0, raw_timing.get("dnsEnd", 0) - raw_timing.get("dnsStart", 0))
            connect = max(0.0, raw_timing.get("connectEnd", 0) - raw_timing.get("connectStart", 0))
            send = max(0.0, raw_timing.get("sendEnd", 0) - raw_timing.get("sendStart", 0))
            wait = max(0.0, raw_timing.get("receiveHeadersEnd", 0) - raw_timing.get("sendEnd", 0))
            receive = max(0.0, total_time - (dns + connect + send + wait))

        entries.append({
            "startedDateTime": format_timestamp(start_time, tz),
            "time": total_time,
            # CDP and Selenium do not expose local client IP/port directly
            "request": {
                "method": req["method"],
                "url": req["url"],
                "httpVersion": protocol,
                "headers": [{"name": k, "value": v} for k, v in req_headers.items()],
                "queryString": [],
                "cookies": [],
                "headersSize": estimate_headers_size(req_headers, req_line),
                "bodySize": len(req.get("postData", "").encode("utf-8")) if "postData" in req else 0,
            },
            "response": {
                "status": res.get("status", 0),
                "statusText": res.get("statusText", ""),
                "httpVersion": protocol,
                "headers": [{"name": k, "value": v} for k, v in res_headers.items()],
                "cookies": [],
                "content": {
                    "size": real_size,
                    "mimeType": mime,
                    "text": body_data.get("body", ""),
                    "encoding": "base64" if body_data.get("base64Encoded") else "utf8",
                },
                "redirectURL": res_headers.get("Location", ""),
                "headersSize": estimate_headers_size(res_headers, res_line),
                "bodySize": item.get("encoded_data_length", 0),
                "contentLength": content_len_hdr,
                "serverIPAddress": res.get("remoteIPAddress", ""),
                "connection": str(res.get("remotePort", "")),
            },
            "cache": {},
            "timings": {
                "dns": dns,
                "connect": connect,
                "send": send,
                "wait": wait,
                "receive": receive,
            },
            "pageref": page_id,
        })
    return entries


def kill_process_tree(proc):
    """Terminate a subprocess and any lingering Chrome child processes cleanly.

    Args:
        proc: Popen-like process handle or integer PID.
    """
    if proc is None:
        return
    if psutil is None:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        return

    try:
        parent = psutil.Process(proc.pid if hasattr(proc, "pid") else proc)
    except Exception:
        return
    children = parent.children(recursive=True)
    for child in children:
        try:
            child.terminate()
        except Exception:
            pass
    _, alive = psutil.wait_procs(children, timeout=2)
    for child in alive:
        try:
            child.kill()
        except Exception:
            pass
    try:
        parent.terminate()
    except Exception:
        pass
    try:
        parent.wait(timeout=2)
    except Exception:
        try:
            parent.kill()
        except Exception:
            pass


def cleanup_driver(driver, service):
    """Shut down Selenium WebDriver with a short timeout and kill hung processes if needed.

    Args:
        driver: Selenium WebDriver instance, or None.
        service: ChromeDriver Service instance, or None.
    """
    if driver is not None:
        # keep quit() HTTP timeout short so hung sessions don't stall shutdown
        try:
            if hasattr(driver, "command_executor"):
                driver.command_executor._client_config.timeout = 2
        except Exception:
            pass

        def _try_quit():
            """Invoke driver.quit() inside a worker thread so cleanup cannot block forever."""
            try:
                driver.quit()
            except Exception:
                pass

        t = threading.Thread(target=_try_quit, daemon=True)
        t.start()
        t.join(timeout=3)
        if t.is_alive() and service is not None and getattr(service, "process", None):
            kill_process_tree(service.process)

    if service is not None:
        try:
            service.stop()
        except Exception:
            pass


def build_chrome_options(args):
    """Assemble headless Chrome flags for crawling and controlled TLS lab runs.

    Args:
        args: Parsed CLI namespace from parse_args().

    Returns:
        Configured selenium.webdriver.chrome.options.Options instance.
    """
    from selenium.webdriver.chrome.options import Options

    opts = Options()
    if args.chrome_binary:
        opts.binary_location = args.chrome_binary
    if args.har:
        opts.set_capability("goog:loggingPrefs", {"performance": "ALL"})

    # Headless flags plus noise-reduction switches to avoid unrelated background Chrome sockets
    opts.add_argument("--disable-application-cache")
    opts.add_argument("--purge_hint_cache_store")
    opts.add_argument("--headless=new")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--disable-default-apps")
    opts.add_argument("--disable-extensions")
    opts.add_argument("--disable-background-timer-throttling")
    opts.add_argument("--disable-backgrounding-occluded-windows")
    opts.add_argument("--disable-background-networking")
    opts.add_argument("--disable-client-side-phishing-detection")
    opts.add_argument("--disable-hang-monitor")
    opts.add_argument("--disable-popup-blocking")
    opts.add_argument("--disable-prompt-on-repost")
    opts.add_argument("--metrics-recording-only")
    opts.add_argument("--no-first-run")
    opts.add_argument("--no-default-browser-check")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--remote-debugging-pipe")
    # Disable Crashpad so orphaned crash reporter threads don't hang exit.
    opts.add_argument("--disable-crash-reporter")
    opts.add_argument("--enable-crash-reporter=false")
    opts.add_argument("--disable-features=Crashpad")
    opts.add_argument("--window-size=1920,1080")
    opts.add_argument(
        "user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
    )

    if args.spki_list:
        # Pinning SPKI hashes lets Chrome accept self-signed lab certs AND keep TLS session tickets
        opts.add_argument(f"--ignore-certificate-errors-spki-list={args.spki_list}")
    else:
        opts.add_argument("--ignore-certificate-errors")

    if args.sni:
        opts.add_argument("--no-proxy-server")
        opts.add_argument(f"--host-resolver-rules=MAP {args.sni} 127.0.0.1")

    if args.http == "h1":
        opts.add_argument("--disable-http2")
        opts.add_argument("--disable-quic")
    elif args.http == "h2":
        opts.add_argument("--disable-quic")

    if args.tls == "1.2":
        opts.add_argument("--ssl-version-min=tls1.2")
        opts.add_argument("--ssl-version-max=tls1.2")
    elif args.tls == "1.3":
        opts.add_argument("--ssl-version-min=tls1.3")
        opts.add_argument("--ssl-version-max=tls1.3")
    return opts


def flush_socket_pools(driver, wait_after):
    """Close idle/pooled Chrome sockets via JavaScript so the next load opens a new TCP/TLS connection.

    Args:
        driver: Active Selenium WebDriver instance.
        wait_after: Delay in seconds after clicking the flush button.
    """
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait

    # Visit Chrome's internal socket diagnostics page and click the flush button via JS
    driver.get("chrome://net-internals/#sockets")
    try:
        btn = WebDriverWait(driver, 3).until(
            EC.presence_of_element_located((By.ID, "sockets-view-flush-button"))
        )
        driver.execute_script("arguments[0].click();", btn)
    except Exception as e:
        print(f"flush: {e}", file=sys.stderr)
    time.sleep(wait_after)


def visit_har(driver, url, timeout, idle_threshold_ms, download, page_id, tz):
    """Load url via CDP and collect a full HAR v1.2 dictionary.

    Args:
        driver: Active Selenium WebDriver instance with performance logging enabled.
        url: Target URL to navigate to.
        timeout: Maximum capture time in seconds.
        idle_threshold_ms: Network inactivity timeout in milliseconds.
        download: Whether to fetch decoded/base64 response bodies via CDP.
        page_id: HAR page identifier string.
        tz: ZoneInfo timezone object for HAR timestamps.

    Returns:
        Tuple (status_label, har_dict).
    """
    driver.execute_cdp_cmd("Network.enable", {})
    driver.execute_cdp_cmd("Page.enable", {})
    driver.execute_cdp_cmd("Network.setCacheDisabled", {"cacheDisabled": True})
    driver.execute_cdp_cmd("Network.clearBrowserCache", {})
    driver.execute_cdp_cmd("Network.clearBrowserCookies", {})
    driver.get_log("performance")

    requests_map = {}
    dom_content_ts = None
    load_event_ts = None
    time_offset = None
    page_start = time.time()
    last_activity_ts = page_start
    page_loaded = False
    had_errors = False
    nav_failed = False

    print(f"Requesting {url}...")
    try:
        driver.execute_cdp_cmd("Page.navigate", {"url": url})
    except Exception as e:
        print(f"ERROR: Page.navigate - {e}", file=sys.stderr)
        had_errors = True
        nav_failed = True
        try:
            driver.execute_cdp_cmd("Page.stopLoading", {})
        except Exception as stop_err:
            print(f"ERROR: Page.stopLoading - {stop_err}", file=sys.stderr)

    if not nav_failed:
        start_poll = time.time()
        while time.time() - start_poll < timeout:
            new_logs = driver.get_log("performance")
            if new_logs:
                last_activity_ts = time.time()
            for entry in new_logs:
                try:
                    msg = json.loads(entry["message"])["message"]
                    method = msg.get("method")
                    params = msg.get("params", {})

                    if method == "Page.domContentEventFired":
                        dom_content_ts = params.get("timestamp")
                    elif method == "Page.loadEventFired":
                        load_event_ts = params.get("timestamp")
                        page_loaded = True
                    elif method == "Network.requestWillBeSent":
                        if time_offset is None and "wallTime" in params:
                            time_offset = params["wallTime"] - params["timestamp"]
                        requests_map[params["requestId"]] = {
                            "start_time": params["timestamp"],
                            "request": params["request"],
                            "timing": {},
                            "response": {},
                            "finished": False,
                        }
                    elif method == "Network.responseReceived":
                        req_id = params["requestId"]
                        if req_id in requests_map:
                            requests_map[req_id]["response"] = params["response"]
                            requests_map[req_id]["response_time"] = params["timestamp"]
                    elif method == "Network.loadingFinished":
                        req_id = params["requestId"]
                        if req_id in requests_map:
                            requests_map[req_id]["finished"] = True
                            requests_map[req_id]["encoded_data_length"] = params.get("encodedDataLength", 0)
                            if download:
                                try:
                                    body = driver.execute_cdp_cmd("Network.getResponseBody", {"requestId": req_id})
                                    requests_map[req_id]["body"] = body
                                except Exception:
                                    requests_map[req_id]["body"] = {"base64Encoded": False, "body": ""}
                            else:
                                requests_map[req_id]["body"] = {"base64Encoded": False, "body": ""}
                except Exception as e:
                    print(f"ERROR processing CDP log entry - {e}", file=sys.stderr)
                    had_errors = True

            if (time.time() - last_activity_ts) * 1000.0 > idle_threshold_ms:
                print(f"No network activity for {idle_threshold_ms} ms; stopping HAR capture.")
                break
            time.sleep(0.1)

    if not requests_map:
        status = "unreachable"
    elif not page_loaded:
        status = "timeout_or_errors"
    elif had_errors:
        status = "errors"
    else:
        status = "loaded"

    offset = 0.0 if time_offset is None else time_offset
    on_content_load = int((dom_content_ts + offset - page_start) * 1000) if dom_content_ts else -1
    on_load = int((load_event_ts + offset - page_start) * 1000) if load_event_ts else -1
    har_entries = build_har_entries(requests_map, offset, page_id, tz=tz)

    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "selenium-cdp-har", "version": "1.1"},
            "pages": [{
                "startedDateTime": format_timestamp(page_start, tz),
                "id": page_id,
                "title": url,
                "pageTimings": {
                    "onContentLoad": on_content_load,
                    "onLoad": on_load,
                },
            }],
            "entries": har_entries,
        }
    }
    return status, har


def visit_simple(driver, url, timeout, wait_after):
    """Load url once with Selenium and pause briefly for TLS tickets or delayed frames.

    Args:
        driver: Active Selenium WebDriver instance.
        url: Target URL to load.
        timeout: Page load timeout in seconds.
        wait_after: Post-load dwell time in seconds.
    """
    driver.set_page_load_timeout(timeout)
    try:
        driver.get(url)
    except Exception:
        # Ignore navigation timeouts so partial/completed TLS exchanges remain captured.
        pass
    time.sleep(wait_after)


def main(argv=None):
    """Launch headless Chrome via Selenium, execute requested visits, and save outputs.

    Args:
        argv: Optional list of CLI argument strings (defaults to sys.argv).

    Returns:
        Exit status code (0 on completion).
    """
    args = parse_args(argv)
    sslkeyfile = os.path.abspath(args.sslkeyfile)
    os.makedirs(os.path.dirname(sslkeyfile) or ".", exist_ok=True)
    # Set SSLKEYLOGFILE before spawning chromedriver/Chrome so TLS keys are logged
    os.environ["SSLKEYLOGFILE"] = sslkeyfile

    from selenium import webdriver
    from selenium.webdriver.chrome.service import Service

    driver_path = args.chromedriver
    if driver_path is None and os.path.exists("/usr/bin/chromedriver"):
        driver_path = "/usr/bin/chromedriver"
    service = Service(executable_path=driver_path) if driver_path else Service()
    driver = None
    tz = ZoneInfo(args.timezone)

    try:
        chrome_options = build_chrome_options(args)
        driver = webdriver.Chrome(service=service, options=chrome_options)
        driver.command_executor._client_config.timeout = args.timeout + 10

        for idx in range(args.visits):
            if args.har:
                status, har = visit_har(
                    driver, args.url, args.timeout, args.idle_threshold,
                    args.download, page_id=f"page_{idx + 1}", tz=tz,
                )
                har_abs = os.path.abspath(args.har)
                os.makedirs(os.path.dirname(har_abs) or ".", exist_ok=True)
                stem, ext = os.path.splitext(har_abs)
                suffix = f"_v{idx + 1}" if args.visits > 1 else ""
                har_out = f"{stem}{suffix}_{status}{ext or '.har'}"
                with open(har_out, "w") as fh:
                    json.dump(har, fh, indent=2)
                print(f"Captured {len(har['log']['entries'])} requests -> {har_out}")
            else:
                visit_simple(driver, args.url, args.timeout, args.wait_between)

            if args.flush_sockets and idx + 1 < args.visits:
                # Clear pooled keep-alive sockets via JavaScript so the next visit triggers TLS resumption
                flush_socket_pools(driver, args.wait_between)

        if args.screenshot:
            shot_abs = os.path.abspath(args.screenshot)
            os.makedirs(os.path.dirname(shot_abs) or ".", exist_ok=True)
            driver.save_screenshot(shot_abs)
            print(f"Screenshot saved to {shot_abs}")
        print(f"SSL keys saved to {sslkeyfile}")
    finally:
        cleanup_driver(driver, service)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
