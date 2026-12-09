import os
import re
import json
import time
import socket
import asyncio
import base64
import urllib.parse
import subprocess
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

# ۱. یوزرنیم کانال‌های تلگرامی عمومی (بدون @) که کانفیگ می‌گذارند
TELEGRAM_CHANNELS = [
    "Raydikalx",
    "Outline_Vpn",
    "v2rayng_org",
    "PrivateVPNs",
    "ConfigsHUB",
]

# ۲. لینک‌های ساب مستقیم
SOURCE_URLS = [
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_base64_Sub.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
    "https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs.txt",
]

OUTPUT_FILE = "sub"

TEST_TARGETS = [
    ("Telegram", "https://api.telegram.org"),
    ("YouTube", "https://www.youtube.com/generate_204"),
    ("Instagram", "https://www.instagram.com"),
]

REQUIRE_ALL_TARGETS = True

# فیلتر اختصاصی ایران: فقط کانفیگ‌های دارای Reality یا TLS نگه داشته شوند
IRAN_OPTIMIZED_ONLY = True

CUSTOM_NAME = "DANI VPN"
INCLUDE_PING_IN_NAME = True

MAX_HEALTHY_CONFIGS = 20   # ذخیره ۲۰ کانفیگ برتر با کمترین پینگ واقعی
MAX_TCP_CANDIDATES = 120   # بررسی ۱۲۰ کانفیگ سریع از نظر TCP برای گلچین کردن ۲۰ تای اول
TCP_TIMEOUT = 1.5
HTTP_TIMEOUT = 5
MAX_WORKERS = 40

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
}

CONFIG_PATTERN = re.compile(r'(?:vless|vmess|trojan|ss)://[^\s<>"\'`]+')

def get_base_fingerprint(uri):
    uri = uri.strip()
    if uri.startswith("vmess://"):
        try:
            raw = uri.replace("vmess://", "")
            data = json.loads(base64.b64decode(raw + "==").decode("utf-8"))
            data.pop("ps", None)
            return f"vmess://{data.get('add')}:{data.get('port')}:{data.get('id')}:{data.get('net')}:{data.get('path', '')}"
        except Exception:
            return uri
    return uri.split("#")[0].strip()

def is_iran_friendly(uri):
    """فیلتر کردن کانفیگ‌های مقاوم در برابر فیلترینگ ایران (Reality و TLS)"""
    if not IRAN_OPTIMIZED_ONLY:
        return True
    if uri.startswith("vless://"):
        return "security=reality" in uri or "security=tls" in uri
    if uri.startswith("trojan://"):
        return True
    if uri.startswith("vmess://"):
        try:
            raw = uri.replace("vmess://", "").split("#")[0]
            data = json.loads(base64.b64decode(raw + "==").decode("utf-8"))
            return data.get("tls") == "tls"
        except Exception:
            return False
    return False

def scrape_telegram_channels(channels):
    found = []
    for ch in channels:
        ch = ch.strip().lstrip("@")
        if not ch:
            continue
        url = f"https://t.me/s/{ch}"
        try:
            resp = requests.get(url, headers=HEADERS, timeout=12)
            if resp.status_code == 200:
                text = resp.text.replace("\u0026amp;", "&").replace("&amp;", "&")
                matches = CONFIG_PATTERN.findall(text)
                print(f"[Telegram @{ch}] Found {len(matches)} configs")
                found.extend(matches)
        except Exception as e:
            print(f"[Telegram Error @{ch}] {e}")
    return found

def fetch_sub_urls(urls):
    found = []
    for url in urls:
        url = url.strip()
        if not url:
            continue
        try:
            resp = requests.get(url, headers=HEADERS, timeout=15)
            resp.raise_for_status()
            content = resp.text.strip()
            try:
                decoded = base64.b64decode(content + "==").decode("utf-8", errors="ignore")
                if "://" in decoded:
                    content = decoded
            except Exception:
                pass
            lines = [
                line.strip() for line in content.splitlines()
                if line.strip() and not line.strip().startswith("#")
                and line.strip().startswith(("vless://", "vmess://", "trojan://", "ss://"))
            ]
            print(f"[Sub URL] Fetched {len(lines)} configs from {url[:45]}...")
            found.extend(lines)
        except Exception as e:
            print(f"[Sub Error] {url[:45]}... ({e})")
    return found

def extract_host_port(uri):
    try:
        if uri.startswith("vmess://"):
            raw = uri.replace("vmess://", "").split("#")[0]
            data = json.loads(base64.b64decode(raw + "==").decode("utf-8"))
            return data["add"], int(data["port"])
        elif uri.startswith(("vless://", "trojan://")):
            parsed = urllib.parse.urlparse(uri)
            return parsed.hostname, parsed.port or 443
        elif uri.startswith("ss://"):
            raw = uri.replace("ss://", "").split("#")[0]
            if "@" in raw:
                host_part = raw.split("@", 1)[1]
            else:
                decoded = base64.b64decode(raw + "==").decode("utf-8")
                host_part = decoded.rsplit("@", 1)[1]
            host, port = host_part.rsplit(":", 1)
            return host, int(port)
    except Exception:
        pass
    return None, None

async def check_tcp_single(sem, uri):
    host, port = extract_host_port(uri)
    if not host or not port:
        return None
    async with sem:
        start = time.time()
        try:
            conn = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn, timeout=TCP_TIMEOUT)
            latency = time.time() - start
            writer.close()
            await writer.wait_closed()
            return (latency, uri)
        except Exception:
            return None

async def filter_tcp_fast(uris):
    sem = asyncio.Semaphore(300)
    tasks = [check_tcp_single(sem, uri) for uri in uris]
    results = await asyncio.gather(*tasks)
    alive = [r for r in results if r is not None]
    alive.sort(key=lambda x: x[0])
    return [uri for _, uri in alive[:MAX_TCP_CANDIDATES]]

def rename_config(uri, new_name):
    uri = uri.strip()
    if uri.startswith("vmess://"):
        try:
            raw = uri.replace("vmess://", "")
            data = json.loads(base64.b64decode(raw + "==").decode("utf-8"))
            data["ps"] = new_name
            encoded = base64.b64encode(json.dumps(data, ensure_ascii=False).encode("utf-8")).decode("utf-8")
            return f"vmess://{encoded}"
        except Exception:
            return uri
    else:
        base_uri = uri.split("#")[0].strip()
        encoded_name = urllib.parse.quote(new_name, safe="")
        return f"{base_uri}#{encoded_name}"

def parse_vless(uri):
    parsed = urllib.parse.urlparse(uri)
    if not parsed.hostname or not parsed.username:
        return None
    params = dict(urllib.parse.parse_qsl(parsed.query))
    return {
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": parsed.hostname,
                "port": parsed.port or 443,
                "users": [{
                    "id": parsed.username,
                    "encryption": params.get("encryption", "none"),
                    "flow": params.get("flow", "")
                }]
            }]
        },
        "streamSettings": build_stream_settings(params, parsed.hostname)
    }

def parse_vmess(uri):
    raw = uri.replace("vmess://", "").split("#")[0]
    data = json.loads(base64.b64decode(raw + "==").decode("utf-8"))
    params = {
        "type": data.get("net", "tcp"),
        "security": data.get("tls", ""),
        "sni": data.get("sni", data.get("host", "")),
        "host": data.get("host", ""),
        "path": data.get("path", "/"),
        "alpn": data.get("alpn", ""),
        "fp": data.get("fp", "")
    }
    return {
        "protocol": "vmess",
        "settings": {
            "vnext": [{
                "address": data["add"],
                "port": int(data["port"]),
                "users": [{
                    "id": data["id"],
                    "alterId": int(data.get("aid", 0)),
                    "security": data.get("scy", "auto")
                }]
            }]
        },
        "streamSettings": build_stream_settings(params, data["add"])
    }

def parse_trojan(uri):
    parsed = urllib.parse.urlparse(uri)
    if not parsed.hostname or not parsed.username:
        return None
    params = dict(urllib.parse.parse_qsl(parsed.query))
    params.setdefault("security", "tls")
    return {
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": parsed.hostname,
                "port": parsed.port or 443,
                "password": parsed.username
            }]
        },
        "streamSettings": build_stream_settings(params, parsed.hostname)
    }

def parse_ss(uri):
    raw = uri.replace("ss://", "").split("#")[0]
    if "@" in raw:
        cred_part, host_part = raw.split("@", 1)
        try:
            decoded_cred = base64.b64decode(cred_part + "==").decode("utf-8")
            method, password = decoded_cred.split(":", 1)
        except Exception:
            method, password = urllib.parse.unquote(cred_part).split(":", 1)
        host, port = host_part.rsplit(":", 1)
    else:
        decoded = base64.b64decode(raw + "==").decode("utf-8")
        cred_part, host_part = decoded.rsplit("@", 1)
        method, password = cred_part.split(":", 1)
        host, port = host_part.rsplit(":", 1)

    return {
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{
                "address": host,
                "port": int(port),
                "method": method,
                "password": password
            }]
        }
    }

def build_stream_settings(params, default_host):
    net = params.get("type", "tcp")
    security = params.get("security", "none")
    stream = {"network": net, "security": security}

    if security == "tls":
        stream["tlsSettings"] = {
            "serverName": params.get("sni") or params.get("host") or default_host,
            "allowInsecure": True,
            "fingerprint": params.get("fp", "chrome")
        }
        if params.get("alpn"):
            stream["tlsSettings"]["alpn"] = params["alpn"].split(",")

    elif security == "reality":
        stream["realitySettings"] = {
            "serverName": params.get("sni", ""),
            "fingerprint": params.get("fp", "chrome"),
            "publicKey": params.get("pbk", ""),
            "shortId": params.get("sid", ""),
            "spiderX": params.get("spx", "/")
        }

    if net == "ws":
        stream["wsSettings"] = {
            "path": params.get("path", "/"),
            "headers": {"Host": params.get("host") or params.get("sni") or default_host}
        }
    elif net == "grpc":
        stream["grpcSettings"] = {
            "serviceName": params.get("serviceName", "")
        }
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {
            "path": params.get("path", "/"),
            "host": params.get("host") or default_host
        }
    return stream

def uri_to_outbound(uri):
    if uri.startswith("vless://"):
        return parse_vless(uri)
    elif uri.startswith("vmess://"):
        return parse_vmess(uri)
    elif uri.startswith("trojan://"):
        return parse_trojan(uri)
    elif uri.startswith("ss://"):
        return parse_ss(uri)
    return None

def test_port_real(port, uri):
    session = requests.Session()
    session.trust_env = False
    session.headers.update(HEADERS)
    proxies = {
        "http": f"http://127.0.0.1:{port}",
        "https": f"http://127.0.0.1:{port}"
    }

    delays = []
    for _, url in TEST_TARGETS:
        try:
            start_time = time.time()
            resp = session.get(url, proxies=proxies, timeout=HTTP_TIMEOUT, allow_redirects=True)
            elapsed = int((time.time() - start_time) * 1000)

            if resp.status_code in (200, 204, 302) and elapsed < (HTTP_TIMEOUT * 1000):
                delays.append(elapsed)
            elif REQUIRE_ALL_TARGETS:
                return None
        except Exception:
            if REQUIRE_ALL_TARGETS:
                return None

    if not delays:
        return None

    avg_delay = int(sum(delays) / len(delays))
    return (avg_delay, uri)

def run_single_xray_batch(candidates):
    inbounds = []
    outbounds = [{"protocol": "blackhole", "tag": "block"}]
    rules = []
    port_map = {}

    base_port = 30000
    valid_idx = 0

    for uri in candidates:
        try:
            ob = uri_to_outbound(uri)
            if not ob:
                continue
            in_tag = f"in_{valid_idx}"
            out_tag = f"out_{valid_idx}"
            port = base_port + valid_idx

            ob["tag"] = out_tag
            inbounds.append({
                "tag": in_tag,
                "port": port,
                "listen": "127.0.0.1",
                "protocol": "http"
            })
            outbounds.append(ob)
            rules.append({
                "type": "field",
                "inboundTag": [in_tag],
                "outboundTag": out_tag
            })
            port_map[port] = uri
            valid_idx += 1
        except Exception:
            continue

    if not port_map:
        return []

    cfg_path = "/tmp/xray_master.json"
    master_config = {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules
        }
    }

    with open(cfg_path, "w") as f:
        json.dump(master_config, f)

    proc = subprocess.Popen(
        ["./xray", "run", "-c", cfg_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    first_port = base_port
    for _ in range(40):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", first_port)) == 0:
                break
        time.sleep(0.1)

    working = []
    try:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = {
                executor.submit(test_port_real, port, uri): port
                for port, uri in port_map.items()
            }
            for future in as_completed(futures):
                res = future.result()
                if res:
                    working.append(res)
                    print(f"[OK] {res[0]}ms (Total healthy: {len(working)})")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        if os.path.exists(cfg_path):
            os.remove(cfg_path)

    return working

def main():
    t0 = time.time()
    print("1. Fetching configs from Telegram channels & Sub URLs...")
    raw_configs = scrape_telegram_channels(TELEGRAM_CHANNELS) + fetch_sub_urls(SOURCE_URLS)

    seen_fp = set()
    unique_configs = []
    for uri in raw_configs:
        if not is_iran_friendly(uri):
            continue
        fp = get_base_fingerprint(uri)
        if fp not in seen_fp:
            seen_fp.add(fp)
            unique_configs.append(uri)

    print(f"Total unique Iran-friendly configs: {len(unique_configs)}")

    print("2. Running ultra-fast TCP pre-filter...")
    tcp_candidates = asyncio.run(filter_tcp_fast(unique_configs))
    print(f"TCP alive candidates selected: {len(tcp_candidates)} (in {time.time() - t0:.1f}s)")

    print("3. Testing real Telegram/YouTube/Instagram access via single Xray core...")
    working = run_single_xray_batch(tcp_candidates)

    # مرتب‌سازی از کمترین پینگ به بیشترین و انتخاب ۲۰ کانفیگ برتر
    working.sort(key=lambda x: x[0])
    top_working = working[:MAX_HEALTHY_CONFIGS]

    renamed_uris = []
    for idx, (delay, uri) in enumerate(top_working, start=1):
        if INCLUDE_PING_IN_NAME:
            final_name = f"{CUSTOM_NAME} #{idx} | {delay}ms"
        else:
            final_name = f"{CUSTOM_NAME} #{idx}"
        renamed_uris.append(rename_config(uri, final_name))

    print(f"Done in {time.time() - t0:.1f}s! Top {len(renamed_uris)} healthy configs saved.")
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        if renamed_uris:
            f.write("\n".join(renamed_uris) + "\n")
        else:
            f.write("")

if __name__ == "__main__":
    main()
