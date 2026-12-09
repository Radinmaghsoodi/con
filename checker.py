import os
import json
import time
import base64
import urllib.parse
import subprocess
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

# لینک‌های ساب خود را داخل این لیست قرار دهید (۱ تا ۱۰ یا بیشتر)
SOURCE_URLS = [
    "https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs.txt",
    # "https://example.com/sub2",
    # "https://example.com/sub3",
]

OUTPUT_FILE = "sub"
TEST_URL = "http://www.gstatic.com/generate_204"

CUSTOM_NAME = "Radin VPN"
INCLUDE_PING_IN_NAME = True

TIMEOUT = 6
MAX_WORKERS = 15

def fetch_all_configs(urls):
    all_configs = []
    for url in urls:
        url = url.strip()
        if not url:
            continue
        try:
            resp = requests.get(url, timeout=15)
            resp.raise_for_status()
            content = resp.text.strip()
            try:
                decoded = base64.b64decode(content + "==").decode("utf-8", errors="ignore")
                if "://" in decoded:
                    content = decoded
            except Exception:
                pass
            lines = [line.strip() for line in content.splitlines() if line.strip() and not line.startswith("#")]
            print(f"[Fetched] {len(lines)} configs from {url[:45]}...")
            all_configs.extend(lines)
        except Exception as e:
            print(f"[Error] Failed to fetch {url[:45]}... ({e})")
    return all_configs

def rename_config(uri, new_name):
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
        base_uri = uri.split("#")[0]
        encoded_name = urllib.parse.quote(new_name)
        return f"{base_uri}#{encoded_name}"

def parse_vless(uri):
    parsed = urllib.parse.urlparse(uri)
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
    raw = uri.replace("vmess://", "")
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

def test_single_config(index, uri):
    proc = None
    cfg_path = f"/tmp/xray_{index}.json"
    try:
        outbound = uri_to_outbound(uri)
        if not outbound:
            return None

        local_port = 20000 + index
        config = {
            "log": {"loglevel": "none"},
            "inbounds": [{
                "port": local_port,
                "listen": "127.0.0.1",
                "protocol": "http"
            }],
            "outbounds": [outbound]
        }

        with open(cfg_path, "w") as f:
            json.dump(config, f)

        proc = subprocess.Popen(
            ["./xray", "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        time.sleep(0.4)

        proxies = {
            "http": f"http://127.0.0.1:{local_port}",
            "https": f"http://127.0.0.1:{local_port}"
        }

        start_time = time.time()
        resp = requests.get(TEST_URL, proxies=proxies, timeout=TIMEOUT)
        delay = int((time.time() - start_time) * 1000)

        if resp.status_code == 204:
            print(f"[OK] {delay}ms")
            return (delay, uri)
    except Exception:
        pass
    finally:
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        if os.path.exists(cfg_path):
            os.remove(cfg_path)
    return None

def main():
    print("Fetching configs from sources...")
    configs = fetch_all_configs(SOURCE_URLS)
    unique_configs = list(dict.fromkeys(configs))
    print(f"Total unique configs to test: {len(unique_configs)}")

    working = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(test_single_config, idx, uri): uri
            for idx, uri in enumerate(unique_configs)
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                working.append(result)

    working.sort(key=lambda x: x[0])

    renamed_uris = []
    for idx, (delay, uri) in enumerate(working, start=1):
        if INCLUDE_PING_IN_NAME:
            final_name = f"{CUSTOM_NAME} #{idx} | {delay}ms"
        else:
            final_name = f"{CUSTOM_NAME} #{idx}"
        renamed_uris.append(rename_config(uri, final_name))

    print(f"Healthy configs: {len(renamed_uris)}")
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(renamed_uris) + "\n")

if __name__ == "__main__":
    main()
