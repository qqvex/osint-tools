import socket
import ssl
import sys
import urllib.parse
import warnings
import unicodedata
import threading
import time

warnings.filterwarnings("ignore")

try:
    import dns.resolver
except ImportError:
    print("\033[95mУстановите dnspython: pip install dnspython\033[0m")
    sys.exit(1)

try:
    import requests
    requests.packages.urllib3.disable_warnings()
except ImportError:
    print("\033[95mУстановите requests: pip install requests\033[0m")
    sys.exit(1)

PURPLE = "\033[95m"
RESET = "\033[0m"
SPINNER = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]


def p(text):
    return f"{PURPLE}{text}{RESET}"


def vlen(text):
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


def pad(text, width):
    diff = width - vlen(text)
    return text + (" " * diff if diff > 0 else "")


class Spinner:
    def __init__(self, label):
        self.label = label
        self.running = False
        self.thread = None

    def _spin(self):
        i = 0
        while self.running:
            frame = SPINNER[i % len(SPINNER)]
            sys.stdout.write(p(f"\r  {frame}  {self.label}..."))
            sys.stdout.flush()
            time.sleep(0.08)
            i += 1
        sys.stdout.write("\r" + " " * (vlen(self.label) + 10) + "\r")
        sys.stdout.flush()

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._spin, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join()


def normalize_url(raw):
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    return urllib.parse.urlparse(raw)


def get_base_domain(hostname):
    parts = hostname.split(".")
    if len(parts) <= 2:
        return hostname
    if len(parts[-1]) == 2 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def resolve_ip(hostname):
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


def http_get(url, timeout=10, headers=None, verify=False):
    default_headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    if headers:
        default_headers.update(headers)
    last_error = None
    for _ in range(3):
        try:
            return requests.get(
                url,
                timeout=timeout,
                headers=default_headers,
                allow_redirects=True,
                verify=verify,
            )
        except requests.exceptions.RequestException as e:
            last_error = e
            continue
    raise last_error if last_error else requests.exceptions.RequestException("unknown")


def get_ip_info(ip):
    for url in (
        f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as",
        f"https://ipinfo.io/{ip}/json",
    ):
        try:
            resp = http_get(url, timeout=12)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success" or "country" in data:
                    return {
                        "страна": data.get("country"),
                        "регион": data.get("regionName") or data.get("region"),
                        "город": data.get("city"),
                        "провайдер": data.get("isp") or data.get("org"),
                        "asn": data.get("as") or data.get("org"),
                    }
        except Exception:
            continue
    return {}


def get_http_headers(url):
    try:
        resp = http_get(url, timeout=12)
        return {
            "status_code": resp.status_code,
            "server": resp.headers.get("Server", "не раскрыт"),
            "x_powered_by": resp.headers.get("X-Powered-By", "не раскрыт"),
            "content_type": resp.headers.get("Content-Type", "не раскрыт"),
            "redirect_chain": [h.url for h in resp.history] if resp.history else [],
            "final_url": resp.url,
        }
    except Exception as e:
        return {"ошибка": str(e)}


def get_ssl_info(hostname):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                return {
                    "субъект": subject.get("commonName", ""),
                    "издатель": issuer.get("organizationName", issuer.get("commonName", "")),
                    "действителен_с": cert.get("notBefore", ""),
                    "действителен_до": cert.get("notAfter", ""),
                }
    except Exception as e:
        return {"ошибка": str(e)}


def get_dns_records(hostname):
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["8.8.8.8", "1.1.1.1"]
    resolver.timeout = 5
    resolver.lifetime = 5
    records = {}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
        try:
            records[rtype] = [str(r) for r in resolver.resolve(hostname, rtype)]
        except Exception:
            continue
    return records


def get_rdap(hostname):
    base = get_base_domain(hostname)
    try:
        resp = http_get(f"https://rdap.org/domain/{base}", timeout=12)
        if resp.status_code == 200:
            data = resp.json()
            events = data.get("events", [])
            created = next((e["eventDate"] for e in events if e["eventAction"] == "registration"), None)
            expires = next((e["eventDate"] for e in events if e["eventAction"] == "expiration"), None)
            registrar = None
            for ent in data.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    vcard = ent.get("vcardArray", [])
                    if len(vcard) > 1:
                        for item in vcard[1]:
                            if item[0] == "fn":
                                registrar = item[3]
                                break
            return {
                "базовый_домен": base,
                "регистратор": registrar,
                "создан": created,
                "истекает": expires,
                "ns": [n.get("ldhName") for n in data.get("nameservers", []) if n.get("ldhName")],
            }
    except Exception:
        pass
    return {}


def get_crtsh(hostname):
    base = get_base_domain(hostname)
    try:
        resp = http_get(f"https://crt.sh/?q=%25.{base}&output=json", timeout=20)
        if resp.status_code == 200:
            data = resp.json()
            dates = sorted(set(e.get("not_before", "")[:10] for e in data if e.get("not_before")))
            return {
                "базовый_домен": base,
                "всего_сертификатов": len(data),
                "первый": dates[0] if dates else "н/д",
                "последний": dates[-1] if dates else "н/д",
            }
    except Exception:
        pass
    return {}


def render_box(rows):
    content_width = max(vlen(r) for r in rows) + 2
    print(p("╔" + "═" * content_width + "╗"))
    for i, row in enumerate(rows):
        print(p("║ " + pad(row, content_width - 2) + " ║"))
        if i < len(rows) - 1:
            print(p("╠" + "═" * content_width + "╣"))
    print(p("╚" + "═" * content_width + "╝"))


def render_section(title, rows):
    title_line = f" {title} "
    data_lines = [f"  {k}: {v}" for k, v in rows] or ["  нет данных"]
    content_width = max(vlen(title_line), max(vlen(l) for l in data_lines)) + 2

    left = (content_width - vlen(title_line)) // 2
    right = content_width - vlen(title_line) - left
    print(p("╓" + "─" * left + title_line + "─" * right + "╖"))

    for i, line in enumerate(data_lines):
        print(p("║ " + pad(line, content_width - 2) + " ║"))
        if i < len(data_lines) - 1:
            print(p("╟" + "─" * content_width + "╢"))

    print(p("╙" + "─" * content_width + "╜"))
    print()


def fetch_with_spinner(label, func):
    sp = Spinner(label)
    sp.start()
    try:
        result = func()
    finally:
        sp.stop()
    return result


def main():
    raw = input(p("Введите ссылку: ")).strip()
    if not raw:
        return

    parsed = normalize_url(raw)
    hostname = parsed.hostname
    if not hostname:
        print(p("Не удалось извлечь домен"))
        return

    ip = fetch_with_spinner("Разрешение домена", lambda: resolve_ip(hostname))
    if not ip:
        print(p("Не удалось разрешить домен"))
        return

    print()
    render_box([f"Домен: {hostname}", f"IP:    {ip}"])
    print()

    ip_info = fetch_with_spinner("Геолокация IP", lambda: get_ip_info(ip))
    render_section("IP 信息", list(ip_info.items()))

    headers = fetch_with_spinner("Получение HTTP заголовков", lambda: get_http_headers(parsed.geturl()))
    render_section("HTTP  заголовки", list(headers.items()))

    ssl_info = fetch_with_spinner("Чтение SSL сертификата", lambda: get_ssl_info(hostname))
    render_section("SSL  сертификат", [(k, v) for k, v in ssl_info.items()])

    dns = fetch_with_spinner("Запрос DNS записей", lambda: get_dns_records(hostname))
    render_section("DNS  записи", [(rtype, ", ".join(values)) for rtype, values in dns.items()])

    rdap = fetch_with_spinner("WHOIS / RDAP", lambda: get_rdap(hostname))
    rdap_rows = []
    for k, v in rdap.items():
        if isinstance(v, list):
            v = ", ".join(str(x) for x in v)
        rdap_rows.append((k, v))
    render_section("RDAP / WHOIS", rdap_rows)

    crt = fetch_with_spinner("История сертификатов crt.sh", lambda: get_crtsh(hostname))
    render_section("crt.sh  история сертификатов", list(crt.items()))


if __name__ == "__main__":
    main()import socket
import ssl
import sys
import urllib.parse
import warnings
import unicodedata
import threading
import time

warnings.filterwarnings("ignore")

try:
    import dns.resolver
except ImportError:
    print("\033[95mУстановите dnspython: pip install dnspython\033[0m")
    sys.exit(1)

try:
    import requests
    requests.packages.urllib3.disable_warnings()
except ImportError:
    print("\033[95mУстановите requests: pip install requests\033[0m")
    sys.exit(1)

PURPLE = "\033[95m"
RESET = "\033[0m"
SPINNER = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]


def p(text):
    return f"{PURPLE}{text}{RESET}"


def vlen(text):
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


def pad(text, width):
    diff = width - vlen(text)
    return text + (" " * diff if diff > 0 else "")


class Spinner:
    def __init__(self, label):
        self.label = label
        self.running = False
        self.thread = None

    def _spin(self):
        i = 0
        while self.running:
            frame = SPINNER[i % len(SPINNER)]
            sys.stdout.write(p(f"\r  {frame}  {self.label}..."))
            sys.stdout.flush()
            time.sleep(0.08)
            i += 1
        sys.stdout.write("\r" + " " * (vlen(self.label) + 10) + "\r")
        sys.stdout.flush()

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._spin, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join()


def normalize_url(raw):
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    return urllib.parse.urlparse(raw)


def get_base_domain(hostname):
    parts = hostname.split(".")
    if len(parts) <= 2:
        return hostname
    if len(parts[-1]) == 2 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def resolve_ip(hostname):
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


def http_get(url, timeout=10, headers=None, verify=False):
    default_headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    if headers:
        default_headers.update(headers)
    last_error = None
    for _ in range(3):
        try:
            return requests.get(
                url,
                timeout=timeout,
                headers=default_headers,
                allow_redirects=True,
                verify=verify,
            )
        except requests.exceptions.RequestException as e:
            last_error = e
            continue
    raise last_error if last_error else requests.exceptions.RequestException("unknown")


def get_ip_info(ip):
    for url in (
        f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as",
        f"https://ipinfo.io/{ip}/json",
    ):
        try:
            resp = http_get(url, timeout=12)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success" or "country" in data:
                    return {
                        "страна": data.get("country"),
                        "регион": data.get("regionName") or data.get("region"),
                        "город": data.get("city"),
                        "провайдер": data.get("isp") or data.get("org"),
                        "asn": data.get("as") or data.get("org"),
                    }
        except Exception:
            continue
    return {}


def get_http_headers(url):
    try:
        resp = http_get(url, timeout=12)
        return {
            "status_code": resp.status_code,
            "server": resp.headers.get("Server", "не раскрыт"),
            "x_powered_by": resp.headers.get("X-Powered-By", "не раскрыт"),
            "content_type": resp.headers.get("Content-Type", "не раскрыт"),
            "redirect_chain": [h.url for h in resp.history] if resp.history else [],
            "final_url": resp.url,
        }
    except Exception as e:
        return {"ошибка": str(e)}


def get_ssl_info(hostname):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                return {
                    "субъект": subject.get("commonName", ""),
                    "издатель": issuer.get("organizationName", issuer.get("commonName", "")),
                    "действителен_с": cert.get("notBefore", ""),
                    "действителен_до": cert.get("notAfter", ""),
                }
    except Exception as e:
        return {"ошибка": str(e)}


def get_dns_records(hostname):
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["8.8.8.8", "1.1.1.1"]
    resolver.timeout = 5
    resolver.lifetime = 5
    records = {}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
        try:
            records[rtype] = [str(r) for r in resolver.resolve(hostname, rtype)]
        except Exception:
            continue
    return records


def get_rdap(hostname):
    base = get_base_domain(hostname)
    try:
        resp = http_get(f"https://rdap.org/domain/{base}", timeout=12)
        if resp.status_code == 200:
            data = resp.json()
            events = data.get("events", [])
            created = next((e["eventDate"] for e in events if e["eventAction"] == "registration"), None)
            expires = next((e["eventDate"] for e in events if e["eventAction"] == "expiration"), None)
            registrar = None
            for ent in data.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    vcard = ent.get("vcardArray", [])
                    if len(vcard) > 1:
                        for item in vcard[1]:
                            if item[0] == "fn":
                                registrar = item[3]
                                break
            return {
                "базовый_домен": base,
                "регистратор": registrar,
                "создан": created,
                "истекает": expires,
                "ns": [n.get("ldhName") for n in data.get("nameservers", []) if n.get("ldhName")],
            }
    except Exception:
        pass
    return {}


def get_crtsh(hostname):
    base = get_base_domain(hostname)
    try:
        resp = http_get(f"https://crt.sh/?q=%25.{base}&output=json", timeout=20)
        if resp.status_code == 200:
            data = resp.json()
            dates = sorted(set(e.get("not_before", "")[:10] for e in data if e.get("not_before")))
            return {
                "базовый_домен": base,
                "всего_сертификатов": len(data),
                "первый": dates[0] if dates else "н/д",
                "последний": dates[-1] if dates else "н/д",
            }
    except Exception:
        pass
    return {}


def render_box(rows):
    content_width = max(vlen(r) for r in rows) + 2
    print(p("╔" + "═" * content_width + "╗"))
    for i, row in enumerate(rows):
        print(p("║ " + pad(row, content_width - 2) + " ║"))
        if i < len(rows) - 1:
            print(p("╠" + "═" * content_width + "╣"))
    print(p("╚" + "═" * content_width + "╝"))


def render_section(title, rows):
    title_line = f" {title} "
    data_lines = [f"  {k}: {v}" for k, v in rows] or ["  нет данных"]
    content_width = max(vlen(title_line), max(vlen(l) for l in data_lines)) + 2

    left = (content_width - vlen(title_line)) // 2
    right = content_width - vlen(title_line) - left
    print(p("╓" + "─" * left + title_line + "─" * right + "╖"))

    for i, line in enumerate(data_lines):
        print(p("║ " + pad(line, content_width - 2) + " ║"))
        if i < len(data_lines) - 1:
            print(p("╟" + "─" * content_width + "╢"))

    print(p("╙" + "─" * content_width + "╜"))
    print()


def fetch_with_spinner(label, func):
    sp = Spinner(label)
    sp.start()
    try:
        result = func()
    finally:
        sp.stop()
    return result


def main():
    raw = input(p("Введите ссылку: ")).strip()
    if not raw:
        return

    parsed = normalize_url(raw)
    hostname = parsed.hostname
    if not hostname:
        print(p("Не удалось извлечь домен"))
        return

    ip = fetch_with_spinner("Разрешение домена", lambda: resolve_ip(hostname))
    if not ip:
        print(p("Не удалось разрешить домен"))
        return

    print()
    render_box([f"Домен: {hostname}", f"IP:    {ip}"])
    print()

    ip_info = fetch_with_spinner("Геолокация IP", lambda: get_ip_info(ip))
    render_section("IP 信息", list(ip_info.items()))

    headers = fetch_with_spinner("Получение HTTP заголовков", lambda: get_http_headers(parsed.geturl()))
    render_section("HTTP  заголовки", list(headers.items()))

    ssl_info = fetch_with_spinner("Чтение SSL сертификата", lambda: get_ssl_info(hostname))
    render_section("SSL  сертификат", [(k, v) for k, v in ssl_info.items()])

    dns = fetch_with_spinner("Запрос DNS записей", lambda: get_dns_records(hostname))
    render_section("DNS  записи", [(rtype, ", ".join(values)) for rtype, values in dns.items()])

    rdap = fetch_with_spinner("WHOIS / RDAP", lambda: get_rdap(hostname))
    rdap_rows = []
    for k, v in rdap.items():
        if isinstance(v, list):
            v = ", ".join(str(x) for x in v)
        rdap_rows.append((k, v))
    render_section("RDAP / WHOIS", rdap_rows)

    crt = fetch_with_spinner("История сертификатов crt.sh", lambda: get_crtsh(hostname))
    render_section("crt.sh  история сертификатов", list(crt.items()))


if __name__ == "__main__":
    main()import socket
import ssl
import sys
import urllib.parse
import warnings
import unicodedata
import threading
import time

warnings.filterwarnings("ignore")

try:
    import dns.resolver
except ImportError:
    print("\033[95mУстановите dnspython: pip install dnspython\033[0m")
    sys.exit(1)

try:
    import requests
    requests.packages.urllib3.disable_warnings()
except ImportError:
    print("\033[95mУстановите requests: pip install requests\033[0m")
    sys.exit(1)

PURPLE = "\033[95m"
RESET = "\033[0m"
SPINNER = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]


def p(text):
    return f"{PURPLE}{text}{RESET}"


def vlen(text):
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


def pad(text, width):
    diff = width - vlen(text)
    return text + (" " * diff if diff > 0 else "")


class Spinner:
    def __init__(self, label):
        self.label = label
        self.running = False
        self.thread = None

    def _spin(self):
        i = 0
        while self.running:
            frame = SPINNER[i % len(SPINNER)]
            sys.stdout.write(p(f"\r  {frame}  {self.label}..."))
            sys.stdout.flush()
            time.sleep(0.08)
            i += 1
        sys.stdout.write("\r" + " " * (vlen(self.label) + 10) + "\r")
        sys.stdout.flush()

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._spin, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join()


def normalize_url(raw):
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    return urllib.parse.urlparse(raw)


def get_base_domain(hostname):
    parts = hostname.split(".")
    if len(parts) <= 2:
        return hostname
    if len(parts[-1]) == 2 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def resolve_ip(hostname):
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


def http_get(url, timeout=10, headers=None, verify=False):
    default_headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    if headers:
        default_headers.update(headers)
    last_error = None
    for _ in range(3):
        try:
            return requests.get(
                url,
                timeout=timeout,
                headers=default_headers,
                allow_redirects=True,
                verify=verify,
            )
        except requests.exceptions.RequestException as e:
            last_error = e
            continue
    raise last_error if last_error else requests.exceptions.RequestException("unknown")


def get_ip_info(ip):
    for url in (
        f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as",
        f"https://ipinfo.io/{ip}/json",
    ):
        try:
            resp = http_get(url, timeout=12)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success" or "country" in data:
                    return {
                        "страна": data.get("country"),
                        "регион": data.get("regionName") or data.get("region"),
                        "город": data.get("city"),
                        "провайдер": data.get("isp") or data.get("org"),
                        "asn": data.get("as") or data.get("org"),
                    }
        except Exception:
            continue
    return {}


def get_http_headers(url):
    try:
        resp = http_get(url, timeout=12)
        return {
            "status_code": resp.status_code,
            "server": resp.headers.get("Server", "не раскрыт"),
            "x_powered_by": resp.headers.get("X-Powered-By", "не раскрыт"),
            "content_type": resp.headers.get("Content-Type", "не раскрыт"),
            "redirect_chain": [h.url for h in resp.history] if resp.history else [],
            "final_url": resp.url,
        }
    except Exception as e:
        return {"ошибка": str(e)}


def get_ssl_info(hostname):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                return {
                    "субъект": subject.get("commonName", ""),
                    "издатель": issuer.get("organizationName", issuer.get("commonName", "")),
                    "действителен_с": cert.get("notBefore", ""),
                    "действителен_до": cert.get("notAfter", ""),
                }
    except Exception as e:
        return {"ошибка": str(e)}


def get_dns_records(hostname):
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["8.8.8.8", "1.1.1.1"]
    resolver.timeout = 5
    resolver.lifetime = 5
    records = {}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
        try:
            records[rtype] = [str(r) for r in resolver.resolve(hostname, rtype)]
        except Exception:
            continue
    return records


def get_rdap(hostname):
    base = get_base_domain(hostname)
    try:
        resp = http_get(f"https://rdap.org/domain/{base}", timeout=12)
        if resp.status_code == 200:
            data = resp.json()
            events = data.get("events", [])
            created = next((e["eventDate"] for e in events if e["eventAction"] == "registration"), None)
            expires = next((e["eventDate"] for e in events if e["eventAction"] == "expiration"), None)
            registrar = None
            for ent in data.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    vcard = ent.get("vcardArray", [])
                    if len(vcard) > 1:
                        for item in vcard[1]:
                            if item[0] == "fn":
                                registrar = item[3]
                                break
            return {
                "базовый_домен": base,
                "регистратор": registrar,
                "создан": created,
                "истекает": expires,
                "ns": [n.get("ldhName") for n in data.get("nameservers", []) if n.get("ldhName")],
            }
    except Exception:
        pass
    return {}


def get_crtsh(hostname):
    base = get_base_domain(hostname)
    try:
        resp = http_get(f"https://crt.sh/?q=%25.{base}&output=json", timeout=20)
        if resp.status_code == 200:
            data = resp.json()
            dates = sorted(set(e.get("not_before", "")[:10] for e in data if e.get("not_before")))
            return {
                "базовый_домен": base,
                "всего_сертификатов": len(data),
                "первый": dates[0] if dates else "н/д",
                "последний": dates[-1] if dates else "н/д",
            }
    except Exception:
        pass
    return {}


def render_box(rows):
    content_width = max(vlen(r) for r in rows) + 2
    print(p("╔" + "═" * content_width + "╗"))
    for i, row in enumerate(rows):
        print(p("║ " + pad(row, content_width - 2) + " ║"))
        if i < len(rows) - 1:
            print(p("╠" + "═" * content_width + "╣"))
    print(p("╚" + "═" * content_width + "╝"))


def render_section(title, rows):
    title_line = f" {title} "
    data_lines = [f"  {k}: {v}" for k, v in rows] or ["  нет данных"]
    content_width = max(vlen(title_line), max(vlen(l) for l in data_lines)) + 2

    left = (content_width - vlen(title_line)) // 2
    right = content_width - vlen(title_line) - left
    print(p("╓" + "─" * left + title_line + "─" * right + "╖"))

    for i, line in enumerate(data_lines):
        print(p("║ " + pad(line, content_width - 2) + " ║"))
        if i < len(data_lines) - 1:
            print(p("╟" + "─" * content_width + "╢"))

    print(p("╙" + "─" * content_width + "╜"))
    print()


def fetch_with_spinner(label, func):
    sp = Spinner(label)
    sp.start()
    try:
        result = func()
    finally:
        sp.stop()
    return result


def main():
    raw = input(p("Введите ссылку: ")).strip()
    if not raw:
        return

    parsed = normalize_url(raw)
    hostname = parsed.hostname
    if not hostname:
        print(p("Не удалось извлечь домен"))
        return

    ip = fetch_with_spinner("Разрешение домена", lambda: resolve_ip(hostname))
    if not ip:
        print(p("Не удалось разрешить домен"))
        return

    print()
    render_box([f"Домен: {hostname}", f"IP:    {ip}"])
    print()

    ip_info = fetch_with_spinner("Геолокация IP", lambda: get_ip_info(ip))
    render_section("IP 信息", list(ip_info.items()))

    headers = fetch_with_spinner("Получение HTTP заголовков", lambda: get_http_headers(parsed.geturl()))
    render_section("HTTP  заголовки", list(headers.items()))

    ssl_info = fetch_with_spinner("Чтение SSL сертификата", lambda: get_ssl_info(hostname))
    render_section("SSL  сертификат", [(k, v) for k, v in ssl_info.items()])

    dns = fetch_with_spinner("Запрос DNS записей", lambda: get_dns_records(hostname))
    render_section("DNS  записи", [(rtype, ", ".join(values)) for rtype, values in dns.items()])

    rdap = fetch_with_spinner("WHOIS / RDAP", lambda: get_rdap(hostname))
    rdap_rows = []
    for k, v in rdap.items():
        if isinstance(v, list):
            v = ", ".join(str(x) for x in v)
        rdap_rows.append((k, v))
    render_section("RDAP / WHOIS", rdap_rows)

    crt = fetch_with_spinner("История сертификатов crt.sh", lambda: get_crtsh(hostname))
    render_section("crt.sh  история сертификатов", list(crt.items()))


if __name__ == "__main__":
    main()