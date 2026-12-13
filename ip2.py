import socket
import ssl
import sys
import warnings
import unicodedata
import threading
import time

warnings.filterwarnings("ignore")

try:
    import dns.resolver
    import dns.reversename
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
        f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query",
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


def get_reverse_dns(ip):
    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ["8.8.8.8", "1.1.1.1"]
        resolver.timeout = 5
        resolver.lifetime = 5
        rev = dns.reversename.from_address(ip)
        answers = resolver.resolve(rev, "PTR")
        return [str(r) for r in answers]
    except Exception:
        return []


def get_rdap_ip(ip):
    try:
        resp = http_get(f"https://rdap.org/ip/{ip}", timeout=12)
        if resp.status_code == 200:
            data = resp.json()
            handle = data.get("handle")
            name = data.get("name")
            country = data.get("country")
            start = data.get("startAddress")
            end = data.get("endAddress")
            entities = data.get("entities", [])
            org = None
            for ent in entities:
                vcard = ent.get("vcardArray", [])
                if len(vcard) > 1:
                    for item in vcard[1]:
                        if item[0] == "fn":
                            org = item[3]
                            break
                if org:
                    break
            return {
                "handle": handle,
                "name": name,
                "country": country,
                "диапазон": f"{start} - {end}" if start and end else None,
                "организация": org,
            }
    except Exception:
        pass
    return {}


def get_asn_details(ip):
    try:
        resp = http_get(f"https://ipinfo.io/{ip}/json", timeout=12)
        if resp.status_code == 200:
            data = resp.json()
            org = data.get("org", "")
            asn = org.split()[0] if org.startswith("AS") else ""
            return {
                "asn": asn,
                "org": org.replace(asn, "").strip() if asn else org,
                "hostname": data.get("hostname"),
                "timezone": data.get("timezone"),
            }
    except Exception:
        pass
    return {}


def fetch_with_spinner(label, func):
    sp = Spinner(label)
    sp.start()
    try:
        result = func()
    finally:
        sp.stop()
    return result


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


def main():
    ip = input(p("Введите IP: ")).strip()
    if not ip:
        return

    print()
    render_box([f"IP: {ip}"])
    print()

    ip_info = fetch_with_spinner("Геолокация", lambda: get_ip_info(ip))
    render_section("IP  информация", list(ip_info.items()))

    ptr = fetch_with_spinner("Обратный DNS", lambda: get_reverse_dns(ip))
    render_section("Обратный DNS (PTR)", [("PTR", ", ".join(ptr) if ptr else "не найден")])

    rdap = fetch_with_spinner("WHOIS / RDAP", lambda: get_rdap_ip(ip))
    render_section("RDAP  по IP", [(k, v) for k, v in rdap.items() if v])

    asn = fetch_with_spinner("Данные ASN", lambda: get_asn_details(ip))
    render_section("ASN  и хостинг", [(k, v) for k, v in asn.items() if v])


if __name__ == "__main__":
    main()