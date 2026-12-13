from __future__ import annotations

import re
import sys
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Iterable, Optional

import phonenumbers
import requests
from bs4 import BeautifulSoup
from phonenumbers import geocoder

PURPLE = "\033[95m"
RESET = "\033[0m"
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


def p(text: str) -> str:
    return f"{PURPLE}{text}{RESET}"


def vlen(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


def pad(text: str, width: int) -> str:
    return text + " " * max(0, width - vlen(text))


def clear_line(width: int = 80) -> None:
    sys.stdout.write("\r" + " " * width + "\r")
    sys.stdout.flush()


def dedup(items: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(items))


def render_box(rows: list[str]) -> None:
    width = max(vlen(r) for r in rows) + 2
    print(p("╔" + "═" * width + "╗"))
    for i, row in enumerate(rows):
        print(p("║ " + pad(row, width - 2) + " ║"))
        if i < len(rows) - 1:
            print(p("╠" + "═" * width + "╣"))
    print(p("╚" + "═" * width + "╝"))


def render_section(title: str, rows: list[tuple[str, str]]) -> None:
    title_line = f" {title} "
    data_lines = [f"  {k}: {v}" for k, v in rows] or ["  нет данных"]
    width = max([vlen(title_line)] + [vlen(l) for l in data_lines]) + 2

    left = (width - vlen(title_line)) // 2
    right = width - vlen(title_line) - left
    print(p("╓" + "─" * left + title_line + "─" * right + "╖"))
    for i, line in enumerate(data_lines):
        print(p("║ " + pad(line, width - 2) + " ║"))
        if i < len(data_lines) - 1:
            print(p("╟" + "─" * width + "╢"))
    print(p("╙" + "─" * width + "╜"))
    print()


class LineAnimator:
    def __init__(self) -> None:
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._last_width = 0

    def _draw(self) -> str:
        raise NotImplementedError

    def _loop(self) -> None:
        while self._running:
            text = self._draw()
            self._last_width = max(self._last_width, vlen(text))
            sys.stdout.write("\r" + p(text))
            sys.stdout.flush()
            time.sleep(0.08)
        clear_line(self._last_width + 2)

    def start(self) -> None:
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread:
            self._thread.join()


class Spinner(LineAnimator):
    def __init__(self, label: str) -> None:
        super().__init__()
        self.label = label
        self._i = 0

    def _draw(self) -> str:
        frame = SPINNER[self._i % len(SPINNER)]
        self._i += 1
        return f"  {frame}  {self.label}..."


class ProgressBar(LineAnimator):
    def __init__(self, total: int, width: int = 30) -> None:
        super().__init__()
        self.total = total
        self.width = width
        self.done = 0
        self.hits = 0
        self._lock = threading.Lock()

    def update(self, hit: bool = False) -> None:
        with self._lock:
            self.done += 1
            if hit:
                self.hits += 1

    def _draw(self) -> str:
        with self._lock:
            done, hits = self.done, self.hits
        filled = int(self.width * done / self.total) if self.total else self.width
        bar = "█" * filled + "░" * (self.width - filled)
        return f"  [{bar}] {done}/{self.total}  найдено: {hits}"


KEYWORDS = [
    "sms", "смс", "otp", "код", "code", "activate", "activation",
    "virtual", "виртуальн", "bot", "бот", "fragment", "ton",
    "telegram", "whatsapp", "tg", "wa", "number", "номер", "buy", "купить",
]
SHORT_KEYWORDS = {k for k in KEYWORDS if len(k) <= 3}

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Linux; Android 14; Mobile) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/126.0.0.0 Mobile Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
}

SITE_FORMATS = [
    "https://simtab.io/sms/{d}/",
    "https://receive-smss.com/sms/{d}/",
    "https://receive-smss.live/sms/{d}/",
    "https://ghostsms.io/sms/{d}/",
    "https://quackr.io/sms/{d}/",
    "https://smsbest.me/sms/{d}/",
    "https://tempsms.com/sms/{d}/",
    "https://anonymsms.com/sms/{d}/",
    "https://smscodex.com/sms/{d}/",
    "https://getsmsonline.com/sms/{d}/",
    "https://smshero.com/sms/{d}/",
    "https://receive-sms.cc/sms/{d}/",
    "https://sms-receive.net/sms/{d}/",
    "https://smsget.net/sms/{d}/",
    "https://tempsms.org/sms/{d}/",
    "https://receivesms.co/sms/{d}/",
    "https://receive-sms-free.net/sms/{d}/",
    "https://smsreceiveonline.com/sms/{d}/",
    "https://freesmsreceive.com/sms/{d}/",
    "https://receivesmsonline.net/sms/{d}/",
    "https://getfreesmsnumber.com/sms/{d}/",
    "https://sms24.me/sms/{d}/",
    "https://temp-number.com/sms/{d}/",
    "https://receivesms.org/sms/{d}/",
    "https://receive-sms-free.cc/sms/{d}/",
    "https://oksms.org/sms/{d}/",
    "https://smsreceivefree.com/sms/{d}/",
    "https://temporary-phone-number.com/sms/{d}/",
    "https://freephonenum.com/sms/{d}/",
    "https://zusms.com/sms/{d}/",
    "https://smstome.com/sms/{d}/",
    "https://receive-sms.io/sms/{d}/",
    "https://sms-online.co/sms/{d}/",
    "https://receivefreesms.com/sms/{d}/",
    "https://smsnumbersonline.com/sms/{d}/",
    "https://receive-sms-online.info/sms/{d}/",
    "https://receive-sms-online.com/sms/{d}/",
    "https://receive-a-sms.com/sms/{d}/",
    "https://receivesmsnumber.com/sms/{d}/",
    "https://freesmscode.com/sms/{d}/",
    "https://smslisten.com/sms/{d}/",
    "https://catchsms.com/sms/{d}/",
    "https://anon-sms.com/sms/{d}/",
    "https://5sim.net/sms/{d}/",
    "https://sms-man.com/sms/{d}/",
    "https://7sim.org/sms/{d}/",
    "https://ch.freephonenum.com/sms/{d}/",
    "https://receiveasms.com/sms/{d}/",
    "https://smscodeonline.com/sms/{d}/",
    "https://sms.sellaite.com/sms/{d}/",
    "https://clearcode.cn/sms/{d}/",
    "https://xnsms.com/sms/{d}/",
    "https://mianfeijiema.com/sms/{d}/",
    "https://jiemahao.com/sms/{d}/",
    "https://yunduanxin.net/sms/{d}/",
    "https://yunjiema.net/sms/{d}/",
    "https://mytrashmobile.com/sms/{d}/",
    "https://k8s1.com/sms/{d}/",
    "https://sososms.com/sms/{d}/",
    "https://bestsms.xyz/sms/{d}/",
    "https://metacnnet.com/sms/{d}/",
    "https://freeonlinephone.org/sms/{d}/",
    "https://storytrain.info/sms/{d}/",
    "https://yunjisms.xyz/sms/{d}/",
    "https://mianfeisms.xyz/sms/{d}/",
    "https://lothelper.com/sms/{d}/",
    "https://xinghai.party/sms/{d}/",
    "https://114sim.com/sms/{d}/",
    "https://smsimo.com/sms/{d}/",
    "https://smspool.net/sms/{d}/",
    "https://textverified.com/sms/{d}/",
    "https://herosms.com/sms/{d}/",
    "https://virtualsms.net/sms/{d}/",
    "https://verifysms.app/sms/{d}/",
    "https://twoline.com/sms/{d}/",
    "https://proxied.com/sms/{d}/",
    "https://tempsmss.com/sms/{d}/",
    "https://get-sms.com/sms/{d}/",
    "https://temporarynumber.com/sms/{d}/",
    "https://woltsms.com/sms/{d}/",
    "https://codessender.com/sms/{d}/",
    "https://smsvia.com/sms/{d}/",
]


def make_session() -> requests.Session:
    s = requests.Session()
    s.headers.update(HEADERS)
    return s


@dataclass(frozen=True)
class PhoneInfo:
    e164: str
    digits: str
    national: str
    region_code: str
    country: str
    variants: list[str]

    @property
    def is_888(self) -> bool:
        return self.e164.startswith("+888")


def parse_number(raw_input: str) -> PhoneInfo:
    cleaned = raw_input.strip()
    digits = re.sub(r"\D", "", cleaned)

    if digits.startswith("888") and len(digits) >= 10:
        e164 = f"+{digits}"
        return PhoneInfo(
            e164=e164,
            digits=digits,
            national=digits,
            region_code="",
            country="Telegram Anonymous (+888)",
            variants=dedup([e164, digits, f"+888 {digits[3:7]} {digits[7:]}"]),
        )

    region = "RU" if digits.startswith("8") and len(digits) == 11 else None
    parsed = phonenumbers.parse(cleaned, region)
    if not phonenumbers.is_possible_number(parsed):
        raise ValueError("Некорректный формат номера.")

    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    natl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    e164_digits = e164.lstrip("+")
    region_code = (phonenumbers.region_code_for_number(parsed) or "").lower()
    national_digits = re.sub(r"\D", "", natl)

    country = geocoder.description_for_number(parsed, "ru")
    if not country:
        code = phonenumbers.region_code_for_number(parsed) or ""
        country = f"Неизвестно ({code})" if code else "Неизвестно"

    variants = dedup([
        e164,
        e164_digits,
        intl,
        intl.replace("-", " "),
        natl,
        national_digits,
    ])
    variants = [v.strip() for v in variants if len(v.strip()) >= 7]

    return PhoneInfo(
        e164=e164,
        digits=e164_digits,
        national=national_digits,
        region_code=region_code,
        country=country,
        variants=variants,
    )


def build_candidate_urls(meta: PhoneInfo) -> list[dict]:
    seen: set[str] = set()
    out: list[dict] = []
    d = meta.digits
    for fmt in SITE_FORMATS:
        url = fmt.format(d=d)
        if url in seen:
            continue
        seen.add(url)
        out.append({"title": url, "url": url, "snippet": ""})
    return out


def extract_contexts(text: str, variants: list[str], window: int = 85, max_contexts: int = 6) -> list[str]:
    compact = re.sub(r"\s+", " ", text).strip()
    if not compact:
        return []
    low = compact.lower()
    contexts: list[str] = []
    for v in variants:
        v_low = v.lower()
        start = 0
        while len(contexts) < max_contexts:
            idx = low.find(v_low, start)
            if idx == -1:
                break
            left = max(0, idx - window)
            right = min(len(compact), idx + len(v) + window)
            frag = compact[left:right].strip()
            if frag not in contexts:
                contexts.append(frag)
            start = idx + len(v)
    return contexts


def extract_tags(text: str) -> list[str]:
    low = text.lower()
    tags = set()
    for kw in KEYWORDS:
        if kw in SHORT_KEYWORDS:
            if re.search(rf"\b{re.escape(kw)}\b", low):
                tags.add(kw)
        elif kw in low:
            tags.add(kw)
    return sorted(tags)


def extract_handles(text: str) -> list[str]:
    return sorted(set(re.findall(r"@[A-Za-z0-9_]{4,32}", text)))[:8]


@dataclass
class ScanResult:
    url: str
    search_title: str = ""
    snippet: str = ""
    ok: bool = False
    error: str = ""
    page_title: str = ""
    contexts: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    handles: list[str] = field(default_factory=list)

    @property
    def found_number(self) -> bool:
        return bool(self.contexts)


def scan_url(session, item: dict, variants: list[str], timeout: float = 3.0) -> ScanResult:
    url = item["url"]
    result = ScanResult(url=url, search_title=item.get("title", ""), snippet=item.get("snippet", ""))
    try:
        resp = session.get(url, timeout=timeout, allow_redirects=True)
        resp.raise_for_status()
    except Exception as e:
        result.error = str(e)
        return result

    raw = resp.text[:250000]
    soup = BeautifulSoup(raw, "html.parser")
    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()
    result.page_title = (soup.title.string or "").strip()[:120] if soup.title else ""
    text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True))

    result.ok = True
    result.contexts = extract_contexts(text, variants)
    result.tags = extract_tags(text)
    result.handles = extract_handles(text)
    return result


def save_hits(phone_e164: str, hits: list[ScanResult], filename: str = "hits.txt") -> None:
    with open(filename, "a", encoding="utf-8") as f:
        f.write(f"=== {phone_e164} ===\n")
        for h in hits:
            f.write(f"URL: {h.url}\n")
            f.write(f"Title: {h.page_title or h.search_title}\n")
            if h.tags:
                f.write(f"Tags: {', '.join(h.tags)}\n")
            if h.handles:
                f.write(f"Handles: {', '.join(h.handles)}\n")
            for c in h.contexts:
                f.write(f"Context: {c}\n")
            f.write("\n")


def render_hit(hit: ScanResult, index: int) -> None:
    rows: list[tuple[str, str]] = [
        ("URL", hit.url),
        ("Title", hit.page_title or hit.search_title or "(без заголовка)"),
    ]
    if hit.tags:
        rows.append(("Tags", ", ".join(hit.tags)))
    if hit.handles:
        rows.append(("Handles", ", ".join(hit.handles)))
    for i, c in enumerate(hit.contexts[:3], 1):
        rows.append((f"Context {i}", c))
    render_section(f"Найдено #{index}", rows)


def main() -> None:
    raw = input(p("Введите номер: ")).strip()
    if not raw:
        return

    try:
        meta = parse_number(raw)
    except ValueError as e:
        print(p(str(e)))
        return

    print()
    render_box([
        f"E.164:  {meta.e164}",
        f"Страна: {meta.country}",
    ])
    print()

    session = make_session()

    spinner = Spinner("Сбор кандидатов")
    spinner.start()
    try:
        candidates = build_candidate_urls(meta)
    finally:
        spinner.stop()
    print(p(f"  ✓  Кандидатов собрано: {len(candidates)}"))
    print()

    hits: list[ScanResult] = []
    progress = ProgressBar(total=len(candidates))
    progress.start()

    try:
        with ThreadPoolExecutor(max_workers=30) as pool:
            futures = [pool.submit(scan_url, session, item, meta.variants) for item in candidates]
            for fut in as_completed(futures):
                res = fut.result()
                if res.found_number:
                    hits.append(res)
                progress.update(hit=res.found_number)
    finally:
        progress.stop()

    print()

    if not hits:
        print(p("  ✗  Ничего не найдено"))
        return

    for i, hit in enumerate(hits, 1):
        render_hit(hit, i)
    save_hits(meta.e164, hits)
    render_box([
        f"Всего хитов: {len(hits)}",
        "Сохранено в: hits.txt",
    ])


if __name__ == "__main__":
    main()