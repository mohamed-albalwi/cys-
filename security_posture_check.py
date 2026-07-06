#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
أداة تقييم الوضع الأمني (Security Posture Assessment)
=====================================================
تفحص الإعدادات الدفاعية المكشوفة علناً لموقع تملكه أو مصرّح لك بفحصه،
بشكل غير تدخّلي (passive) — تقرأ فقط ما يرجعه الخادم علناً، ولا ترسل
أي حمولات هجومية (لا حقن، لا XSS، لا fuzzing).

الاستخدام:
    python3 security_posture_check.py https://example.com
    python3 security_posture_check.py https://example.com --out report.html

المتطلبات:
    pip install requests

تنبيه قانوني:
    استخدم هذه الأداة فقط على مواقع تملكها أو لديك تفويض مكتوب بفحصها.
"""

import sys
import ssl
import socket
import argparse
import datetime
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    sys.exit("الرجاء تثبيت المكتبة أولاً:  pip install requests")


# ---------------------------------------------------------------------------
# أدوات مساعدة
# ---------------------------------------------------------------------------

def add(results, name, status, detail, weight, recommendation=""):
    """يسجّل نتيجة فحص واحد.
    status: 'pass' | 'warn' | 'fail'
    """
    results.append({
        "name": name,
        "status": status,
        "detail": detail,
        "weight": weight,
        "recommendation": recommendation,
    })


# ---------------------------------------------------------------------------
# فحوصات TLS / الشهادة
# ---------------------------------------------------------------------------

def check_tls(hostname, results):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
    except Exception as e:
        add(results, "شهادة TLS / HTTPS", "fail",
            f"تعذّر إنشاء اتصال TLS آمن: {e}", 15,
            "تأكد من تفعيل HTTPS بشهادة صالحة على المنفذ 443.")
        return

    # انتهاء الشهادة
    not_after = cert.get("notAfter")
    try:
        exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        days_left = (exp - datetime.datetime.utcnow()).days
        if days_left < 0:
            add(results, "صلاحية الشهادة", "fail",
                f"الشهادة منتهية منذ {abs(days_left)} يوم.", 10,
                "جدّد شهادة TLS فوراً.")
        elif days_left < 21:
            add(results, "صلاحية الشهادة", "warn",
                f"الشهادة تنتهي خلال {days_left} يوم.", 6,
                "جدّد الشهادة قريباً وفعّل التجديد التلقائي (مثل ACME/Let's Encrypt).")
        else:
            add(results, "صلاحية الشهادة", "pass",
                f"الشهادة صالحة، متبقٍ {days_left} يوم.", 10)
    except Exception:
        add(results, "صلاحية الشهادة", "warn",
            "تعذّر قراءة تاريخ انتهاء الشهادة.", 5, "")

    # إصدار البروتوكول
    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
        add(results, "إصدار بروتوكول TLS", "fail",
            f"يستخدم بروتوكول قديم وغير آمن: {proto}", 10,
            "عطّل TLS 1.0/1.1 وفعّل TLS 1.2 و1.3 فقط.")
    else:
        add(results, "إصدار بروتوكول TLS", "pass",
            f"يستخدم بروتوكول حديث: {proto}", 10)


# ---------------------------------------------------------------------------
# فحص إعادة توجيه HTTP → HTTPS
# ---------------------------------------------------------------------------

def check_http_redirect(hostname, results):
    try:
        r = requests.get(f"http://{hostname}", timeout=10, allow_redirects=False)
        loc = r.headers.get("Location", "")
        if r.is_redirect and loc.startswith("https://"):
            add(results, "فرض HTTPS", "pass",
                "طلبات HTTP يُعاد توجيهها إلى HTTPS.", 8)
        else:
            add(results, "فرض HTTPS", "fail",
                "لا يوجد إعادة توجيه تلقائي من HTTP إلى HTTPS.", 8,
                "أضف إعادة توجيه 301 دائمة من HTTP إلى HTTPS على مستوى الخادم.")
    except Exception:
        add(results, "فرض HTTPS", "warn",
            "تعذّر فحص منفذ HTTP (80) — قد يكون مغلقاً، وهذا مقبول.", 4, "")


# ---------------------------------------------------------------------------
# فحص الـ Security Headers
# ---------------------------------------------------------------------------

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "weight": 10,
        "rec": "أضف: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "Content-Security-Policy": {
        "weight": 12,
        "rec": "عرّف سياسة CSP تحدّ من المصادر المسموح تحميلها لتقليل مخاطر XSS.",
    },
    "X-Frame-Options": {
        "weight": 8,
        "rec": "أضف: X-Frame-Options: DENY (أو SAMEORIGIN) لمنع clickjacking.",
    },
    "X-Content-Type-Options": {
        "weight": 6,
        "rec": "أضف: X-Content-Type-Options: nosniff",
    },
    "Referrer-Policy": {
        "weight": 5,
        "rec": "أضف: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "weight": 5,
        "rec": "أضف Permissions-Policy لتقييد الوصول للكاميرا/الميكروفون/الموقع...",
    },
}


def check_headers(resp, results):
    headers = {k.lower(): v for k, v in resp.headers.items()}

    for name, meta in SECURITY_HEADERS.items():
        if name.lower() in headers:
            add(results, f"Header: {name}", "pass",
                f"موجود ({headers[name.lower()][:60]})", meta["weight"])
        else:
            add(results, f"Header: {name}", "fail",
                "مفقود.", meta["weight"], meta["rec"])

    # كشف المعلومات
    for leak in ("server", "x-powered-by"):
        if leak in headers and headers[leak].strip():
            add(results, f"كشف معلومات: {leak}", "warn",
                f"الخادم يكشف: {headers[leak]}", 4,
                f"أزل أو أخفِ ترويسة {leak} لتقليل بصمة المعلومات.")

    # CORS
    acao = headers.get("access-control-allow-origin", "")
    if acao == "*":
        add(results, "إعداد CORS", "warn",
            "Access-Control-Allow-Origin: * (مفتوح للجميع)", 6,
            "قيّد CORS على النطاقات الموثوقة فقط بدل استخدام *.")


# ---------------------------------------------------------------------------
# فحص أعلام الكوكيز
# ---------------------------------------------------------------------------

def check_cookies(resp, results):
    cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, "getlist") else []
    if not cookies:
        raw = resp.headers.get("Set-Cookie")
        cookies = [raw] if raw else []

    if not cookies:
        add(results, "أعلام الكوكيز", "pass",
            "لا توجد كوكيز مُعيّنة في الصفحة الرئيسية.", 6)
        return

    for c in cookies:
        low = c.lower()
        cname = c.split("=")[0].strip()
        issues = []
        if "secure" not in low:
            issues.append("ينقص Secure")
        if "httponly" not in low:
            issues.append("ينقص HttpOnly")
        if "samesite" not in low:
            issues.append("ينقص SameSite")

        if issues:
            add(results, f"كوكيز: {cname}", "fail",
                "، ".join(issues), 6,
                "أضف الأعلام: Secure; HttpOnly; SameSite=Lax (أو Strict).")
        else:
            add(results, f"كوكيز: {cname}", "pass",
                "جميع الأعلام الأمنية موجودة.", 6)


# ---------------------------------------------------------------------------
# فحص security.txt
# ---------------------------------------------------------------------------

def check_security_txt(base, results):
    for path in ("/.well-known/security.txt", "/security.txt"):
        try:
            r = requests.get(base + path, timeout=8)
            if r.status_code == 200 and "contact" in r.text.lower():
                add(results, "ملف security.txt", "pass",
                    f"موجود في {path}", 4)
                return
        except Exception:
            pass
    add(results, "ملف security.txt", "warn",
        "غير موجود.", 4,
        "أضف /.well-known/security.txt يحدّد قناة للتبليغ عن الثغرات (RFC 9116).")


# ---------------------------------------------------------------------------
# التقييم والدرجة
# ---------------------------------------------------------------------------

def score(results):
    earned = sum(r["weight"] for r in results if r["status"] == "pass")
    earned += sum(r["weight"] * 0.5 for r in results if r["status"] == "warn")
    total = sum(r["weight"] for r in results)
    pct = round((earned / total) * 100) if total else 0

    if pct >= 90:   grade = "A"
    elif pct >= 80: grade = "B"
    elif pct >= 65: grade = "C"
    elif pct >= 50: grade = "D"
    else:           grade = "F"
    return pct, grade


# ---------------------------------------------------------------------------
# التقرير
# ---------------------------------------------------------------------------

def print_report(target, results, pct, grade):
    icons = {"pass": "[✓]", "warn": "[!]", "fail": "[✗]"}
    print("\n" + "=" * 60)
    print(f" تقرير تقييم الحماية — {target}")
    print(f" الدرجة: {grade}   ({pct}%)")
    print("=" * 60)
    for r in results:
        print(f"{icons[r['status']]} {r['name']}: {r['detail']}")
        if r["recommendation"]:
            print(f"      ↳ التوصية: {r['recommendation']}")
    print("=" * 60)

    fails = [r for r in results if r["status"] == "fail"]
    if fails:
        print(f"\n أولويات المعالجة ({len(fails)} بند حرج):")
        for r in fails:
            print(f"  • {r['name']} — {r['recommendation']}")


def html_report(target, results, pct, grade):
    color = {"pass": "#16a34a", "warn": "#d97706", "fail": "#dc2626"}
    label = {"pass": "سليم", "warn": "تنبيه", "fail": "خلل"}
    rows = ""
    for r in results:
        rec = f"<div class='rec'>التوصية: {r['recommendation']}</div>" if r["recommendation"] else ""
        rows += f"""<tr>
          <td><span class='pill' style='background:{color[r['status']]}'>{label[r['status']]}</span></td>
          <td><strong>{r['name']}</strong><br><span class='det'>{r['detail']}</span>{rec}</td>
        </tr>"""

    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>تقرير تقييم الحماية — {target}</title>
<style>
  body{{font-family:system-ui,'Segoe UI',Tahoma,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:32px}}
  .wrap{{max-width:820px;margin:auto}}
  h1{{font-size:20px;margin:0 0 4px}}
  .sub{{color:#94a3b8;font-size:14px;margin-bottom:24px}}
  .grade{{display:inline-block;font-size:44px;font-weight:800;padding:8px 28px;border-radius:14px;
    background:#1e293b;border:2px solid #334155}}
  .pct{{color:#94a3b8;font-size:15px;margin-inline-start:12px}}
  table{{width:100%;border-collapse:collapse;margin-top:24px}}
  td{{padding:12px 10px;border-bottom:1px solid #1e293b;vertical-align:top;font-size:14px}}
  .pill{{color:#fff;padding:3px 12px;border-radius:20px;font-size:12px;white-space:nowrap}}
  .det{{color:#94a3b8;font-size:13px}}
  .rec{{color:#fbbf24;font-size:13px;margin-top:6px}}
  .foot{{color:#64748b;font-size:12px;margin-top:28px;line-height:1.7}}
</style></head><body><div class="wrap">
  <h1>تقرير تقييم الوضع الأمني</h1>
  <div class="sub">الهدف: {target} — بتاريخ {datetime.date.today()}</div>
  <span class="grade">{grade}</span><span class="pct">{pct}% من معايير الحماية الأساسية</span>
  <table>{rows}</table>
  <div class="foot">
    فحص غير تدخّلي (passive) للإعدادات الدفاعية المكشوفة علناً فقط.
    لا يشمل فحص ثغرات نشطة (حقن، XSS، تجاوز مصادقة) — تلك تتطلب اختبار اختراق مصرّح به بأدوات مخصصة (OWASP ZAP / Burp Suite / Nessus) وضمن نطاق موثّق.
  </div>
</div></body></html>"""


# ---------------------------------------------------------------------------
# البرنامج الرئيسي
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="أداة تقييم الوضع الأمني (فحص غير تدخّلي)")
    ap.add_argument("url", help="رابط الموقع، مثال: https://example.com")
    ap.add_argument("--out", help="حفظ التقرير كملف HTML", default=None)
    args = ap.parse_args()

    parsed = urlparse(args.url if "://" in args.url else "https://" + args.url)
    hostname = parsed.hostname
    base = f"{parsed.scheme}://{parsed.netloc}"

    print(f"\nجارٍ فحص: {base} (فحص غير تدخّلي، قد يستغرق لحظات)...")
    results = []

    check_tls(hostname, results)
    check_http_redirect(hostname, results)

    try:
        resp = requests.get(base, timeout=12, allow_redirects=True)
        check_headers(resp, results)
        check_cookies(resp, results)
    except Exception as e:
        add(results, "الاتصال بالموقع", "fail",
            f"تعذّر الوصول للموقع: {e}", 20,
            "تأكد من صحة الرابط ومن أن الموقع متاح.")

    check_security_txt(base, results)

    pct, grade = score(results)
    print_report(base, results, pct, grade)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(html_report(base, results, pct, grade))
        print(f"\nتم حفظ التقرير: {args.out}")


if __name__ == "__main__":
    main()
