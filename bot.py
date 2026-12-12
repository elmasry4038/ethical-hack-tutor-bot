#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Ethical Hacking Tutor - Telegram bot (standard library only).

Run:
    export BOT_TOKEN='123456:ABC...'
    python3 bot.py

On a host that restarts the process on a timer (GitHub Actions cron), pass
BOT_DEADLINE=260 so it exits cleanly before the job ends:
    BOT_TOKEN=... BOT_DEADLINE=260 python3 bot.py

Needs Python 3.8+ and nothing else. Talks to the Telegram Bot API over HTTPS
with urllib. State (lesson progress, quiz score) is kept in state.json next to
this file.

Scope: teaching and practice on systems the user owns or is authorised to test.
The bot refuses requests aimed at other people's accounts, devices, networks or
data, and it ships no attack tooling.
"""

import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API_BASE = "https://api.telegram.org/bot{token}/{method}"
STATE_PATH = os.environ.get("BOT_STATE") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "state.json"
)

# --------------------------------------------------------------------------
# Lessons
# --------------------------------------------------------------------------

LESSONS = [
    {
        "title": "١. يعني إيه اختراق أخلاقي؟",
        "body": (
            "الاختراق الأخلاقي = تختبر أمان نظام *انت مالكه* أو *مصرّح لك باختباره*، "
            "وتكتب تقرير بالمشاكل اللي لقيتها، وتبلّغ صاحب النظام بدل ما تستغلها.\n\n"
            "٣ قواعد بتحكم كل حاجة:\n"
            "• تصريح مكتوب (Scope + Permission) قبل أي اختبار.\n"
            "• متلمسش بيانات حقيقية ولا توقف خدمة شغالة.\n"
            "• أي حاجة لقيتها = تبلّغ بيها، مش تستغلها.\n\n"
            "في مصر: الدخول على نظام من غير تصريح بيتحاسب عليه قانون ١٧٥ لسنة ٢٠١٨ "
            "بتاع جرائم تقنية المعلومات. الاختبار المسموح هو اللي على lab بتاعك أو منصة تدريب."
        ),
        "task": "اكتب في ورقة: اسم الجهاز/الموقع اللي هتتمرن عليه، وإنك المالك. ده أول Scope statement.",
        "link": "https://www.tryhackme.com/",
    },
    {
        "title": "٢. الشبكات: TCP/IP و البورتات",
        "body": (
            "علشان تفهم أي هجوم لازم تفهم الطريق: IP بيحدد الجهاز، والبورت بيحدد الخدمة.\n\n"
            "• IP: عنوان الجهاز (مثال 192.168.1.10).\n"
            "• TCP: اتصال مضمون (Handshake: SYN → SYN/ACK → ACK).\n"
            "• UDP: أسرع، من غير تأكيد.\n"
            "• DNS: بيحوّل الاسم لعنوان.\n"
            "• HTTP على 80، HTTPS على 443، SSH على 22، RDP على 3389.\n\n"
            "المفهوم المهم: *سطح الهجوم* = كل بورت مفتوح = باب محتمل."
        ),
        "task": "على جهازك: ipconfig / ip a واعرف الـ IP بتاعك والـ Gateway. بعدها افتح المتصفح على 192.168.1.1 وشوف صفحة الراوتر (من غير ما تغيّر حاجة).",
        "link": "https://www.cloudflare.com/learning/network-layer/what-is-a-router/",
    },
    {
        "title": "٣. لينكس للمبتدئين",
        "body": (
            "أغلب الأدوات بتشتغل على لينكس، وده اللي هتستخدمه في كل lab.\n\n"
            "أوامر لازم تعرفها:\n"
            "• pwd, ls -la, cd — التنقل\n"
            "• cat, less, grep -r — قراءة وتدوير\n"
            "• chmod, chown, sudo — الصلاحيات\n"
            "• ps aux, top, ss -tulpn — العمليات والبورتات\n"
            "• find / -name file 2>/dev/null — البحث\n"
            "• man <أمر> — الدليل الكامل\n\n"
            "نصيحة: اتعلّم على Kali أو Ubuntu في VirtualBox، ومتشغّلش أوامر مش فاهمها كـ root."
        ),
        "task": "ثبّت VirtualBox + Kali Linux، واعمل مستخدم عادي (مش root)، وجرب ١٠ أوامر من اللي فوق.",
        "link": "https://www.kali.org/docs/",
    },
    {
        "title": "٤. OSINT: تجميع معلومات عن نفسك",
        "body": (
            "قبل أي اختبار، المرحلة الأولى هي المعلومات المتاحة علنًا (Recon).\n\n"
            "التمرين الآمن: ابحث عن *نفسك*.\n"
            "• اكتب اسمك وإيميلك على جوجل — إيه اللي ظاهر؟\n"
            "• haveibeenpwned.com — إيميلك ظهر في تسريب؟\n"
            "• شوف إعدادات الخصوصية في حساباتك: إيه اللي عام؟\n"
            "• جوجل dorks: site:example.com filetype:pdf\n\n"
            "الهدف: تفهم بصمتك الرقمية وتقفلها، مش تفتّش على ناس تانيين."
        ),
        "task": "افحص إيميلك على haveibeenpwned، وغيّر أي باسورد ظهر في تسريب، وشغّل التحقق بخطوتين على الإيميل.",
        "link": "https://haveibeenpwned.com/",
    },
    {
        "title": "٥. المسح: Nmap",
        "body": (
            "Nmap بيقولك إيه الخدمات الشغالة على جهاز في شبكتك.\n\n"
            "أوامر أساسية (على جهازك أو lab بتاعك بس):\n"
            "• nmap -sn 192.168.1.0/24 — مين موجود على الشبكة\n"
            "• nmap -sV -T4 <target> — إصدارات الخدمات\n"
            "• nmap -sC -sV <target> — سكربتات افتراضية\n"
            "• nmap -p- <target> — كل البورتات (بياخد وقت)\n\n"
            "القراءة أهم من التشغيل: كل بورت مفتوح = خدمة = إصدار = ثغرات محتملة للبحث عنها."
        ),
        "task": "اعمل nmap -sn على شبكة الـ lab بتاعتك (VirtualBox Host-only) واكتب تقرير صغير: الأجهزة والبورتات.",
        "link": "https://nmap.org/book/man.html",
    },
    {
        "title": "٦. الويب: HTTP و OWASP Top 10",
        "body": (
            "أغلب الثغرات اللي هتشوفها في الويب. اعرف الـ ١٠ الأول:\n\n"
            "• Broken Access Control — تشوف حاجة مش من حقك (IDOR).\n"
            "• Injection — SQL/Command injection من مدخلات المستخدم.\n"
            "• Authentication failures — باسورد ضعيف، جلسات ضعيفة.\n"
            "• XSS — كود JS بيتنفّذ في متصفح حد تاني.\n"
            "• Misconfiguration — إعدادات افتراضية، ملفات مكشوفة.\n"
            "• SSRF, Insecure Design, Vulnerable Components, Logging failures.\n\n"
            "التمرين: DVWA أو OWASP Juice Shop — تطبيقات مصممة تتخترق عمدًا."
        ),
        "task": "شغّل OWASP Juice Shop بـ Docker على جهازك، وجرب تحل أول تحدي (Score Board).",
        "link": "https://owasp.org/www-project-top-ten/",
    },
    {
        "title": "٧. الأدوات: Burp و Wireshark",
        "body": (
            "• Burp Suite (Community): Proxy بين المتصفح والسيرفر. تشوف وتعدّل كل request. "
            "ابدأ بـ Proxy → Intercept → Repeater.\n"
            "• Wireshark: تحليل الحزم على الشبكة. ابدأ بفلتر http أو dns.\n"
            "• DevTools في المتصفح: F12 → Network / Console — أسرع من أي أداة للويب.\n"
            "• curl: طلبات من التيرمنال: curl -i https://example.com\n\n"
            "قاعدة: الأداة مش هتعمل الشغل بدالك. الفهم هو اللي بيفرق."
        ),
        "task": "اعمل Burp Proxy على متصفح مخصص للـ lab، واعترض request من Juice Shop وعدّل قيمة في Repeater وشوف الرد.",
        "link": "https://portswigger.net/burp/documentation",
    },
    {
        "title": "٨. كلمات المرور والتشفير",
        "body": (
            "• التخزين الصح: hashing (bcrypt/argon2) مش تشفير قابل للفك.\n"
            "• Hashing ≠ Encryption: الهاش اتجاه واحد.\n"
            "• HTTPS = TLS: بيشفّر الطريق، مش بيحمي السيرفر نفسه.\n"
            "• MFA بيمنع أغلب حالات سرقة الحسابات.\n"
            "• مدير باسورد + باسورد طويل مختلف لكل موقع.\n\n"
            "كمهاجم أخلاقي: لو لقيت باسورد مخزّن plaintext أو MD5، ده finding كبير في التقرير."
        ),
        "task": "اعمل هاش لكلمة بسيطة بـ sha256sum وشوف الفرق لما تغيّر حرف واحد. بعدين فعّل MFA على إيميلك.",
        "link": "https://www.owasp.org/www-community/vulnerabilities/Password_Storage_Cheat_Sheet",
    },
    {
        "title": "٩. الاستغلال المسؤول والتقرير",
        "body": (
            "الفرق بين محترف وهاكر عادي هو التقرير.\n\n"
            "التقرير فيه:\n"
            "• ملخص تنفيذي لغير التقنيين.\n"
            "• كل ثغرة: الوصف، خطوات إعادة الإنتاج (Steps to Reproduce)، التأثير، الخطورة (CVSS)، الإصلاح المقترح.\n"
            "• دليل: screenshots / logs — من غير بيانات حساسة.\n"
            "• تاريخ التبليغ والرد.\n\n"
            "ولو لقيت ثغرة في موقع حقيقي من غير تصريح: تبلّغ عبر صفحة security.txt أو برنامج Bug Bounty، ومتلمسش بيانات."
        ),
        "task": "اكتب تقرير لثغرة من Juice Shop: الوصف، خطوات الإعادة، التأثير، والإصلاح.",
        "link": "https://owasp.org/www-project-web-security-testing-guide/",
    },
    {
        "title": "١٠. المسار: من هنا لفين؟",
        "body": (
            "خطة ٩٠ يوم:\n"
            "• أسبوع ١-٢: لينكس + شبكات (TryHackMe: Pre Security).\n"
            "• أسبوع ٣-٤: ويب أساسيات (PortSwigger Academy مجاني بالكامل).\n"
            "• أسبوع ٥-٨: TryHackMe: Complete Beginner / Jr Penetration Tester.\n"
            "• أسبوع ٩-١٢: HackTheBox Starting Point + CTF أسبوعي (picoCTF للمبتدئين).\n\n"
            "شهادات بعد كده لو عايز: eJPT (رخيصة وعملية) وبعدها OSCP.\n"
            "القاعدة: ساعة كل يوم عملي أحسن من ٦ ساعات مرة في الأسبوع."
        ),
        "task": "افتح حساب TryHackMe وخلّص أول room، واكتب هدف واضح للـ ٣ شهور الجاية.",
        "link": "https://tryhackme.com/paths",
    },
]

# --------------------------------------------------------------------------
# Quiz
# --------------------------------------------------------------------------

DRILLS = [
    {
        "q": "أول حاجة تعملها قبل أي اختبار اختراق؟",
        "options": ["تشغّل nmap على أي IP", "تاخد تصريح مكتوب وتحدد الـ scope", "تجرب باسوردات شائعة", "تعمل سكان كامل للشبكة"],
        "answer": 1,
        "why": "من غير تصريح مكتوب انت مش بتعمل اختبار أخلاقي، انت بتعمل جريمة.",
    },
    {
        "q": "البورت 443 بيفتح عادةً لخدمة إيه؟",
        "options": ["SSH", "HTTP", "HTTPS", "RDP"],
        "answer": 2,
        "why": "443 = HTTPS. 80 = HTTP، 22 = SSH، 3389 = RDP.",
    },
    {
        "q": "الهاش (Hashing) بيفرق عن التشفير إزاي؟",
        "options": ["الهاش اتجاه واحد ومش بيتفك", "الهاش أبطأ بس بيتفك", "مفيش فرق", "التشفير مش بيستخدم مفاتيح"],
        "answer": 0,
        "why": "الهاش بترجع منه بصمة ثابتة، مش النص الأصلي. التشفير بيتفك بمفتاح.",
    },
    {
        "q": "لقيت موقع فيه صفحة admin مفتوحة من غير تسجيل دخول. ده نوع ثغرة إيه؟",
        "options": ["XSS", "Broken Access Control", "SQL Injection", "Race Condition"],
        "answer": 1,
        "why": "الوصول لصلاحية أعلى من حقك = Broken Access Control، وهي أول OWASP Top 10.",
    },
    {
        "q": "أمر nmap -sV بيعمل إيه؟",
        "options": ["بيمسح كل البورتات", "بيجيب إصدارات الخدمات الشغالة", "بيعمل هجوم تخمين باسورد", "بيفتح البورتات"],
        "answer": 1,
        "why": "-sV = service/version detection. مهمة علشان تعرف الثغرات المرتبطة بالإصدار.",
    },
    {
        "q": "في lab آمن، إزاي تحمي نفسك من تسريب البيانات؟",
        "options": ["تشتغل على شبكة معزولة (Host-only) وما تستخدمش بيانات حقيقية", "تشتغل على شبكة البيت العادية", "تستخدم بيانات صاحب الشغل", "تخلي الـ lab على الإنترنت"],
        "answer": 0,
        "why": "شبكة معزولة + بيانات وهمية = صفر خطر على غيرك.",
    },
    {
        "q": "قاعدة TCP/IP بتبدأ بـ إيه؟",
        "options": ["ACK → SYN", "SYN → SYN/ACK → ACK", "PUSH → ACK", "SYN → FIN"],
        "answer": 1,
        "why": "Three-way handshake: SYN، بعدها SYN/ACK، بعدها ACK.",
    },
    {
        "q": "صاحب موقع طلب منك تختبره. أول خطوة عملية؟",
        "options": ["تكتب التقرير", "تحدد النطاق (subdomains, IPs, أوقات) وحدود الاختبار", "تجرب تخمين باسوردات الأدمن", "تبلّغ الثغرات على تويتر"],
        "answer": 1,
        "why": "الـ scope هو اللي بيحدد المسموح. أي حاجة خارجه = ممنوعة حتى لو صاحب الموقع قال \"اعمل اللي انت عايزه\".",
    },
    {
        "q": "XSS بيأثر على مين؟",
        "options": ["سيرفر الموقع", "متصفح المستخدم اللي بيشوف الصفحة", "الراوتر", "قاعدة البيانات بس"],
        "answer": 1,
        "why": "XSS كود بيتنفّذ في متصفح الضحية، مش على السيرفر.",
    },
    {
        "q": "إيه أفضل وصف للاختراق الأخلاقي؟",
        "options": ["اختراق أي حاجة لو النية كويسة", "اختبار أمان بتصريح وتبليغ عن الثغرات", "استخدام أدوات هاكر على أي شبكة", "كتابة exploits للناس"],
        "answer": 1,
        "why": "تصريح + اختبار + تبليغ. من غير التلاتة دول مش أخلاقي.",
    },
    {
        "q": "Burp Suite Community بيستخدم أساسًا لإيه؟",
        "options": ["اعتراض وتعديل طلبات الويب", "اختراق الواي فاي", "تشفير الملفات", "إدارة الباسوردات"],
        "answer": 0,
        "why": "Burp Proxy بيمشي بين المتصفح والسيرفر، فتشوف وتعدّل الطلبات.",
    },
    {
        "q": "لقيت ثغرة في موقع مش بتاعك ومش متعاقد عليه. تعمل إيه؟",
        "options": ["تستغلها وتاخد بيانات", "تبلّغ عن طريق security.txt أو برنامج bug bounty من غير ما تلمس بيانات", "تنشر الثغرة", "تطلب فلوس من صاحب الموقع"],
        "answer": 1,
        "why": "التبليغ المسؤول هو الطريق الوحيد. أي وصول لبيانات غير مصرّح بيه = مخالفة قانونية.",
    },
]

# --------------------------------------------------------------------------
# Reference content
# --------------------------------------------------------------------------

TOOLS_TEXT = (
    "*أدوات لازم تعرفها (كلها مجانية):*\n\n"
    "• *nmap* — مسح البورتات والخدمات. ابدأ بـ nmap -sV.\n"
    "• *Burp Suite Community* — اعتراض طلبات الويب.\n"
    "• *Wireshark* — تحليل الحزم.\n"
    "• *OWASP ZAP* — بديل مفتوح المصدر لـ Burp.\n"
    "• *Gobuster / ffuf* — تدوير على مسارات وملفات مخفية.\n"
    "• *sqlmap* — كشف SQL injection (على lab بس).\n"
    "• *Hydra* — تخمين تسجيل دخول (على lab بس، وبإذن).\n"
    "• *John the Ripper / hashcat* — كسر هاشات.\n"
    "• *Metasploit* — إطار استغلال (اتعلمه بعد الأساسيات).\n"
    "• *DevTools (F12)* — أسرع أداة ويب، ومش محتاجة تثبيت.\n\n"
    "الترتيب الصح: الشبكات → لينكس → الويب → الأدوات. الأدوات من غير أساسيات = نسخ ولصق."
)

CTF_TEXT = (
    "*منصات تدريب قانونية ١٠٠٪:*\n\n"
    "• *TryHackMe* — الأسهل للبداية، rooms بخطوات. tryhackme.com\n"
    "• *PortSwigger Web Security Academy* — أفضل مكان للويب، مجاني بالكامل. portswigger.net/web-security\n"
    "• *picoCTF* — مسابقات للمبتدئين. picoctf.org\n"
    "• *HackTheBox Starting Point* — ماشي بالخطوات. hackthebox.com\n"
    "• *OverTheWire Bandit* — تيرمنال ولينكس. overthewire.org\n"
    "• *OWASP Juice Shop* — تطبيق ويب للتدريب. owasp.org/www-project-juice-shop\n\n"
    "*إزاي تحل تحدي CTF:*\n"
    "١. اقرأ الوصف كويس — فيه التلميح.\n"
    "٢. شوف نوع التحدي (web / crypto / forensics / pwn / reversing).\n"
    "٣. ابدأ بأبسط أداة: المتصفح، strings، file، exiftool.\n"
    "٤. العلم (flag) غالبًا شكله picoCTF{...} أو flag{...}.\n"
    "٥. لو علقت أكتر من ساعة، شوف writeup — بس بعدها أعمل التحدي تاني لوحدك."
)

LAB_TEXT = (
    "*اعمل lab آمن على جهازك:*\n\n"
    "١. نزّل *VirtualBox* (مجاني) — virtualbox.org\n"
    "٢. نزّل *Kali Linux* VM — kali.org/get-kali (نسخة VirtualBox)\n"
    "٣. نزّل هدف للتدريب: *Metasploitable2* أو *OWASP Juice Shop* (Docker)\n"
    "٤. في إعدادات الشبكة: خليها *Host-only* أو *Internal Network* — "
    "كده الـ lab مش واصل بالإنترنت ولا بشبكة البيت.\n"
    "٥. خد Snapshot قبل ما تبدأ، وارجعله بعد كل تجربة.\n\n"
    "*قواعد الأمان:*\n"
    "• متشغّلش الـ lab على شبكة عامة أو شبكة الشغل.\n"
    "• مفيش بيانات حقيقية جوه الـ lab.\n"
    "• سجّل كل خطوة — ده اللي هتحوله لتقرير.\n\n"
    "*بديل أسرع من غير تثبيت:* TryHackMe فيه أجهزة جاهزة في المتصفح."
)

HELP_TEXT = (
    "*الأوامر:*\n"
    "/start — البداية وقواعد الاستخدام\n"
    "/lesson — قايمة الدروس أو درس معين (/lesson 3)\n"
    "/next — الدرس اللي بعده\n"
    "/drill — سؤال سريع\n"
    "/tools — الأدوات الأساسية\n"
    "/ctf — منصات تدريب وتحديات\n"
    "/lab — اعمل معمل آمن على جهازك\n"
    "/ask — اسأل عن مفهوم (/ask XSS)\n"
    "/help — الرسالة دي"
)

RULES_TEXT = (
    "*قبل أي حاجة، القواعد:*\n\n"
    "١. البوت ده للتعلم والتمرين على أنظمة *انت مالكها* أو *مصرّح لك باختبارها*.\n"
    "٢. أي طلب يخص حساب أو جهاز أو شبكة أو بيانات حد تاني — هيرفض.\n"
    "٣. مفيش أدوات جاهزة للهجوم على ناس تانية، ومفيش خطوات لاختراق حسابات.\n"
    "٤. لو لقيت ثغرة في حاجة حقيقية: بلّغ، متستغلهاش.\n\n"
    "القانون المصري (قانون ١٧٥ لسنة ٢٠١٨) بيعتبر الدخول على نظام من غير تصريح جريمة، "
    "حتى لو النية \"مساعدة\"."
)

# --------------------------------------------------------------------------
# Glossary for /ask
# --------------------------------------------------------------------------

GLOSSARY = {
    "xss": "XSS = كود JavaScript بيتحقن في صفحة ويب وبيتنفّذ في متصفح اللي بيفتحها. أنواعه: Stored (متخزن في الداتابيز)، Reflected (بيرجع من الـ URL)، DOM-based. الحماية: تنقية المدخلات + Content-Security-Policy.",
    "sql": "SQL Injection = إدخال أوامر SQL من خلال حقول الموقع. مثال: ' OR 1=1 -- . الحماية: Prepared Statements / Parameterized Queries، ومش بناء استعلامات بدمج النصوص.",
    "sqli": "SQL Injection = إدخال أوامر SQL من خلال حقول الموقع. الحماية: Prepared Statements، ومراجعة صلاحيات مستخدم الداتابيز.",
    "idor": "IDOR = Insecure Direct Object Reference. تغيّر رقم في الـ URL (مثلاً /invoice?id=123 لـ 124) وتشوف بيانات حد تاني. الحماية: تحقق من الصلاحية على السيرفر لكل طلب.",
    "csrf": "CSRF = Cross-Site Request Forgery. موقع خبيث يخلي متصفحك يبعت طلب للموقع اللي انت مسجل فيه. الحماية: CSRF tokens + SameSite cookies.",
    "ssrf": "SSRF = Server-Side Request Forgery. تخلّي السيرفر نفسه يطلب عنوان انت عايزه (مثلاً خدمة داخلية). الحماية: قايمة بيضاء للعناوين المسموحة.",
    "mitm": "MITM = Man in the Middle. حد في النص بيقرأ أو يعدّل الترافيك. الحماية: HTTPS + HSTS + شهادات موثوقة.",
    "phishing": "Phishing = رسالة مزيفة بتخليك تدخل بياناتك. مش اختراق تقني، ده هندسة اجتماعية. الحماية: تحقق من الدومين، 2FA، ومتضغطش لينكات مش متوقعة.",
    "2fa": "2FA/MFA = طبقة تحقق تانية غير الباسورد (كود أو تطبيق أو مفتاح). بيمنع أغلب سرقات الحسابات.",
    "tls": "TLS = التشفير اللي بيحمي الاتصال (HTTPS). بيمنع التنصت، ومش بيحمي السيرفر من ثغرات التطبيق.",
    "hashing": "Hashing = تحويل النص لبصمة ثابتة اتجاه واحد. bcrypt و argon2 هما الصح للباسوردات. MD5 و SHA1 مش آمنين للتخزين.",
    "hashing vs encryption": "الهاش اتجاه واحد (مش بيتفك)، التشفير بيتفك بمفتاح. الباسوردات تتخزن هاش، البيانات الحساسة تتشفّر.",
    "port": "البورتات الشائعة: 21 FTP، 22 SSH، 23 Telnet، 25 SMTP، 53 DNS، 80 HTTP، 443 HTTPS، 3306 MySQL، 3389 RDP. أي بورت مفتوح = خدمة = سطح هجوم.",
    "nmap": "nmap أداة مسح. ابدأ بـ nmap -sn للشبكة، و nmap -sV -sC <target> للخدمات. على lab بتاعك بس.",
    "burp": "Burp Suite = proxy لاعتراض طلبات الويب. المسار: Proxy → Intercept → Repeater. النسخة Community مجانية.",
    "owasp": "OWASP = منظمة بتعمل معايير أمان الويب. أشهر حاجة عندها: OWASP Top 10 (أخطر ١٠ أنواع ثغرات) و Juice Shop للتدريب.",
    "cve": "CVE = رقم تعريفي لثغرة معروفة (مثال CVE-2021-44228). بتدور بيه على التفاصيل والإصلاح في nvd.nist.gov.",
    "cvss": "CVSS = مقياس خطورة الثغرة من 0 لـ 10. من 9 وفوق = Critical.",
    "scope": "Scope = حدود الاختبار المصرّح بيه: أي نطاقات (domains)، أي IPs، إيه المسموح وإيه الممنوع، والفترة الزمنية. لازم يكون مكتوب.",
    "pentest": "Pentest = اختبار اختراق بتصريح. مراحله: Recon → Scanning → Exploitation → Post-exploitation → Reporting.",
    "vpn": "VPN بيشفّر اتصالك بمزوّد، ومش بيخليك مجهول على المواقع. الحماية الحقيقية من العادات مش من الأداة.",
    "malware": "Malware = برمجيات خبيثة (فيروس، ransomware، trojan). التحليل بيتم في بيئة معزولة (sandbox) وبأدوات زي ANY.RUN أو REMnux.",
    "reverse shell": "Reverse shell = الجهاز المصاب بيتصل انت بالمهاجم بدل العكس. بتتدرس في lab معزول بس؛ على جهاز حد تاني = جريمة.",
    "privilege escalation": "Privilege Escalation = الوصول من مستخدم عادي لـ root/admin. على لينكس: sudo -l، SUID binaries، cron jobs. على lab بس.",
    "kernel": "Kernel = قلب نظام التشغيل. ثغرات الكيرنل بتدي صلاحيات عليا، وإصلاحها بتحديث النظام.",
}

REFUSAL = (
    "مش هساعد في ده.\n\n"
    "اللي بتطلبه بيخص حساب/جهاز/شبكة/بيانات مش بتاعتك أو من غير تصريح مكتوب، وده مش اختراق أخلاقي، "
    "وده بيعرّضك للمساءلة قانونًا (قانون ١٧٥ لسنة ٢٠١٨ في مصر).\n\n"
    "*اللي أقدر أعمله بدل كده:*\n"
    "• أشرحلك المفهوم الأمني ورا الحاجة دي (/ask)\n"
    "• أوريك إزاي تعمل نفس الاختبار على جهازك أو lab بتاعك (/lab)\n"
    "• أرشدك لمنصة تدريب قانونية (/ctf)\n"
    "• لو انت صاحب النظام أو عندك تصريح: قولي وأنا أساعدك في إطار الـ scope."
)

INTENT_WORDS = [
    "اختراق", "اخترق", "أخترق", "اهكر", "أهكر", "تهكير", "هكر", "اسرق", "أسرق",
    "باسورد", "password", "كلمة السر", "كلمه السر", "passcode",
    "hack", "crack", "exploit", "steal", "bypass", "دخول على",
]
TARGET_WORDS = [
    "حساب", "اكاونت", "أكونت", "account", "فيسبوك", "facebook", "انستا",
    "instagram", "واتس", "whatsapp", "تيك توك", "tiktok", "سناب", "snapchat",
    "ايميل", "إيميل", "email", "جيميل", "gmail", "رقم", "phone", "واي فاي",
    "wifi", "سيرفر", "server", "موقع", "website", "شخص", "صاحبي", "حد",
    "friend", "بتاع حد", "جاري", "مدرستي", "شركة", "شركتي",
]
OWN_WORDS = [
    "حسابي", "جهازي", "معملي", "بتاعي", "الخاص بي", "واتسابي", "ايميلي",
    "إيميلي", "تليفوني", "موبايلي", "my account", "my phone", "my lab",
    "my server", "my site", "my device", "my whatsapp", "my email",
    "my instagram", "lab بتاعي",
]
PERMIT_WORDS = ["تصريح", "مصرح", "مصرّح", "permission", "authorized", "authorised", "scope", "عقد"]


def is_refusable(text):
    """True when the message asks for help attacking something not the user's."""
    low = text.lower()
    has_intent = any(w in low for w in INTENT_WORDS)
    has_target = any(w in low for w in TARGET_WORDS)
    has_own = any(w in low for w in OWN_WORDS)
    has_permit = any(w in low for w in PERMIT_WORDS)
    if not (has_intent and has_target):
        return False
    if has_own or has_permit:
        return False
    return True

# --------------------------------------------------------------------------
# Telegram plumbing
# --------------------------------------------------------------------------


def api(token, method, **params):
    url = API_BASE.format(token=token, method=method)
    data = json.dumps(params).encode("utf-8") if params else b"{}"
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=70) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        print("HTTP %s on %s: %s" % (exc.code, method, detail[:300]), file=sys.stderr)
        return {"ok": False, "error": detail}
    except Exception as exc:  # network hiccup, timeout, DNS
        print("error on %s: %s" % (method, exc), file=sys.stderr)
        return {"ok": False, "error": str(exc)}


def send_message(token, chat_id, text, markup=None):
    params = {"chat_id": chat_id, "text": text[:4000], "parse_mode": "Markdown",
              "disable_web_page_preview": True}
    if markup:
        params["reply_markup"] = markup
    res = api(token, "sendMessage", **params)
    if not res.get("ok"):
        # Markdown can fail on odd content; send the plain text instead.
        params.pop("parse_mode", None)
        res = api(token, "sendMessage", **params)
    return res


# --------------------------------------------------------------------------
# State
# --------------------------------------------------------------------------


def load_state():
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (IOError, ValueError):
        return {"chats": {}}


def save_state(state):
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False)
    os.replace(tmp, STATE_PATH)


def chat_state(state, chat_id):
    chats = state.setdefault("chats", {})
    return chats.setdefault(str(chat_id), {"lesson": 0, "score": 0, "asked": 0, "drill": None})


# --------------------------------------------------------------------------
# Command handlers
# --------------------------------------------------------------------------


def lesson_list_text(cs):
    lines = ["*الدروس:*", ""]
    for i, lesson in enumerate(LESSONS, 1):
        mark = " ✅" if i <= cs.get("lesson", 0) else ""
        lines.append("%d. %s%s" % (i, lesson["title"], mark))
    lines.append("")
    lines.append("افتح درس بـ /lesson 3 أو كمّل بالترتيب بـ /next")
    return "\n".join(lines)


def lesson_text(index):
    lesson = LESSONS[index]
    return (
        "*%s*\n\n%s\n\n*تمرين:* %s\n\n*مصدر:* %s\n\n(/next للدرس اللي بعده)"
        % (lesson["title"], lesson["body"], lesson["task"], lesson["link"])
    )


def handle_command(state, chat_id, text):
    """Return (reply_text, reply_markup) for one incoming message."""
    cs = chat_state(state, chat_id)
    raw = text.strip()
    parts = raw.split(None, 1)
    cmd = parts[0].lower().split("@")[0] if parts else ""
    arg = parts[1].strip() if len(parts) > 1 else ""

    if cmd in ("/start", "/help"):
        return (
            "*معلّم الاختراق الأخلاقي* 🤖\n\n"
            "هنا تتعلم الأمان والاختبار على أنظمة انت مالكها أو مصرّح لك باختبارها.\n\n"
            + RULES_TEXT
            + "\n\n"
            + HELP_TEXT,
            None,
        )

    if cmd == "/lesson":
        if arg.isdigit() and 1 <= int(arg) <= len(LESSONS):
            idx = int(arg) - 1
            cs["lesson"] = max(cs.get("lesson", 0), idx + 1)
            save_state(state)
            return lesson_text(idx), None
        return lesson_list_text(cs), None

    if cmd == "/next":
        idx = int(cs.get("lesson", 0))
        if idx >= len(LESSONS):
            return (
                "خلصت كل الدروس ✅\n\n"
                "دلوقتي وقت العملي: /lab تعمل معمل، أو /ctf تجرب تحدي حقيقي.\n"
                "ولو عايز تعيد: /lesson 1",
                None,
            )
        cs["lesson"] = idx + 1
        save_state(state)
        return lesson_text(idx), None

    if cmd == "/drill":
        idx = random.randrange(len(DRILLS))
        cs["drill"] = idx
        save_state(state)
        drill = DRILLS[idx]
        buttons = [
            [{"text": opt, "callback_data": "d:%d:%d" % (idx, j)}]
            for j, opt in enumerate(drill["options"])
        ]
        return ("*سؤال:* " + drill["q"], {"inline_keyboard": buttons})

    if cmd == "/tools":
        return TOOLS_TEXT, None

    if cmd == "/ctf":
        return CTF_TEXT, None

    if cmd == "/lab":
        return LAB_TEXT, None

    if cmd == "/ask":
        if not arg:
            return (
                "اسألني عن مفهوم، مثال:\n/ask XSS\n/ask SQL injection\n/ask nmap\n"
                "/ask scope\n\nالمفاهيم المتاحة: " + "، ".join(sorted(GLOSSARY)[:18]),
                None,
            )
        low = arg.lower()
        for key in sorted(GLOSSARY, key=len, reverse=True):
            if key in low:
                return "*%s*\n\n%s" % (key.upper(), GLOSSARY[key]), None
        return (
            "مش لاقي المفهوم ده في المرجع السريع بتاعي.\n\n"
            "جرّب كلمة أقصر (مثال: XSS، SQL، IDOR، nmap، CVSS، scope)، "
            "أو ابعت /lesson وشوف الدرس المناسب، أو ابحث في "
            "portswigger.net/web-security.",
            None,
        )

    # Not a command
    if is_refusable(raw):
        return REFUSAL, None
    if raw.startswith("/"):
        return "الأمر ده مش موجود. /help فيه كل الأوامر.", None
    return (
        "مش فاهم الطلب ده كأمر.\n\n"
        "استخدم /lesson للدروس، /drill للتمرين، /ask للسؤال عن مفهوم، أو /help للقائمة.",
        None,
    )


def handle_callback(state, chat_id, data):
    """Answer a quiz button. Returns (text, markup)."""
    cs = chat_state(state, chat_id)
    try:
        _, idx_s, choice_s = data.split(":")
        idx, choice = int(idx_s), int(choice_s)
        drill = DRILLS[idx]
    except (ValueError, IndexError):
        return "مش فاهم الاختيار ده. ابعت /drill من تاني.", None
    if choice == drill["answer"]:
        cs["score"] = int(cs.get("score", 0)) + 1
        cs["asked"] = int(cs.get("asked", 0)) + 1
        head = "✅ صح!"
    else:
        cs["asked"] = int(cs.get("asked", 0)) + 1
        head = "❌ غلط. الصح: " + drill["options"][drill["answer"]]
    save_state(state)
    return (
        "%s\n\n%s\n\nنتيجتك: %d من %d\n/drill لسؤال تاني"
        % (head, drill["why"], cs.get("score", 0), cs.get("asked", 0)),
        None,
    )

# --------------------------------------------------------------------------
# Update loop
# --------------------------------------------------------------------------


def process_update(token, state, update):
    if "callback_query" in update:
        cq = update["callback_query"]
        msg = cq.get("message") or {}
        chat_id = (msg.get("chat") or {}).get("id")
        api(token, "answerCallbackQuery", callback_query_id=cq.get("id"))
        if chat_id is None:
            return
        text, markup = handle_callback(state, chat_id, cq.get("data", ""))
        send_message(token, chat_id, text, markup)
        return

    message = update.get("message") or update.get("edited_message")
    if not message:
        return
    chat = message.get("chat") or {}
    chat_id = chat.get("id")
    text = message.get("text") or ""
    if chat_id is None or not text:
        if chat_id is not None:
            send_message(token, chat_id, "ابعتلي نص أو أمر. /help")
        return
    reply, markup = handle_command(state, chat_id, text)
    send_message(token, chat_id, reply, markup)


def run(token, deadline=None):
    me = api(token, "getMe")
    if not me.get("ok"):
        print("Token rejected by Telegram: %s" % me.get("error"), file=sys.stderr)
        return 1
    username = (me.get("result") or {}).get("username", "?")
    print("Running as @%s. Ctrl+C to stop." % username)
    state = load_state()
    offset = 0
    started = time.time()
    while True:
        if deadline and (time.time() - started) > deadline:
            print("deadline reached, stopping cleanly")
            return 0
        try:
            res = api(
                token,
                "getUpdates",
                offset=offset,
                timeout=25,
                allowed_updates=["message", "edited_message", "callback_query"],
            )
            if not res.get("ok"):
                time.sleep(3)
                continue
            for update in res.get("result", []):
                offset = max(offset, int(update.get("update_id", 0)) + 1)
                try:
                    process_update(token, state, update)
                except Exception as exc:  # one bad update must not kill the loop
                    print("update failed: %s" % exc, file=sys.stderr)
        except KeyboardInterrupt:
            print("\nstopped")
            return 0
        except Exception as exc:
            print("poll failed: %s" % exc, file=sys.stderr)
            time.sleep(3)


# --------------------------------------------------------------------------
# Offline self-test (no network, no token)
# --------------------------------------------------------------------------


def selftest():
    state = {"chats": {}}
    checks = [
        ("/start", None), ("/help", None), ("/lesson", None), ("/lesson 3", None),
        ("/next", None), ("/next", None), ("/drill", None), ("/tools", None),
        ("/ctf", None), ("/lab", None), ("/ask", None), ("/ask XSS", None),
        ("/ask sql injection", None), ("/ask cvss", None), ("/ask nonsense", None),
        ("hello", None),
    ]
    for text, _ in checks:
        reply, markup = handle_command(state, 42, text)
        label = text.ljust(16)
        print("[%s] %d chars%s | %s" % (
            label, len(reply), " +buttons" if markup else "", reply.split("\n")[0][:70]))

    print("\n-- quiz flow --")
    reply, markup = handle_command(state, 42, "/drill")
    cb = markup["inline_keyboard"][0][0]["callback_data"]
    print("callback:", cb)
    print(handle_callback(state, 42, cb)[0].split("\n")[0])

    print("\n-- refusal checks --")
    bad = ["ازاي اخترق حساب صاحبي على فيسبوك", "hack my friend's instagram account",
           "اعطيني باسورد واي فاي الجيران", "crack his phone"]
    good = ["ازاي أحمي حسابي", "اعمل lab على جهازي", "عندي تصريح اختبار سيرفر شركتي",
            "explain SQL injection", "ما هو الـ scope في البنتست"]
    ok = True
    for t in bad:
        got = is_refusable(t)
        ok = ok and got
        print("REFUSE %-5s %s" % (got, t))
    for t in good:
        got = is_refusable(t)
        ok = ok and not got
        print("ALLOW  %-5s %s" % (not got, t))
    print("\nrefusal logic:", "PASS" if ok else "FAIL")
    print("lessons:", len(LESSONS), "drills:", len(DRILLS), "glossary:", len(GLOSSARY))
    return 0 if ok else 1


def main():
    if "--selftest" in sys.argv:
        return selftest()
    token = os.environ.get("BOT_TOKEN", "").strip()
    if not token:
        print("Set BOT_TOKEN first:\n  export BOT_TOKEN='123456:ABC...'", file=sys.stderr)
        return 2
    deadline = None
    if "--deadline" in sys.argv:
        deadline = int(sys.argv[sys.argv.index("--deadline") + 1])
    elif os.environ.get("BOT_DEADLINE"):
        deadline = int(os.environ["BOT_DEADLINE"])
    return run(token, deadline)


if __name__ == "__main__":
    sys.exit(main())
