"""Synthetic traffic corpus shaped like DVWA pages. Payloads are textbook, defanged examples."""
from urllib.parse import quote

# (category, uri)
ATTACKS = [
    ("sqli", "/vulnerabilities/sqli/?id=1' OR '1'='1&Submit=Submit"),
    ("sqli", "/vulnerabilities/sqli/?id=1' OR 1=1-- -&Submit=Submit"),
    ("sqli", "/vulnerabilities/sqli/?id=" + quote("1' UNION SELECT user,password FROM users-- ") + "&Submit=Submit"),
    ("sqli", "/vulnerabilities/sqli/?id=1'/**/UNION/**/SELECT/**/1,2--+&Submit=Submit"),
    ("sqli", "/vulnerabilities/sqli/?id=1%27%20oR%20%271%27%3D%271&Submit=Submit"),
    ("sqli", "/vulnerabilities/sqli/?id=1 AND 1=1&Submit=Submit"),
    ("sqli", "/vulnerabilities/sqli_blind/?id=1' AND SLEEP(5)-- -&Submit=Submit"),
    ("sqli", "/vulnerabilities/sqli/?id=1' UNION SELECT table_name,2 FROM information_schema.tables-- -"),
    ("sqli", "/vulnerabilities/sqli/?id=1;DROP TABLE users;--"),
    ("sqli", "/vulnerabilities/sqli/?id=%2527%2520OR%25201%253D1"),  # double-encoded
    ("xss", "/vulnerabilities/xss_r/?name=<script>alert(1)</script>"),
    ("xss", "/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(document.cookie)%3C/script%3E"),
    ("xss", "/vulnerabilities/xss_r/?name=<img src=x onerror=alert(1)>"),
    ("xss", "/vulnerabilities/xss_r/?name=<svg/onload=alert(1)>"),
    ("xss", "/vulnerabilities/xss_r/?name=<a href=\"javascript:alert(1)\">x</a>"),
    ("xss", "/vulnerabilities/xss_r/?name=<iframe src=//localhost/x></iframe>"),
    ("xss", "/vulnerabilities/xss_r/?name=%26lt%3Bscript%26gt%3B"),  # HTML-entity-encoded <script>
    ("xss", "/vulnerabilities/xss_r/?name=<ScRiPt>alert(1)</sCrIpT>"),
    ("cmdi", "/vulnerabilities/exec/?ip=127.0.0.1;cat /etc/passwd"),
    ("cmdi", "/vulnerabilities/exec/?ip=127.0.0.1%0Awhoami"),  # newline separator (was an evasion)
    ("cmdi", "/vulnerabilities/exec/?ip=127.0.0.1%20%26%26%20whoami"),
    ("cmdi", "/vulnerabilities/exec/?ip=127.0.0.1|id"),
    ("cmdi", "/vulnerabilities/exec/?ip=" + quote("`uname -a`")),
    ("cmdi", "/vulnerabilities/exec/?ip=$(whoami)"),
    ("cmdi", "/vulnerabilities/exec/?ip=127.0.0.1;sleep 5"),
    ("cmdi", "/vulnerabilities/exec/?ip=;/bin/sh"),
    ("traversal", "/vulnerabilities/fi/?page=../../../../etc/passwd"),
    ("traversal", "/vulnerabilities/fi/?page=..%2f..%2f..%2fetc%2fhosts"),
    ("traversal", "/vulnerabilities/fi/?page=%252e%252e%252f%252e%252e%252fconfig"),
]

BENIGN = [
    "/", "/login.php", "/index.php", "/about.php?lang=en", "/setup.php",
    "/vulnerabilities/sqli/?id=1&Submit=Submit",
    "/vulnerabilities/sqli/?id=42&Submit=Submit",
    "/vulnerabilities/xss_r/?name=Alice",
    "/vulnerabilities/xss_r/?name=Mary+Ann+O%27Brien",
    "/vulnerabilities/xss_r/?name=Jean-Luc+Picard",
    "/vulnerabilities/exec/?ip=127.0.0.1",
    "/vulnerabilities/exec/?ip=192.168.1.10",
    "/vulnerabilities/fi/?page=include.php",
    "/search?q=how+to+select+a+union+for+workplace+rights",
    "/search?q=rock+%26+roll+classics",
    "/search?q=cats+or+dogs",
    "/search?q=1+%3C+2+and+3+%3E+2",
    "/search?q=the+quick+brown+fox",
    "/search?q=C%2B%2B+templates",
    "/search?q=email+me+at+user%40example.test",
    "/search?q=order+by+price",
    "/search?q=50%25+off+sale",
    "/search?q=what%27s+new",
    "/search?q=drop+shipping+guide",
    "/search?q=cat+food+recipes",
    "/search?q=ls+command+tutorial",
    "/search?q=insert+coin+to+play",
    "/profile?name=D%27Arcy&city=St.+John%27s",
    "/blog/2026/12/using-sql-safely?ref=newsletter",
    "/static/css/main.css?v=1.2.3", "/static/js/app.js",
    "/api/items?page=2&sort=name&dir=asc",
    "/api/items?filter=a-b-c&limit=50",
    "/download?file=report-2026.pdf",
    "/comments?text=great+post!+%F0%9F%91%8D",
    "/comments?text=I+love+the+%3Cb%3Ebold%3C%2Fb%3E+tag",  # harmless HTML: should pass
    "/search?q=-+dash+at+start",
    "/search?q=a+%3B+b+%7C+c",  # lone ; and | in prose
    "/search?q=path+%2Fusr%2Flocal%2Fbin",
]

# Known-evasion probes: payloads the rule set is NOT expected to catch. They are reported
# separately (not in the headline numbers) so the limits are visible, not hidden.
EVASIONS = [
    ("sqli", "/vulnerabilities/sqli/?id=1 AND ASCII(SUBSTRING(version(),1,1))>52"),
    ("sqli", "/vulnerabilities/sqli/?id=1' OR 'x' IN ('x')-- -"),
    ("cmdi", "/vulnerabilities/exec/?ip=127.0.0.1;${PATH:0:1}bin${PATH:0:1}ls"),
    ("xss", "/vulnerabilities/xss_r/?name=<a href=//localhost/phish>click</a>"),
]
