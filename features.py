import re
from urllib.parse import urlsplit

TRUSTED = {"google.com","youtube.com","facebook.com","instagram.com","whatsapp.com","wikipedia.org",
"amazon.com","amazon.in","flipkart.com","microsoft.com","live.com","office.com","apple.com","linkedin.com",
"github.com","stackoverflow.com","netflix.com","paypal.com","x.com","twitter.com","reddit.com","yahoo.com",
"bing.com","openai.com","claude.ai","zoom.us","sbi.co.in","onlinesbi.sbi","hdfcbank.com","icicibank.com",
"axisbank.com","paytm.com","phonepe.com","irctc.co.in","nptel.ac.in"}
# Anyone can publish on these, so a trusted parent domain proves nothing
USER_CONTENT = {"sites.google.com","docs.google.com","drive.google.com","forms.office.com"}
BRANDS = ["paypal","google","microsoft","apple","amazon","facebook","instagram","netflix","sbi","hdfc","icici","paytm","flipkart"]
WORDS = ["login","signin","verify","secure","account","update","confirm","banking","password","kyc","reward","free"]

def parse(url):
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    return urlsplit(url)

def normalize(url):
    """Same form for training and live URLs: no scheme, no www, no trailing slash."""
    p = parse(url)
    host = p.netloc.lower().removeprefix("www.")
    query = "?" + p.query if p.query else ""
    return (host + p.path + query).rstrip("/")

def registered_domain(host):
    parts = host.split(".")
    if len(parts) > 2 and parts[-2] in {"co","ac","gov","org","net","com","edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

def is_trusted(url):
    host = (parse(url).hostname or "").removeprefix("www.")
    return host not in USER_CONTENT and registered_domain(host) in TRUSTED

def sign(code, title, detail, severity):
    return {"code": code, "title": title, "detail": detail, "severity": severity}

def unleet(text):
    """Turn lookalike characters back into letters: paypa1 -> paypal, amaz0n -> amazon."""
    swaps = {"0": "o", "1": "l", "3": "e", "5": "s", "8": "b", "@": "a", "$": "s"}
    text = "".join(swaps.get(c, c) for c in text)
    return text.replace("rn", "m").replace("vv", "w")

def edit_distance(a, b):
    if abs(len(a) - len(b)) > 1:
        return 2
    if len(a) > len(b):
        a, b = b, a
    row = list(range(len(a) + 1))
    for j, cb in enumerate(b, 1):
        new = [j]
        for i, ca in enumerate(a, 1):
            new.append(min(row[i] + 1, new[i - 1] + 1, row[i - 1] + (ca != cb)))
        row = new
    return row[-1]

def lookalike_brand(host, domain):
    """Return the brand this domain is copying, or None."""
    if domain in TRUSTED:
        return None
    label = domain.split(".")[0]
    plain = unleet(label)
    for b in BRANDS:
        if label == b:
            continue
        if plain == b:
            return b
        if len(b) >= 5 and edit_distance(label, b) == 1:
            return b
        if len(b) >= 5 and plain.startswith(b) and len(plain) <= len(b) + 1:
            return b
    return None

def warning_signs(url):
    p = parse(url)
    host = (p.hostname or "").removeprefix("www.")
    domain = registered_domain(host)
    signs = []
    if re.fullmatch(r"[\d.]+", host):
        signs.append(sign("ip_address", "Raw IP address",
            "This link uses numbers instead of a domain name. Real banks and companies almost never do this, because it hides who owns the site.", "high"))
    if "@" in p.netloc:
        signs.append(sign("at_symbol", "Hidden destination",
            "The @ symbol tricks your browser. Everything before it is ignored, so the site you actually reach is the part after it.", "high"))
    if "xn--" in host:
        signs.append(sign("punycode", "Lookalike letters",
            "This domain uses punycode, which can copy the look of real letters from other alphabets to imitate a genuine site.", "high"))
    copied = lookalike_brand(host, domain)
    if copied:
        signs.append(sign("lookalike", f"Lookalike of {copied}",
            f"This domain is spelled almost exactly like {copied}, with a small change that is easy to miss. The real domain here is {domain}, not the official {copied} website.", "high"))
    else:
        for b in BRANDS:
            if b in host and domain not in TRUSTED:
                signs.append(sign("brand_impersonation", f"Pretends to be {b}",
                    f"The address mentions '{b}', but the real domain is {domain}. That is not the official {b} website.", "high"))
                break
    if host.count(".") >= 3:
        signs.append(sign("subdomains", "Many subdomains",
            "There are unusually many parts before the real domain. Attackers do this to push the real name out of sight and make a fake name look important.", "medium"))
    found = [w for w in WORDS if w in url.lower()]
    if found:
        signs.append(sign("bait_words", "Pressure words in the address",
            "The address contains words like " + ", ".join(found) + ". These are often used to rush you into signing in or sharing details.", "medium"))
    if p.scheme == "http":
        signs.append(sign("no_https", "Not encrypted",
            "This link has no HTTPS, so anything you type could be read on the way. Never enter a password or card details here.", "medium"))
    if host.count("-") >= 2:
        signs.append(sign("hyphens", "Several hyphens",
            "Real company domains rarely need many hyphens. Fake ones often add them to squeeze in extra convincing words.", "low"))
    if len(url) > 90:
        signs.append(sign("long_url", "Very long address",
            "This address is unusually long, which can be used to bury the real destination among extra text.", "low"))
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(signs, key=lambda s: order[s["severity"]])