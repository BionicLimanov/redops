"""GhostTrack OSINT integration (vendored from HunxByts/GhostTrack).

The upstream tool lives in `third_party/GhostTrack/GhostTR.py` (kept verbatim
for provenance / standalone use). It depends on `requests` and `phonenumbers`,
neither of which exists in the Termux repos, so this module re-implements all
four GhostTrack features with the Python stdlib only (urllib):

  1. show_public_ip  - "Show Your IP"      (api.ipify.org)
  2. ip_track        - "IP Tracker"         (ipwho.is)
  3. phone_track     - "Phone Tracker"      (phonenumbers lib if present,
                         else built-in offline fallback engine)
  4. username_track  - "Username Tracker"   (24-site probe, parallel)

All of it is network/offline work: NOTHING needs root, so every feature
functions on a stock (unrooted) device. Results are written to the session
log like every other RedOps attack.
"""

import json
import sys
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

from .. import ui


def _safe(text):
    """Re-encode text for the current stdout so exotic glyphs (country
    flag emoji) can never crash the CLI on legacy consoles (cp1252 etc.).
    On Termux/UTF-8 this is a no-op pass-through."""
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        return text.encode(enc, "replace").decode(enc, "replace")
    except (LookupError, UnicodeError):
        return text.encode("utf-8", "replace").decode("utf-8", "replace")

USER_AGENT = "RedOps-GhostTrack/0.1 (stdlib)"

# Same site list as upstream GhostTR.py "Username Tracker"
SOCIAL_SITES = [
    ("Facebook", "https://www.facebook.com/{}"),
    ("Twitter", "https://www.twitter.com/{}"),
    ("Instagram", "https://www.instagram.com/{}"),
    ("LinkedIn", "https://www.linkedin.com/in/{}"),
    ("GitHub", "https://www.github.com/{}"),
    ("Pinterest", "https://www.pinterest.com/{}"),
    ("Tumblr", "https://www.tumblr.com/{}"),
    ("Youtube", "https://www.youtube.com/{}"),
    ("SoundCloud", "https://soundcloud.com/{}"),
    ("Snapchat", "https://www.snapchat.com/add/{}"),
    ("TikTok", "https://www.tiktok.com/@{}"),
    ("Behance", "https://www.behance.net/{}"),
    ("Medium", "https://www.medium.com/@{}"),
    ("Quora", "https://www.quora.com/profile/{}"),
    ("Flickr", "https://www.flickr.com/people/{}"),
    ("Periscope", "https://www.periscope.tv/{}"),
    ("Twitch", "https://www.twitch.tv/{}"),
    ("Dribbble", "https://www.dribbble.com/{}"),
    ("StumbleUpon", "https://www.stumbleupon.com/stumbler/{}"),
    ("Ello", "https://www.ello.co/{}"),
    ("Product Hunt", "https://www.producthunt.com/@{}"),
    ("Telegram", "https://www.telegram.me/{}"),
    ("We Heart It", "https://www.weheartit.com/{}"),
]


def _http(url: str, timeout: int = 8):
    """GET a URL with the stdlib. Returns (status_code, body_text).

    0 / "" on any network failure (caller degrades gracefully).
    """
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "ignore")
            return resp.status, body
    except urllib.error.HTTPError as exc:      # 403/404 etc are valid results
        return exc.code, ""
    except (urllib.error.URLError, OSError, ValueError):
        return 0, ""


# ---------------------------------------------------------------------------
# 1) show my public IP  (upstream: showIP)
# ---------------------------------------------------------------------------

def show_public_ip(app):
    session = app.session
    session.section("OSINT: SHOW PUBLIC IP")
    status, body = _http("https://api.ipify.org/", timeout=6)
    ip = body.strip()
    if status == 200 and ip:
        session.event(f"osint: public IP = {ip}", "OK")
        session.finding("osint", f"public IP {ip}")
        print(ui.green(f"  Your IP address : {ip}"))
        return ip
    session.event("osint: could not reach api.ipify.org", "WARN")
    print(ui.warn("  could not fetch public IP"))
    return None


# ---------------------------------------------------------------------------
# 2) IP tracker  (upstream: IP_Track, ipwho.is)
# ---------------------------------------------------------------------------

def ip_track(app, ip: str):
    session = app.session
    session.section(f"OSINT: IP TRACKER ({ip})")
    status, body = _http(f"http://ipwho.is/{ip}", timeout=8)
    if status != 200 or not body:
        session.event(f"osint: ipwho.is unreachable (status {status})", "WARN")
        print(ui.warn("  ipwho.is unreachable"))
        return None
    try:
        data = json.loads(body)
    except ValueError:
        session.event("osint: ipwho.is returned invalid JSON", "WARN")
        return None
    if not data.get("success", False):
        session.event(f"osint: ipwho.is error for {ip}", "WARN")
        print(ui.warn(f"  invalid target IP: {ip}"))
        return None

    conn = data.get("connection", {}) or {}
    tz = data.get("timezone", {}) or {}
    flag = (data.get("flag") or {}).get("emoji", "")
    lat, lon = data.get("latitude"), data.get("longitude")
    rows = [
        ("IP target", ip),
        ("Type IP", data.get("type")),
        ("Country", data.get("country")),
        ("Country Code", data.get("country_code")),
        ("City", data.get("city")),
        ("Continent", data.get("continent")),
        ("Region", data.get("region")),
        ("Latitude", lat),
        ("Longitude", lon),
        ("Postal", data.get("postal")),
        ("Calling Code", data.get("calling_code")),
        ("Capital", data.get("capital")),
        ("Borders", data.get("borders")),
        ("ASN", conn.get("asn")),
        ("ORG", conn.get("org")),
        ("ISP", conn.get("isp")),
        ("Domain", conn.get("domain")),
        ("Timezone", tz.get("id")),
        ("UTC", tz.get("utc")),
        ("Current Time", tz.get("current_time")),
    ]
    print(ui.bold(f"  ============= IP INFO: {ip} ============="))
    for label, value in rows:
        if value not in (None, "", []):
            print(f"  {label:<14}: {_safe(str(value))}")
    if lat is not None and lon is not None:
        maps = f"https://www.google.com/maps/@{lat},{lon},8z"
        print(f"  {'Maps':<14}: {ui.cyan(maps)}")
    if flag:
        print(f"  {'Flag':<14}: {_safe(flag)}")
    session.finding(
        "osint",
        f"IP {ip}: {data.get('city', '?')}, {data.get('country', '?')} "
        f"({conn.get('isp', '?')}) lat={lat} lon={lon}")
    session.kv(f"osint_ip_{ip}", f"{data.get('city')}, {data.get('country')}")
    return data


# ---------------------------------------------------------------------------
# 3) phone tracker  (upstream: phoneGW)
# ---------------------------------------------------------------------------

# Compact offline table: country calling code -> (ISO region, primary TZ).
# Used ONLY when the `phonenumbers` package is unavailable (Termux repos do
# not ship it; the installer tries `pip install phonenumbers` best effort).
_CC_TABLE = {
    "1": ("US", "America/New_York"), "7": ("RU", "Europe/Moscow"),
    "20": ("EG", "Africa/Cairo"), "27": ("ZA", "Africa/Johannesburg"),
    "30": ("GR", "Europe/Athens"), "31": ("NL", "Europe/Amsterdam"),
    "33": ("FR", "Europe/Paris"), "34": ("ES", "Europe/Madrid"),
    "36": ("HU", "Europe/Budapest"), "39": ("IT", "Europe/Rome"),
    "40": ("RO", "Europe/Bucharest"), "41": ("CH", "Europe/Zurich"),
    "43": ("AT", "Europe/Vienna"), "44": ("GB", "Europe/London"),
    "45": ("DK", "Europe/Copenhagen"), "46": ("SE", "Europe/Stockholm"),
    "47": ("NO", "Europe/Oslo"), "48": ("PL", "Europe/Warsaw"),
    "49": ("DE", "Europe/Berlin"), "51": ("PE", "America/Lima"),
    "52": ("MX", "America/Mexico_City"), "54": ("AR", "America/Argentina/Buenos_Aires"),
    "55": ("BR", "America/Sao_Paulo"), "56": ("CL", "America/Santiago"),
    "57": ("CO", "America/Bogota"), "60": ("MY", "Asia/Kuala_Lumpur"),
    "61": ("AU", "Australia/Perth"), "62": ("ID", "Asia/Jakarta"),
    "63": ("PH", "Asia/Manila"), "64": ("NZ", "Pacific/Auckland"),
    "65": ("SG", "Asia/Singapore"), "66": ("TH", "Asia/Bangkok"),
    "81": ("JP", "Asia/Tokyo"), "82": ("KR", "Asia/Seoul"),
    "84": ("VN", "Asia/Ho_Chi_Minh"), "86": ("CN", "Asia/Shanghai"),
    "90": ("TR", "Europe/Istanbul"), "91": ("IN", "Asia/Kolkata"),
    "92": ("PK", "Asia/Karachi"), "93": ("AF", "Asia/Kabul"),
    "94": ("LK", "Asia/Colombo"), "95": ("MM", "Asia/Yangon"),
    "98": ("IR", "Asia/Tehran"), "212": ("MA", "Africa/Casablanca"),
    "213": ("DZ", "Africa/Algiers"), "216": ("TN", "Africa/Tunis"),
    "234": ("NG", "Africa/Lagos"), "254": ("KE", "Africa/Nairobi"),
    "351": ("PT", "Europe/Lisbon"), "353": ("IE", "Europe/Dublin"),
    "358": ("FI", "Europe/Helsinki"), "359": ("BG", "Europe/Sofia"),
    "380": ("UA", "Europe/Kiev"), "381": ("RS", "Europe/Belgrade"),
    "386": ("SI", "Europe/Ljubljana"), "420": ("CZ", "Europe/Prague"),
    "880": ("BD", "Asia/Dhaka"), "886": ("TW", "Asia/Taipei"),
    "966": ("SA", "Asia/Riyadh"), "971": ("AE", "Asia/Dubai"),
    "972": ("IL", "Asia/Jerusalem"), "977": ("NP", "Asia/Kathmandu"),
    "999999": ("ZZ", "UTC"),
}


def _phone_with_library(app, number: str):
    """Full-fidelity path: uses the upstream `phonenumbers` package."""
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone
    parsed = phonenumbers.parse(number, "ID")
    region = phonenumbers.region_code_for_number(parsed)
    provider = carrier.name_for_number(parsed, "en") or "n/a"
    location = geocoder.description_for_number(parsed, "id") or "n/a"
    tz = ", ".join(timezone.time_zones_for_number(parsed)) or "n/a"
    valid = phonenumbers.is_valid_number(parsed)
    possible = phonenumbers.is_possible_number(parsed)
    fmt = phonenumbers.format_number(
        parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    e164 = phonenumbers.format_number(
        parsed, phonenumbers.PhoneNumberFormat.E164)
    ntype = phonenumbers.number_type(parsed)
    type_str = {phonenumbers.PhoneNumberType.MOBILE: "mobile",
                phonenumbers.PhoneNumberType.FIXED_LINE: "fixed-line"
                }.get(ntype, "other/unknown")
    _print_phone(app, location, region, tz, provider, valid, possible,
                 fmt, e164, parsed.country_code, parsed.national_number,
                 type_str)
    return True


def _phone_offline(app, number: str):
    """Fallback engine (no external metadata): parse + country/TZ table."""
    digits = number.strip().lstrip("+")
    clean = "".join(ch for ch in digits if ch.isdigit())
    cc, national = None, clean
    for code in sorted(_CC_TABLE, key=len, reverse=True):
        if clean.startswith(code):
            cc, national = code, clean[len(code):]
            break
    if cc is None or not national:
        print(ui.warn("  could not parse that number"))
        return False
    region, tz = _CC_TABLE[cc]
    possible = 6 <= len(national) <= 14
    grouped = " ".join(national[i:i + 3] for i in range(0, len(national), 3))
    _print_phone(app, f"{region} (offline)", region, tz,
                 "n/a (pip install phonenumbers for carrier)",
                 possible, possible,
                 f"+{cc} {grouped}", f"+{cc}{national}", cc, national,
                 "unknown (offline heuristic)")
    return True


def _print_phone(app, location, region, tz, provider, valid, possible,
                 fmt, e164, cc, national, type_str):
    session = app.session
    print(ui.bold("  ============= PHONE INFO ============="))
    for label, value in [
        ("Location", location), ("Region Code", region), ("Timezone", tz),
        ("Operator", provider), ("Valid number", valid),
        ("Possible number", possible), ("International", fmt),
        ("E.164", e164), ("Country code", cc), ("National", national),
        ("Type", type_str),
    ]:
        print(f"  {label:<17}: {_safe(str(value))}")
    session.finding(
        "osint",
        f"phone +{cc}{national}: region={region} tz={tz} carrier={provider} "
        f"valid={valid}")
    session.kv("osint_phone", f"+{cc}{national}")


def phone_track(app, number: str):
    session = app.session
    session.section(f"OSINT: PHONE TRACKER ({number})")
    try:
        ok = _phone_with_library(app, number)
    except ImportError:
        session.event("osint: phonenumbers package unavailable - using "
                      "offline fallback (installer tries pip best effort)",
                      "WARN")
        ok = _phone_offline(app, number)
    except Exception as exc:
        session.event(f"osint: phonenumbers parse failed ({exc}) - offline "
                      "fallback", "WARN")
        ok = _phone_offline(app, number)
    if not ok:
        session.finding("osint", f"phone parse failed for {number}")
    return ok


# ---------------------------------------------------------------------------
# 4) username tracker  (upstream: TrackLu)
# ---------------------------------------------------------------------------

def username_track(app, username: str):
    session = app.session
    session.section(f"OSINT: USERNAME TRACKER ({username})")
    found, not_found, blocked = [], [], []

    def check(name, tmpl):
        status, _ = _http(tmpl.format(username), timeout=8)
        return name, status

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(check, name, tmpl)
                   for name, tmpl in SOCIAL_SITES]
        for fut in as_completed(futures):
            name, status = fut.result()
            if status == 200:
                found.append(name)
            elif status in (403, 429, 999):
                blocked.append(name)      # bot-wall, not absence
            else:
                not_found.append(name)

    print(ui.bold(f"  ============= USERNAME: {username} ============="))
    for name in sorted(found):
        print(f"  {ui.green('[+]') if ui.COLOR else '[+]'} FOUND    : {name}")
    for name in sorted(blocked):
        print(f"  {ui.yellow('[?]') if ui.COLOR else '[?]'} BOT-WALL  : {name}")
    for name in sorted(not_found):
        print(f"  {ui.dim('[ ]') if ui.COLOR else '[ ]'} not found : {name}")
    session.event(f"osint: username '{username}' found on "
                  f"{len(found)} site(s), bot-walled {len(blocked)}", "OK")
    session.finding(
        "osint",
        f"username '{username}': found={','.join(sorted(found)) or '-'} "
        f"botwall={','.join(sorted(blocked)) or '-'}")
    session.kv("osint_username", username)
    return found
