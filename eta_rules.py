"""Extra Python checks for one host and one hour. They use no model and never change the ten hunt detectors.

Every check returns state, why, reasons and the records it used. "clear" is only given when the needed field was there.
"""
import ipaddress, re, statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone

RULES = ("upload_ratio", "port_mismatch", "ja3_diversity", "dns_failures", "weak_tls", "weak_cipher", "certificate", "plain_http")
HYGIENE = {"weak_tls", "weak_cipher", "certificate", "plain_http"}  # weaknesses to fix, not signs of an attack
LIMITS = {"upload_bytes": 200_000_000, "upload_ratio": 10, "ja3_count": 3, "ja3_above_usual": 2,
          "dns_queries": 20, "dns_failed_share": 0.5}
OTHER = {"dns", "ssh", "ftp", "telnet", "smtp", "rdp", "smb"}
WEB = {"http", "http2", "http-proxy"}
WEAK_IDS = {0, 1, 2, 3, 4, 5, 6, 8, 9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
            0x1A, 0x1B, 0xC001, 0xC002, 0xC003, 0xC006, 0xC007, 0xC008, 0xC00B, 0xC00C, 0xC00D, 0xC010, 0xC011, 0xC012,
            0xC015, 0xC016, 0xC017, 0xC018, 0xC019}


def version(text):
    """(major, minor) of a TLS version name, or None. SSL 3.0 and older are always below TLS 1.0."""
    got = re.fullmatch(r"(TLS|SSL)[\s_]*V?[\s_]*(\d)(?:[._](\d))?", (text or "").strip().upper())
    if not got:
        return None
    return (0, int(got[2])) if got[1] == "SSL" else (int(got[2]), int(got[3] or 0))


def weak_cipher(text):
    """True, False, or None when the format is not known. Plain digits are not guessed: they could be decimal or hex."""
    value = (text or "").strip().upper()
    if re.fullmatch(r"0X[0-9A-F]{1,4}", value):
        return int(value, 16) in WEAK_IDS
    if re.search(r"[A-Z]{3}", value) and "_" in value or "-" in value and re.search(r"[A-Z]{3}", value):
        return bool(re.search(r"RC4|3DES|DES[_-]CBC|(?<![A-Z])DES(?![A-Z])|NULL|EXPORT|(?<![A-Z])EXP(?![A-Z])|ANON|ADH|AECDH", value))
    return None


def moment(text):
    for form in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%b %d %H:%M:%S %Y GMT", "%y%m%d%H%M%SZ", "%Y%m%d%H%M%SZ"):
        try:
            return datetime.strptime((text or "").strip(), form).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def app(r):
    return (r.application or "").strip().lower()


def mismatch(r):
    """A well-known port that carries a different protocol. Unknown applications are not guessed."""
    name, port = app(r), r.dst_port
    kind = "TLS" if r.encrypted else name
    if port == 53 and (r.encrypted or name in (OTHER | WEB) - {"dns"}):
        return f"{kind} on port 53, the DNS port"
    if port == 443 and name in OTHER:
        return f"{name} on port 443, the HTTPS port"
    if port == 22 and (r.encrypted and name != "ssh" and not r.protocol.startswith("SSH") or name in (OTHER | WEB) - {"ssh"}):
        return f"{kind} on port 22, the SSH port"
    if port == 80 and name in OTHER:
        return f"{name} on port 80, the web port"
    if r.is_dns and port not in (53, 443, 80, 22, 853, 5353, 5355):
        return f"dns on port {port}"
    return None


def outside(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def evaluate_rules(now, past):
    """now and past are records of one host. Returns {rule: (state, why, reasons, records)}."""
    out, tls, dns = {}, [r for r in now if r.encrypted], [r for r in now if r.is_dns]

    def put(rule, used, why, seen=True, reason=None):
        out[rule] = ("suspected", why, [], used) if used else ("clear" if seen else "no_data", None, [] if seen else [reason], [])

    totals = defaultdict(lambda: [0, 0, []])
    for r in tls:
        t = totals[r.dst_ip]
        t[0], t[1] = t[0] + r.tx_bytes, t[1] + r.rx_bytes
        t[2].append(r)
    big = [(ip, t) for ip, t in totals.items() if t[0] >= LIMITS["upload_bytes"] and t[0] >= LIMITS["upload_ratio"] * max(t[1], 1)]
    big.sort(key=lambda x: -x[1][0])
    put("upload_ratio", big[0][1][2] if big else [], big and f"{big[0][1][0] / 1e6:,.0f} MB uploaded to {big[0][0]}, "
        f"{big[0][1][0] / max(big[0][1][1], 1):,.0f} times more than downloaded. The destination is "
        f"{'outside' if outside(big[0][0]) else 'inside'} the private network.", bool(tls), "missing_encrypted_current_observations")

    odd = [(r, m) for r in now if (m := mismatch(r))]
    put("port_mismatch", [r for r, _ in odd], odd and f"{(m := Counter(m for _, m in odd).most_common(1)[0][0])[0].upper() + m[1:]}. "
        f"{len(odd)} session{'s' if len(odd) > 1 else ''}.", any(r.application for r in now), "missing_application_metadata")

    hours = defaultdict(set)
    for r in past:
        if r.ja3_hash:
            hours[int(r.started_at.timestamp() // 3600)].add(r.ja3_hash)
    found = {r.ja3_hash for r in tls if r.ja3_hash}
    usual = max(map(len, hours.values()), default=0)
    many = len(found) >= LIMITS["ja3_count"] and len(found) >= usual + LIMITS["ja3_above_usual"] and len(hours) >= 5
    put("ja3_diversity", [r for r in tls if r.ja3_hash] if many else [],
        many and f"{len(found)} different JA3 fingerprints in one hour. The most in any earlier hour is {usual}.",
        bool(found) and len(hours) >= 5, "missing_comparable_tls_metadata" if not found else "rolling_short_history")

    coded = [r for r in dns if r.dns_reply_code is not None]
    failed = [r for r in coded if str(r.dns_reply_code).strip().upper() in ("3", "NXDOMAIN")]
    bad = len(coded) >= LIMITS["dns_queries"] and len(failed) >= LIMITS["dns_failed_share"] * len(coded)
    names = len({(r.dns_query_name or "").lower() for r in failed})
    put("dns_failures", failed if bad else [], bad and f"{len(failed)} of {len(coded)} DNS answers say the name does not exist, "
        f"for {names} different name{'s' if names != 1 else ''}.", bool(coded), "missing_dns_reply_codes" if dns else "no_dns")

    known = [(r, v) for r in tls if (v := version(r.tls_version))]
    old = [r for r, v in known if v < (1, 2)]
    put("weak_tls", old, old and f"{len(old)} of {len(known)} sessions agreed on "
        f"{', '.join(sorted({r.tls_version for r in old}))}. TLS 1.2 or newer is needed.", bool(known), "missing_tls_version")

    judged = [(r, w) for r in tls if (w := weak_cipher(r.cipher_suite)) is not None]
    weak = [r for r, w in judged if w]
    put("weak_cipher", weak, weak and f"{len(weak)} session{'s' if len(weak) > 1 else ''} used a weak cipher: "
        f"{', '.join(sorted({r.cipher_suite for r in weak})[:3])}.", bool(judged),
        "cipher_format_unknown" if any(r.cipher_suite for r in tls) else "missing_cipher")

    certs = [r for r in tls if r.tls_certificate_subject and r.tls_certificate_issuer or moment(r.tls_validity_not_after)]
    late = [r for r in certs if (m := moment(r.tls_validity_not_after)) and m < r.started_at]
    own = [r for r in certs if r.tls_certificate_subject and r.tls_certificate_subject == r.tls_certificate_issuer]
    say = [f"{len(late)} with an expired certificate"] * bool(late) + [f"{len(own)} with a self-signed certificate"] * bool(own)
    put("certificate", late + [r for r in own if r not in late], say and "Sessions: " + ", ".join(say) + ".", bool(certs),
        "certificate_hidden" if tls else "missing_encrypted_current_observations")

    web = [r for r in now if app(r) == "http"]
    put("plain_http", web, web and f"{len(web)} HTTP session{'s' if len(web) > 1 else ''} without encryption, to "
        f"{', '.join(sorted({f'{r.dst_ip}:{r.dst_port}' for r in web})[:3])}.", bool(now), "missing_current_observations")
    return out


def support(used, past, new_places):
    """Extra measured facts about the sessions behind a finding. Python writes them, so no model is needed."""
    if len(used) < 5 or used[0].is_dns:
        return []
    up, down = [r.tx_bytes for r in used], [r.rx_bytes for r in used]
    facts, vary = [], lambda v: statistics.pstdev(v) / statistics.mean(v) * 100 if statistics.mean(v) else 0
    facts.append(f"Upload sizes vary {vary(up):.0f}% and download sizes vary {vary(down):.0f}%. "
                 + ("Nearly fixed sizes fit an automatic program." if max(vary(up), vary(down)) <= 10 else "The sizes are not fixed."))
    places = {f"{r.dst_ip}:{r.dst_port}" for r in used}
    fresh = sorted(places & set(new_places))
    facts.append(f"New destination: {', '.join(fresh)}." if fresh else "This host used the same destination before.")
    return facts
