#!/usr/bin/env python3
"""
Password Tester
- Scores password strength (0–100)
- Estimates entropy
- Flags common/dictionary/leet patterns, repeats, sequences, dates
- Optional Have I Been Pwned (HIBP) breach check via k-anonymity
"""

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import List, Dict, Tuple, Optional

try:
    import requests  # optional, only needed for --hibp
except Exception:
    requests = None

# A tiny built-in list; you can replace/supplement with a real wordlist
COMMON_PASSWORDS = {
    "123456","password","123456789","qwerty","12345678","111111","123123",
    "abc123","password1","iloveyou","admin","letmein","welcome","monkey"
}

# Keyboard and numeric sequences to detect forward/backward runs
SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "0123456789"
]

LEET_MAP = str.maketrans({
    "0":"o","1":"l","3":"e","4":"a","5":"s","7":"t","8":"b","@":"a","$":"s","!":"i"
})

SPECIALS = r"""~`!@#$%^&*()-_=+[{]}\|;:'",<.>/?"""

def load_wordlist(path: Optional[str]) -> set:
    if not path:
        return set()
    p = Path(path)
    if not p.exists():
        print(f"[!] Wordlist not found: {path}", file=sys.stderr)
        return set()
    words = set()
    with p.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip().lower()
            if w:
                words.add(w)
    return words

def classify_charset(pw: str) -> int:
    lowers = any(c.islower() for c in pw)
    uppers = any(c.isupper() for c in pw)
    digits = any(c.isdigit() for c in pw)
    specials = any(c in SPECIALS for c in pw)
    size = 0
    if lowers: size += 26
    if uppers: size += 26
    if digits: size += 10
    if specials: size += len(set(SPECIALS))
    return max(size, 1)

def estimate_entropy_bits(pw: str) -> float:
    # Very rough heuristic: log2(charset_size^length)
    charset = classify_charset(pw)
    return len(pw) * math.log2(charset)

def has_repeats(pw: str, min_len: int = 3) -> bool:
    # Repeated substrings like 'aaaa', 'abcabc'
    if re.search(r"(.)\1{" + str(min_len - 1) + r",}", pw):
        return True
    for l in range(min_len, max(min_len+1, len(pw)//2 + 1)):
        chunk = pw[:l]
        if chunk and chunk * (len(pw)//l) == pw[: l * (len(pw)//l)] and len(pw) >= l * 2:
            return True
    return False

def has_sequence(pw: str, min_run: int = 4) -> bool:
    # Detect linear keyboard/numeric sequences forward or reverse
    low = pw.lower()
    for seq in SEQUENCES:
        if contains_run(low, seq, min_run) or contains_run(low, seq[::-1], min_run):
            return True
    return False

def contains_run(text: str, seq: str, run: int) -> bool:
    for i in range(0, len(seq) - run + 1):
        if seq[i:i+run] in text:
            return True
    return False

def looks_like_date(pw: str) -> bool:
    # crude date patterns: 1990–2099, ddmmyy, yyyymmdd, mmddyyyy, etc.
    patterns = [
        r"(19|20)\d{2}",                    # year
        r"\b\d{2}[/-]\d{2}[/-]\d{2,4}\b",   # dd/mm/yy or mm-dd-yyyy
        r"\b\d{4}[/-]?\d{2}[/-]?\d{2}\b",   # yyyymmdd
        r"\b\d{2}\s?(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\s?\d{2,4}\b"
    ]
    s = pw.lower()
    return any(re.search(p, s) for p in patterns)

def normalize_leet(s: str) -> str:
    return s.lower().translate(LEET_MAP)

def dictionary_hits(pw: str, dictionaries: List[set]) -> List[str]:
    hits = []
    low = pw.lower()
    norm = normalize_leet(pw)
    for dictset in dictionaries:
        # whole password or any token separated by non-letters
        tokens = re.split(r"[^a-z]+", low) + re.split(r"[^a-z]+", norm)
        tokens = [t for t in tokens if t]
        if low in dictset or norm in dictset:
            hits.append(low)
        for t in tokens:
            if len(t) >= 4 and t in dictset:
                hits.append(t)
    return list(sorted(set(hits)))

def basic_policy_flags(pw: str) -> List[str]:
    flags = []
    if len(pw) < 12:
        flags.append("Use at least 12 characters (prefer 14+).")
    if not any(c.islower() for c in pw):
        flags.append("Add lowercase letters.")
    if not any(c.isupper() for c in pw):
        flags.append("Add uppercase letters.")
    if not any(c.isdigit() for c in pw):
        flags.append("Add digits.")
    if not any(c in SPECIALS for c in pw):
        flags.append("Add special characters.")
    return flags

def hibp_pwned_count(password: str) -> Optional[int]:
    """
    K-anonymity: send only first 5 chars of SHA1 hash to HIBP range API.
    Returns occurrence count or None if unavailable.
    """
    if requests is None:
        return None
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        resp = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=5)
        if resp.status_code != 200:
            return None
        for line in resp.text.splitlines():
            sfx, count = line.split(":")
            if sfx.strip().upper() == suffix:
                return int(count.strip())
        return 0
    except Exception:
        return None

def score_password(pw: str, hibp_count: Optional[int], dict_hits: List[str]) -> Tuple[int, List[str]]:
    # Start with entropy-based score
    entropy = estimate_entropy_bits(pw)
    score = min(100, int(entropy))  # cap at 100 for simplicity
    recommendations = []

    # Policy penalties
    for flag in basic_policy_flags(pw):
        score -= 10
        recommendations.append(flag)

    # Structural patterns
    if has_repeats(pw):
        score -= 10
        recommendations.append("Avoid repeated or tiled patterns (e.g., 'aaaa', 'abcabc').")
    if has_sequence(pw):
        score -= 10
        recommendations.append("Avoid sequences like 'abcd', '1234', or keyboard runs.")
    if looks_like_date(pw):
        score -= 10
        recommendations.append("Avoid using dates or years.")

    # Dictionary / common
    if pw.lower() in COMMON_PASSWORDS or normalize_leet(pw) in COMMON_PASSWORDS:
        score = min(score, 10)
        recommendations.append("This is a very common password — choose something unique.")
    if dict_hits:
        score -= 15
        recommendations.append(f"Contains dictionary words: {', '.join(dict_hits[:5])}.")

    # HIBP data
    if hibp_count is not None:
        if hibp_count > 0:
            score = min(score, 20)
            recommendations.append(f"Found in breach datasets {hibp_count} time(s). Never reuse breached passwords.")
        else:
            recommendations.append("Not found in public breach datasets (HIBP).")

    # Clamp and normalize
    score = max(0, min(100, score))

    # Strength buckets
    if score >= 80:
        recommendations.insert(0, "Strength: Strong")
    elif score >= 60:
        recommendations.insert(0, "Strength: Fair (improvements recommended)")
    else:
        recommendations.insert(0, "Strength: Weak (change now)")

    return score, recommendations

def analyze_password(
    pw: str,
    extra_dicts: List[set],
    use_hibp: bool
) -> Dict:
    dict_hits = dictionary_hits(pw, [set(COMMON_PASSWORDS)] + extra_dicts)
    hibp_count = hibp_pwned_count(pw) if use_hibp else None
    score, recs = score_password(pw, hibp_count, dict_hits)
    return {
        "password": pw,
        "length": len(pw),
        "entropy_bits_estimate": round(estimate_entropy_bits(pw), 2),
        "hibp_count": hibp_count,
        "dictionary_hits": dict_hits,
        "score": score,
        "recommendations": recs
    }

def parse_args():
    ap = argparse.ArgumentParser(description="Password strength & hygiene tester")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("-p", "--password", help="Password string to analyze")
    src.add_argument("-f", "--file", help="Path to a file with one password per line")
    ap.add_argument("-w", "--wordlist", action="append", help="Extra dictionary/wordlist file(s). Can be repeated.")
    ap.add_argument("--hibp", action="store_true", help="Check Have I Been Pwned (needs internet; k-anonymity).")
    ap.add_argument("-o", "--output", help="Write JSON report to file")
    ap.add_argument("--json", action="store_true", help="Print raw JSON instead of pretty text")
    return ap.parse_args()

def pretty_print(result: Dict):
    print("\n=== Password Analysis ===")
    print(f"Length: {result['length']}")
    print(f"Entropy (est.): {result['entropy_bits_estimate']} bits")
    if result["hibp_count"] is not None:
        if result["hibp_count"] > 0:
            print(f"HIBP: FOUND ({result['hibp_count']})")
        else:
            print("HIBP: Not found")
    if result["dictionary_hits"]:
        print("Dictionary hits:", ", ".join(result["dictionary_hits"]))
    print(f"Score: {result['score']} / 100")
    print("\nRecommendations:")
    for r in result["recommendations"]:
        print(f" - {r}")
    print("")

def main():
    args = parse_args()
    extra_dicts = [load_wordlist(w) for w in (args.wordlist or [])]
    # Filter empties
    extra_dicts = [d for d in extra_dicts if d]

    results = []
    if args.password is not None:
        results.append(analyze_password(args.password, extra_dicts, args.hibp))
    else:
        with open(args.file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                pw = line.rstrip("\n")
                if pw:
                    results.append(analyze_password(pw, extra_dicts, args.hibp))

    if args.output:
        Path(args.output).write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"[✓] Report written to {args.output}")

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            pretty_print(r)

if __name__ == "__main__":
    main()
