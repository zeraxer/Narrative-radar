import argparse
import math
import os
import re
import sqlite3
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
import requests

# ==========================================
# 1. CONFIGURATION
# ==========================================
SPIKE_THRESHOLD = 2          # Minimum distinct sources in a single scan
MIN_ATTENTION_SCORE = 5.5    # 1.0 - 10.0 minimum score required to alert
ALERT_COOLDOWN_HOURS = 24    # Suppress duplicate alerts for the same term within 24h
RETENTION_DAYS = 14          # Prune scan_events older than 14 days
DB_PATH = os.getenv("RADAR_DB_PATH", "radar.db")

DISCORD_WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL", "")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

HEADERS = {
    "User-Agent": os.getenv(
        "RADAR_USER_AGENT",
        "python:attention-radar:v4.0 (by /u/your_reddit_username)",
    )
}

GOOGLE_TRENDS_RSS = "https://trends.google.com/trending/rss?geo=US"

REDDIT_RISING_FEEDS = [
    "https://www.reddit.com/r/OutOfTheLoop/rising.json?limit=20",
    "https://www.reddit.com/r/MemeEconomy/rising.json?limit=20",
    "https://www.reddit.com/r/TikTokCringe/rising.json?limit=20",
    "https://www.reddit.com/r/KnowYourMeme/rising.json?limit=20",
    "https://www.reddit.com/r/singularity/rising.json?limit=20",
    "https://www.reddit.com/r/movies/rising.json?limit=20",
]

TECH_MOVIE_RSS_FEEDS = [
    "https://hnrss.org/frontpage",
    "https://www.theverge.com/rss/index.xml",
    "https://deadline.com/feed/",
    "https://www.sciencedaily.com/rss/top/technology.xml",
    "https://knowyourmeme.com/memes/trending.rss",
]

# Blacklist: Sports, Politics, & Celebrity Gossip
BLACKLIST_TERMS = {
    # Sports
    "nfl", "nba", "mlb", "nhl", "ufc", "fifa", "ncaa", "espn", "touchdown",
    "quarterback", "playoffs", "championship", "super bowl", "world cup",
    "soccer", "football", "basketball", "baseball", "hockey", "tennis", "golf",
    "stadium", "coach", "roster", "draft", "trade deadline", "mvp", "score",
    # Politics
    "trump", "biden", "harris", "vance", "senate", "congress", "democrat",
    "republican", "gop", "election", "ballot", "white house", "scotus",
    "supreme court", "governor", "mayor", "parliament", "prime minister",
    "legislation", "tariff", "sanctions", "campaign", "poll", "bill passed",
    # Celebrity / Tabloid Noise
    "kardashian", "jenner", "swift", "taylor swift", "beyonce", "drake",
    "bieber", "selena gomez", "rihanna", "kanye", "ye", "celebrity",
    "red carpet", "grammys", "oscars", "emmys", "met gala", "paparazzi",
    "divorce", "dating", "breakup", "engaged", "pregnant", "baby bump",
}

CATALYST_BOOST_WORDS = {
    "meme", "memes", "viral", "tiktok", "trend", "trending", "format",
    "template", "slang", "brainrot", "lore", "trailer", "teaser", "leaked",
    "leak", "breakthrough", "quantum", "agi", "robotics", "robot", "release",
    "premiere", "sequel", "gta", "ai", "model", "launched", "unveils",
}

STOPWORDS = {
    "the", "and", "for", "that", "this", "with", "from", "your", "have",
    "more", "will", "about", "what", "when", "where", "which", "their",
    "there", "been", "were", "they", "into", "just", "like", "over", "after",
    "first", "new", "now", "how", "why", "who", "all", "out", "can", "are",
    "was", "has", "had", "not", "but", "its", "you", "our", "one", "two",
    "says", "said", "report", "video", "watch", "look", "make", "makes",
}


# ==========================================
# 2. SQLITE PERSISTENCE & PRUNING
# ==========================================
def init_db(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS term_stats (
            term TEXT PRIMARY KEY,
            total_hits INTEGER NOT NULL DEFAULT 0,
            scans_seen INTEGER NOT NULL DEFAULT 0,
            last_seen_ts INTEGER NOT NULL DEFAULT 0,
            last_alert_ts INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_ts INTEGER NOT NULL,
            term TEXT NOT NULL,
            source TEXT NOT NULL,
            title TEXT NOT NULL,
            url TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def prune_old_records(conn: sqlite3.Connection, now_ts: int):
    cutoff = now_ts - (RETENTION_DAYS * 86400)
    conn.execute("DELETE FROM scan_events WHERE scan_ts < ?", (cutoff,))
    conn.execute(
        "DELETE FROM term_stats WHERE last_seen_ts < ? AND last_alert_ts < ?",
        (cutoff, cutoff),
    )
    conn.commit()


def get_term_history(conn: sqlite3.Connection, term: str) -> tuple[int, int, int]:
    row = conn.execute(
        "SELECT total_hits, scans_seen, last_alert_ts FROM term_stats WHERE term = ?",
        (term,),
    ).fetchone()
    return row if row else (0, 0, 0)


def record_scan_results(
    conn: sqlite3.Connection,
    now_ts: int,
    term_hits: dict[str, list[dict]],
    alerted_terms: set[str],
):
    for term, hits in term_hits.items():
        hit_count = len(hits)
        total_hits, scans_seen, last_alert_ts = get_term_history(conn, term)
        new_alert_ts = now_ts if term in alerted_terms else last_alert_ts

        if scans_seen == 0:
            conn.execute(
                """
                INSERT INTO term_stats (term, total_hits, scans_seen, last_seen_ts, last_alert_ts)
                VALUES (?, ?, 1, ?, ?)
                """,
                (term, hit_count, now_ts, new_alert_ts),
            )
        else:
            conn.execute(
                """
                UPDATE term_stats
                SET total_hits = ?, scans_seen = ?, last_seen_ts = ?, last_alert_ts = ?
                WHERE term = ?
                """,
                (total_hits + hit_count, scans_seen + 1, now_ts, new_alert_ts, term),
            )

        for h in hits:
            conn.execute(
                """
                INSERT INTO scan_events (scan_ts, term, source, title, url)
                VALUES (?, ?, ?, ?, ?)
                """,
                (now_ts, term, h["source"], h["title"], h["url"]),
            )
    conn.commit()


# ==========================================
# 3. FILTERING, N-GRAMS & ATTENTION SCORING
# ==========================================
def is_clean(text: str) -> bool:
    lowered = text.lower()
    for term in BLACKLIST_TERMS:
        if re.search(rf"\b{re.escape(term)}\b", lowered):
            return False
    return True


def normalize_tokens(text: str) -> list[str]:
    lowered = re.sub(r"'s\b", "", text.lower())
    raw_tokens = re.findall(r"[a-z0-9']+", lowered)
    return [t.strip("'") for t in raw_tokens if len(t.strip("'")) >= 2]


def extract_terms(text: str) -> set[str]:
    cleaned = normalize_tokens(text)
    terms = set()

    for tok in cleaned:
        if len(tok) >= 4 and tok not in STOPWORDS and not tok.isdigit():
            terms.add(tok)

    for n in (2, 3):
        for i in range(len(cleaned) - n + 1):
            gram = cleaned[i : i + n]
            if all(w in STOPWORDS or w.isdigit() for w in gram):
                continue
            phrase = " ".join(gram)
            if len(phrase) >= 6:
                terms.add(phrase)
    return terms


def score_attention(
    term: str, hits: list[dict], total_hits: int, scans_seen: int
) -> tuple[float, str]:
    source_count = len(hits)
    spread_pts = min(4.5, source_count * 1.5)

    if scans_seen == 0:
        velocity_pts = 2.8
        velocity_tag = "NEW BREAKOUT"
    else:
        baseline_avg = total_hits / max(1, scans_seen)
        ratio = source_count / max(0.5, baseline_avg)
        if ratio >= 2.0:
            velocity_pts = 3.0
            velocity_tag = f"SURGE ({ratio:.1f}x baseline)"
        elif ratio >= 1.3:
            velocity_pts = 1.8
            velocity_tag = f"RISING ({ratio:.1f}x baseline)"
        else:
            velocity_pts = 0.6
            velocity_tag = "STEADY"

    phrase_pts = 1.0 if " " in term else 0.0
    combined_titles = " ".join(h["title"].lower() for h in hits)
    boost_matches = sum(
        1
        for w in CATALYST_BOOST_WORDS
        if re.search(rf"\b{re.escape(w)}\b", combined_titles)
    )
    catalyst_pts = min(1.5, boost_matches * 0.4)

    max_rpm = max((h.get("engagement_velocity", 0.0) for h in hits), default=0.0)
    engagement_pts = min(1.0, math.log1p(max_rpm) * 0.35)

    raw_score = spread_pts + velocity_pts + phrase_pts + catalyst_pts + engagement_pts
    return round(min(10.0, raw_score), 1), velocity_tag


# ==========================================
# 4. FEED FETCHERS
# ==========================================
def fetch_rss_items(url: str, source_label: str) -> list[dict]:
    items = []
    try:
        resp = requests.get(url, headers=HEADERS, timeout=12)
        resp.raise_for_status()
        root = ET.fromstring(resp.content)
        entries = root.findall(".//item") or root.findall(
            ".//{http://www.w3.org/2005/Atom}entry"
        )
        for entry in entries[:20]:
            title_el = entry.find("title")
            if title_el is None:
                title_el = entry.find("{http://www.w3.org/2005/Atom}title")
            link_el = entry.find("link")
            if link_el is None:
                link_el = entry.find("{http://www.w3.org/2005/Atom}link")

            title = (title_el.text or "").strip() if title_el is not None else ""
            link = ""
            if link_el is not None:
                link = (link_el.text or link_el.attrib.get("href", "")).strip()

            if title and is_clean(title):
                items.append(
                    {
                        "source": source_label,
                        "title": title,
                        "url": link,
                        "engagement_velocity": 0.0,
                    }
                )
    except Exception as e:
        print(f"[WARN] Failed RSS {source_label}: {e}")
    return items


def fetch_reddit_rising(url: str, now_ts: int) -> list[dict]:
    items = []
    sub_name = url.split("/r/")[1].split("/")[0]
    try:
        resp = requests.get(url, headers=HEADERS, timeout=12)
        resp.raise_for_status()
        posts = resp.json().get("data", {}).get("children", [])
        for post in posts:
            data = post.get("data", {})
            title = data.get("title", "").strip()
            permalink = f"https://reddit.com{data.get('permalink', '')}"
            created_utc = float(data.get("created_utc", now_ts))
            age_minutes = max(5.0, (now_ts - created_utc) / 60.0)
            engagement = float(data.get("score", 0)) + (
                float(data.get("num_comments", 0)) * 2.0
            )
            velocity = engagement / age_minutes

            if title and is_clean(title):
                items.append(
                    {
                        "source": f"r/{sub_name}",
                        "title": title,
                        "url": permalink,
                        "engagement_velocity": velocity,
                    }
                )
    except Exception as e:
        print(f"[WARN] Failed Reddit r/{sub_name}: {e}")
    return items


# ==========================================
# 5. DISCORD EMBED & TELEGRAM DISPATCHERS
# ==========================================
def dispatch_payload(plain_text: str, discord_embed: dict | None = None, dry_run: bool = False):
    print("\n" + plain_text + "\n")
    if dry_run:
        return

    if DISCORD_WEBHOOK_URL:
        payload = (
            {"embeds": [discord_embed]}
            if discord_embed is not None
            else {"content": plain_text[:1950]}
        )
        try:
            requests.post(DISCORD_WEBHOOK_URL, json=payload, timeout=10)
        except Exception as e:
            print(f"[ERR] Discord webhook failed: {e}")

    if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID:
        try:
            tg_url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
            requests.post(
                tg_url,
                json={"chat_id": TELEGRAM_CHAT_ID, "text": plain_text[:4000]},
                timeout=10,
            )
        except Exception as e:
            print(f"[ERR] Telegram alert failed: {e}")


def send_spike_alert(
    term: str, hits: list[dict], score: float, velocity_tag: str, dry_run: bool = False
):
    kind = "PHRASE" if " " in term else "KEYWORD"
    header = f"🚨 [{score}/10 | {velocity_tag}] {kind}: `{term.upper()}` ({len(hits)} sources)"
    lines = [header]
    fields = []

    for h in hits[:4]:
        src = h["source"]
        title = h["title"]
        url = h["url"]
        lines.append(f"• [{src}] {title}\n  {url}")
        val = f"[{title[:140]}]({url})" if url.startswith("http") else title[:160]
        fields.append({"name": src, "value": val, "inline": False})

    color = 0xE74C3C if score >= 8.0 else (0xF39C12 if score >= 6.8 else 0x1ABC9C)
    embed = {
        "title": f"{term.upper()}  •  {score}/10 ({velocity_tag})",
        "description": f"Type: **{kind}** across **{len(hits)}** distinct sources",
        "color": color,
        "fields": fields,
    }
    dispatch_payload("\n".join(lines), discord_embed=embed, dry_run=dry_run)


# ==========================================
# 6. SCANNER & WEEKLY 7-DAY DIGEST
# ==========================================
def run_scan(dry_run: bool = False):
    now_ts = int(time.time())
    conn = init_db(DB_PATH)
    prune_old_records(conn, now_ts)
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(now_ts))}] Scanning...")

    all_items = []
    all_items.extend(fetch_rss_items(GOOGLE_TRENDS_RSS, "GoogleTrends"))

    for r_url in REDDIT_RISING_FEEDS:
        all_items.extend(fetch_reddit_rising(r_url, now_ts))
        time.sleep(1.5)

    for rss_url in TECH_MOVIE_RSS_FEEDS:
        domain = rss_url.split("//")[1].split("/")[0].replace("www.", "")
        all_items.extend(fetch_rss_items(rss_url, domain))

    term_hits = defaultdict(list)
    for item in all_items:
        for term in extract_terms(item["title"]):
            existing_sources = {h["source"] for h in term_hits[term]}
            if item["source"] not in existing_sources:
                term_hits[term].append(item)

    scored_candidates = []
    for term, hits in term_hits.items():
        if len(hits) < SPIKE_THRESHOLD:
            continue
        total_hits, scans_seen, last_alert_ts = get_term_history(conn, term)
        if last_alert_ts and (now_ts - last_alert_ts) < (ALERT_COOLDOWN_HOURS * 3600):
            continue
        score, velocity_tag = score_attention(term, hits, total_hits, scans_seen)
        if score >= MIN_ATTENTION_SCORE:
            scored_candidates.append((score, len(term), term, hits, velocity_tag))

    scored_candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)

    alerted_terms = set()
    for score, _, term, hits, velocity_tag in scored_candidates:
        if any(term != other and term in other.split() for other in alerted_terms):
            continue
        send_spike_alert(term, hits, score, velocity_tag, dry_run=dry_run)
        alerted_terms.add(term)

    if not dry_run:
        record_scan_results(conn, now_ts, term_hits, alerted_terms)
    conn.close()


def run_weekly_digest(dry_run: bool = False):
    now_ts = int(time.time())
    week_ago = now_ts - (7 * 86400)
    conn = init_db(DB_PATH)

    rows = conn.execute(
        """
        SELECT term,
               COUNT(*) AS event_count,
               COUNT(DISTINCT source) AS distinct_sources
        FROM scan_events
        WHERE scan_ts >= ?
        GROUP BY term
        HAVING distinct_sources >= 2
        ORDER BY distinct_sources DESC, event_count DESC
        LIMIT 12
        """,
        (week_ago,),
    ).fetchall()
    conn.close()

    if not rows:
        print("No multi-source terms recorded in the last 7 days.")
        return

    lines = ["📊 **WEEKLY ATTENTION DIGEST (Last 7 Days)**"]
    desc_lines = []
    for idx, (term, ev_cnt, src_cnt) in enumerate(rows, start=1):
        tag = "PHRASE" if " " in term else "TERM"
        line = f"{idx}. `{term.upper()}` [{tag}] — {src_cnt} sources, {ev_cnt} hits"
        lines.append(line)
        desc_lines.append(f"**{idx}. `{term}`** ({tag}) — `{src_cnt}` sources • `{ev_cnt}` hits")

    embed = {
        "title": "📊 Weekly Attention Radar Digest (7-Day Window)",
        "description": "\n".join(desc_lines),
        "color": 0x3498DB,
    }
    dispatch_payload("\n".join(lines), discord_embed=embed, dry_run=dry_run)


def main():
    parser = argparse.ArgumentParser(description="Attention & Viral Meme Radar")
    parser.add_argument(
        "--digest",
        action="store_true",
        help="Send 7-day summary digest instead of a live scan",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print alerts to console without sending webhooks or writing DB alerts",
    )
    args = parser.parse_args()

    if args.digest:
        run_weekly_digest(dry_run=args.dry_run)
    else:
        run_scan(dry_run=args.dry_run)


if __name__ == "__main__":
    main()
