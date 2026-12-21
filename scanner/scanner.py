#!/usr/bin/env python3
"""Cup-with-handle scanner for TASE and USA. Daily/weekly/monthly timeframes.

Run by GitHub Actions ~1.5h before each exchange close; writes results.json.
Data: Yahoo Finance chart API (delayed). Ticker lists: TradingView (TASE),
Nasdaq Trader symbol directory (USA). Saved lists are the fallback.
"""
import argparse, json, os, sys, time, math, statistics
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import requests

BASE = Path(__file__).resolve().parent
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) PatternScanner/1.0"}
YAHOO = "https://query1.finance.yahoo.com/v8/finance/chart/{sym}?range=10y&interval=1d&events=div,splits"

# Pattern parameters per timeframe (bars)
PARAMS = {
    "day":   dict(cup_min=35, cup_max=260, handle_min=5,  handle_max=45),
    "week":  dict(cup_min=15, cup_max=80,  handle_min=3,  handle_max=12),
    "month": dict(cup_min=8,  cup_max=40,  handle_min=2,  handle_max=6),
}
DEPTH_MIN, DEPTH_MAX = 0.12, 0.35      # cup depth
HANDLE_DEPTH_MAX = 0.12                # handle pullback
DIST_MAX = 0.03                       # price within 4.5% below resistance
LIQ = {"tase": 200_000, "usa": 500_000}  # median daily turnover, local currency


# ---------- ticker lists ----------
def fetch_tase_tickers():
    r = requests.post("https://scanner.tradingview.com/israel/scan", timeout=60,
                      headers=UA, json={"columns": ["name", "description", "type"],
                                        "range": [0, 3000]})
    r.raise_for_status()
    out = []
    for row in r.json().get("data", []):
        name, desc, typ = row["d"]
        if typ == "stock" and name and "." not in name:
            out.append({"symbol": name, "name": desc or name, "yahoo": name + ".TA"})
    return out


def fetch_usa_tickers():
    out, seen = [], set()
    # Nasdaq-listed
    txt = requests.get("https://www.nasdaqtrader.com/dynamic/SymDir/nasdaqlisted.txt",
                       timeout=60, headers=UA).text
    for line in txt.splitlines()[1:]:
        p = line.split("|")
        if len(p) < 7 or p[3] == "Y" or p[6] == "Y":  # test issue / ETF
            continue
        sym = p[0].strip()
        if sym and sym not in seen and all(c.isalnum() or c in ".-" for c in sym):
            seen.add(sym)
            out.append({"symbol": sym, "name": p[1].strip(),
                        "yahoo": sym.replace(".", "-")})
    # NYSE / AMEX / others
    txt = requests.get("https://www.nasdaqtrader.com/dynamic/SymDir/otherlisted.txt",
                       timeout=60, headers=UA).text
    for line in txt.splitlines()[1:]:
        p = line.split("|")
        if len(p) < 7 or p[4] == "Y" or p[6] == "Y":  # ETF / test issue
            continue
        sym = p[0].strip()
        if sym and sym not in seen and all(c.isalnum() or c in ".-" for c in sym):
            seen.add(sym)
            out.append({"symbol": sym, "name": p[1].strip(),
                        "yahoo": sym.replace(".", "-")})
    return out


def load_tickers(exchange, refresh=True):
    path = BASE / f"tickers_{exchange}.json"
    if refresh:
        try:
            tickers = fetch_tase_tickers() if exchange == "tase" else fetch_usa_tickers()
            if len(tickers) > 100:
                path.write_text(json.dumps(tickers, ensure_ascii=False))
                return tickers
        except Exception as e:
            print(f"ticker refresh failed ({e}), using saved list", file=sys.stderr)
    if path.exists():
        return json.loads(path.read_text())
    raise RuntimeError(f"no ticker list for {exchange}")


# ---------- data ----------
def fetch_daily(yahoo_symbol, session):
    for attempt in range(4):
        try:
            r = session.get(YAHOO.format(sym=yahoo_symbol), timeout=30, headers=UA)
            if r.status_code == 429:
                time.sleep(5 * (attempt + 1) ** 2)
                continue
            if r.status_code != 200:
                return None
            res = r.json()["chart"]["result"][0]
            ts = res["timestamp"]
            q = res["indicators"]["quote"][0]
            adj = None
            try:
                adj = res["indicators"]["adjclose"][0]["adjclose"]
            except Exception:
                pass
            bars = []
            for i, t in enumerate(ts):
                c, h, l, v = q["close"][i], q["high"][i], q["low"][i], q["volume"][i]
                if None in (c, h, l) or c <= 0:
                    continue
                factor = (adj[i] / c) if adj and adj[i] else 1.0
                bars.append(dict(
                    date=datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d"),
                    close=c * factor, high=h * factor, low=l * factor,
                    volume=v or 0))
            return bars or None
        except Exception:
            time.sleep(2 * (attempt + 1))
    return None


def resample(bars, tf):
    if tf == "day":
        return bars
    groups = {}
    order = []
    for b in bars:
        d = b["date"]
        if tf == "week":
            dt = datetime.strptime(d, "%Y-%m-%d")
            key = dt.strftime("%G-%V")
        else:
            key = d[:7]
        if key not in groups:
            groups[key] = dict(date=d, close=b["close"], high=b["high"],
                               low=b["low"], volume=b["volume"])
            order.append(key)
        else:
            g = groups[key]
            g["date"] = d
            g["close"] = b["close"]
            g["high"] = max(g["high"], b["high"])
            g["low"] = min(g["low"], b["low"])
            g["volume"] += b["volume"]
    return [groups[k] for k in order]


# ---------- pattern ----------
def detect(bars, tf):
    """Return best cup-with-handle candidate dict or None."""
    p = PARAMS[tf]
    n = len(bars)
    if n < p["cup_min"] + p["handle_min"] + 10:
        return None
    closes = [b["close"] for b in bars]
    highs = [b["high"] for b in bars]
    lows = [b["low"] for b in bars]
    price = closes[-1]
    best = None

    # right rim: a high within the handle window before the last bar
    for r in range(n - 1 - p["handle_min"], max(n - 1 - p["handle_max"], 0) - 1, -1):
        resistance = highs[r]
        if resistance <= 0:
            continue
        dist = (resistance - price) / resistance
        if dist < -0.005 or dist > DIST_MAX:
            continue
        handle_low = min(lows[r:])
        if (resistance - handle_low) / resistance > HANDLE_DEPTH_MAX:
            continue
        # left rim search
        for l in range(r - p["cup_min"], max(r - p["cup_max"], 0) - 1, -1):
            left = highs[l]
            if left < resistance * 0.90 or left > resistance * 1.10:
                continue
            rim = min(left, resistance)
            seg_low = min(lows[l:r + 1])
            depth = (rim - seg_low) / rim
            if not (DEPTH_MIN <= depth <= DEPTH_MAX):
                continue
            b = l + lows[l:r + 1].index(seg_low)
            cup_len = r - l
            if b - l < 0.3 * cup_len or r - b < 0.3 * cup_len:
                continue  # V-shape / bottom at an edge
            if handle_low < seg_low + 0.5 * (rim - seg_low):
                continue  # handle must stay in upper half of cup
            # prior uptrend: price well below left rim sometime before it
            prior = closes[max(0, l - cup_len):l]
            if prior and min(prior) > left * 0.85:
                continue
            vol5 = statistics.mean([x["volume"] for x in bars[-5:]]) if n >= 5 else 0
            vol50 = statistics.mean([x["volume"] for x in bars[-50:]]) if n >= 10 else 0
            score = (1 - dist / DIST_MAX) + (0.3 if 0.12 <= depth <= 0.35 else 0)
            cand = dict(
                timeframe=tf, price=round(price, 2),
                resistance=round(resistance, 2),
                distance_pct=round(dist * 100, 2),
                cup_depth_pct=round(depth * 100, 1),
                left_rim_date=bars[l]["date"], bottom_date=bars[b]["date"],
                right_rim_date=bars[r]["date"],
                handle_bars=n - 1 - r,
                handle_low=round(handle_low, 2),
                volume_ratio=round(vol5 / vol50, 2) if vol50 else None,
                last_date=bars[-1]["date"],
                spark=[round(c, 2) for c in closes[-120:]],
                _score=score)
            if best is None or score > best["_score"]:
                best = cand
            break  # nearest valid left rim for this right rim
    if best:
        best.pop("_score", None)
    return best


def prefilter(bars, exchange):
    if not bars or len(bars) < 120:
        return False
    price = bars[-1]["close"]
    if exchange == "usa" and price < 3:
        return False
    if exchange == "tase" and price < 50:  # agorot
        return False
    scale = 0.01 if exchange == "tase" else 1.0  # ILA -> ILS
    turn = [b["close"] * scale * b["volume"] for b in bars[-50:]]
    if statistics.median(turn) < LIQ[exchange]:
        return False
    hi = max(b["high"] for b in bars[-500:])
    return price >= 0.85 * hi  # near highs: a breakout setup is plausible


def scan_one(ticker, exchange, session):
    bars = fetch_daily(ticker["yahoo"], session)
    if not prefilter(bars, exchange):
        return []
    out = []
    for tf in ("day", "week", "month"):
        cand = detect(resample(bars, tf), tf)
        if cand:
            cand.update(symbol=ticker["symbol"], name=ticker["name"],
                        exchange=exchange)
            out.append(cand)
    return out


def scan(exchange, limit=None, workers=8):
    tickers = load_tickers(exchange)
    if limit:
        tickers = tickers[:limit]
    print(f"{exchange}: scanning {len(tickers)} tickers", flush=True)
    session = requests.Session()
    results, done, t0 = [], 0, time.time()
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(scan_one, t, exchange, session): t for t in tickers}
        for fut in as_completed(futs):
            done += 1
            try:
                results.extend(fut.result())
            except Exception:
                pass
            if done % 500 == 0:
                print(f"  {done}/{len(tickers)} {time.time()-t0:.0f}s "
                      f"candidates={len(results)}", flush=True)
    results.sort(key=lambda c: c["distance_pct"])
    print(f"{exchange}: {len(results)} candidates in {time.time()-t0:.0f}s")
    return results, len(tickers)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exchange", choices=["tase", "usa", "both"], default="both")
    ap.add_argument("--limit", type=int, default=None, help="test: first N tickers")
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()

    path = BASE / "results.json"
    data = {"generated_at": None, "exchanges": {}}
    if path.exists():
        try:
            data = json.loads(path.read_text())
        except Exception:
            pass
    exchanges = ["tase", "usa"] if args.exchange == "both" else [args.exchange]
    for ex in exchanges:
        cands, total = scan(ex, limit=args.limit, workers=args.workers)
        data["exchanges"][ex] = {
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "tickers_total": total,
            "candidates": cands,
        }
    data["generated_at"] = datetime.now(timezone.utc).isoformat()
    path.write_text(json.dumps(data, ensure_ascii=False))
    print("wrote", path)


if __name__ == "__main__":
    main()
