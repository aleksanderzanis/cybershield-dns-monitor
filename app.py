"""CyberShield DNS Security Monitor - local Flask dashboard."""
from __future__ import annotations

from flask import Flask, jsonify, render_template, request

from dns_monitor import analyze_domain, get_resolver_info, normalize_domain
from storage import (
    add_watch_domain,
    delete_watch_domain,
    get_history,
    get_watchlist,
    init_db,
    save_scan,
)

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

init_db()


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self';",
    )
    return response


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/status")
def api_status():
    return jsonify({"ok": True, "resolver": get_resolver_info(), "watchlist_count": len(get_watchlist())})


@app.get("/api/watchlist")
def api_watchlist():
    return jsonify({"items": get_watchlist()})


@app.post("/api/watchlist")
def api_add_watchlist():
    payload = request.get_json(silent=True) or {}
    try:
        domain = normalize_domain(str(payload.get("domain", "")))
        item = add_watch_domain(domain)
        return jsonify({"ok": True, "item": item}), 201
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except RuntimeError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 409


@app.delete("/api/watchlist/<int:item_id>")
def api_delete_watchlist(item_id: int):
    deleted = delete_watch_domain(item_id)
    if not deleted:
        return jsonify({"ok": False, "error": "Watchlist item not found."}), 404
    return jsonify({"ok": True})


@app.post("/api/analyze")
def api_analyze():
    payload = request.get_json(silent=True) or {}
    try:
        domain = normalize_domain(str(payload.get("domain", "")))
        result = analyze_domain(domain)
        save_scan(result)
        return jsonify({"ok": True, "result": result})
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception as exc:  # defensive API boundary; details stay in server logs
        app.logger.exception("Unexpected DNS analysis error")
        return jsonify({"ok": False, "error": "The DNS check could not be completed. Check your network connection and try again."}), 500


@app.post("/api/watchlist/scan")
def api_scan_watchlist():
    items = get_watchlist()
    if not items:
        return jsonify({"ok": False, "error": "Your watchlist is empty. Add a domain first."}), 400

    results = []
    for item in items[:10]:
        try:
            result = analyze_domain(item["domain"])
            save_scan(result)
            results.append(result)
        except Exception:
            app.logger.exception("Watchlist DNS analysis failed for %s", item["domain"])
            results.append({
                "domain": item["domain"],
                "checked_at": None,
                "summary": "Check failed",
                "findings": [{"severity": "info", "title": "Check could not complete", "detail": "Try this domain again individually."}],
                "records": {},
            })
    return jsonify({"ok": True, "results": results})


@app.get("/api/history")
def api_history():
    return jsonify({"items": get_history(30)})


if __name__ == "__main__":
    # Localhost-only: do not expose this development dashboard to your LAN.
    app.run(host="127.0.0.1", port=5002, debug=False)
