"""Small Flask app served by gunicorn on srv:80 (plain HTTP, see PLAN.md).

  gunicorn -c app/gunicorn.conf.py app.server:app     (run from the capstone directory)
"""
import hashlib
import json
import time

from flask import Flask, Response, request

app = Flask(__name__)

INDEX = ("<!doctype html><html><head><title>shop</title></head><body><h1>Shop</h1>"
         + "".join(f"<p><a href='/item/{i}'>Item {i}</a> - a fine product, "
                   f"lorem ipsum dolor sit amet.</p>" for i in range(30))
         + "</body></html>")                                    # ~2 KB
DOWNLOAD = (b"0123456789abcdef" * 64) * 200                     # 200 KB


@app.get("/")
def index():
    return Response(INDEX, mimetype="text/html")


@app.get("/item/<int:item_id>")
def item(item_id):
    rec = {"id": item_id, "name": f"Item {item_id}", "price": round(item_id * 1.37 % 100, 2),
           "tags": ["tag%d" % (item_id % k) for k in range(2, 12)],
           "description": "x" * 700}                             # ~1 KB
    return Response(json.dumps(rec), mimetype="application/json")


@app.get("/search")
def search():
    q = request.args.get("q", "").encode()
    t_end = time.perf_counter() + 0.020                          # ~20 ms of CPU work
    h = q
    while time.perf_counter() < t_end:
        h = hashlib.sha256(h).digest()
    return {"q": q.decode(errors="replace"), "hits": h[0] % 17, "digest": h.hex()[:16]}


@app.get("/download")
def download():
    return Response(DOWNLOAD, mimetype="application/octet-stream")


@app.post("/login")
def login():
    user = request.form.get("user", "")
    return {"ok": bool(user), "user": user}
