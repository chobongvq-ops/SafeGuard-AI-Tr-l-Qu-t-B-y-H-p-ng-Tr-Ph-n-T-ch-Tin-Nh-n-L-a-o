"""Run from a SafeGuard checkout. All data goes into a disposable SQLite file."""

import os, sys, threading, tempfile, subprocess
from pathlib import Path
from werkzeug.serving import make_server

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
if not (ROOT / "app.py").is_file():
    sys.exit("Chạy từ thư mục có app.py.")
sys.path.insert(0, str(ROOT))
tmp = tempfile.TemporaryDirectory()
db = Path(tmp.name) / "e2e.db"
os.environ["SAFEGUARD_DB_PATH"] = str(db)
import app
from database import init_history_db

init_history_db()
version = subprocess.check_output(
    ["git", "rev-parse", "--short", "HEAD"], text=True
).strip()
out = HERE / ("KetQua-" + version)
out.mkdir(exist_ok=True)
server = make_server("127.0.0.1", 0, app.app)
threading.Thread(target=server.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{server.server_port}/"


def shutdown():
    server.shutdown()
    server.server_close()
    tmp.cleanup()
