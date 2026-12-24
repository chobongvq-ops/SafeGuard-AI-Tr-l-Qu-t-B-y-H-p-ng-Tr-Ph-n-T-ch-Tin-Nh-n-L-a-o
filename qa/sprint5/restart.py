"""Chạy từ thư mục có app.py. Tách hai tiến trình để kiểm tra dữ liệu lưu trên đĩa."""

import os, sys, tempfile, subprocess, json
from pathlib import Path

source = """
import app, json, sys
c=app.app.test_client()
if sys.argv[1]=='save':
    payload={'message':'Chuyển tiền gấp! Gửi mã OTP ngay để nhận thưởng.'}
    result=c.post('/check-message',json=payload)
    assert result.status_code==200
    print('API',result.json['risk_score'])
    engine=app.analyzer
    print('analyze_message',hasattr(engine,'analyze_message'),'analyze_contract',hasattr(engine,'analyze_contract'),'analyze',hasattr(engine,'analyze'))
    print('Engine',engine.analyze(text=payload['message'],content_type='message')['risk_score'])
row=c.get('/history').json['items'][0]
print(json.dumps([row['id'],row['risk_score']]))
"""
with tempfile.TemporaryDirectory() as folder:
    env = dict(
        os.environ,
        SAFEGUARD_DB_PATH=str(Path(folder) / "e2e.db"),
        PYTHONIOENCODING="utf-8",
    )

    def run(action):
        text = subprocess.check_output(
            [sys.executable, "-c", source, action], env=env, encoding="utf8"
        )
        print(action, text.strip())
        return json.loads(text.splitlines()[-1])

    first = run("save")
    after = run("read")
    ok = first == after and first[1] is not None
    print("PASS" if ok else "FAIL", first, "->", after)
    sys.exit(0 if ok else 1)
