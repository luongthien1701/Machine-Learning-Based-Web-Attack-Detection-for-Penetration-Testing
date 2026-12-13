"""Intentionally vulnerable localhost training application with disposable fake data."""
from __future__ import annotations

import argparse
from contextlib import closing
import html
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit
import uuid

BASE = Path(__file__).resolve().parent
def esc(value): return html.escape(str(value), quote=True)


class LabState:
    def __init__(self, data_dir):
        self.root = Path(data_dir).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.database = self.root/'workspace.db'
        self.files = self.root/'files'
        self.public = self.files/'public'
        self.private = self.files/'private'
        self.public.mkdir(parents=True, exist_ok=True)
        self.private.mkdir(parents=True, exist_ok=True)
        self.sessions = {}
        self.lock = threading.Lock()
        if not self.database.exists():
            with closing(sqlite3.connect(self.database)) as db:
                db.executescript('''
                    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, name TEXT, role TEXT);
                    CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, category TEXT, price INTEGER, stock INTEGER, active INTEGER);
                    CREATE TABLE orders(code TEXT, customer TEXT, value INTEGER, status TEXT);
                ''')
                db.executemany('INSERT INTO users VALUES(?,?,?,?,?)', [
                    (1,'admin','admin-demo','Nguyễn Minh Anh','Quản trị viên'),
                    (2,'nhanvien','demo123','Trần Thu Hà','Nhân viên'),
                    (3,'ketoan','finance-demo','Lê Quốc Bảo','Kế toán')])
                products=[('Sổ tay A5','Văn phòng phẩm',59000,180),('Bút mực xanh','Văn phòng phẩm',12000,540),
                    ('Bàn phím không dây','Thiết bị',490000,24),('Chuột quang','Thiết bị',185000,38),
                    ('Giấy in A4','Văn phòng phẩm',78000,240),('Giá đỡ laptop','Thiết bị',320000,16),
                    ('Bình giữ nhiệt','Tiện ích',220000,45),('Túi đựng hồ sơ','Văn phòng phẩm',35000,90),
                    ('Đèn bàn LED','Thiết bị',350000,21),('Bảng ghi chú','Tiện ích',149000,32),
                    ('Cáp USB C','Thiết bị',99000,68),('Hộp lưu trữ','Tiện ích',65000,80)]
                db.executemany('INSERT INTO products VALUES(?,?,?,?,?,1)',[(i+1,*row) for i,row in enumerate(products)])
                db.execute('INSERT INTO products VALUES(99,?,?,?,?,0)',('BẢN NHÁP NỘI BỘ','Chưa công bố',1,0))
                db.executemany('INSERT INTO orders VALUES(?,?,?,?)',[
                    ('DH-2026-1042','Phòng Hành chính',1780000,'Đang chuẩn bị'),
                    ('DH-2026-1041','Nhóm Thiết kế',2560000,'Đang giao'),
                    ('DH-2026-1040','Phòng Kế toán',940000,'Hoàn tất'),
                    ('DH-2026-1039','Nhóm Vận hành',1350000,'Hoàn tất')])
                db.commit()
        fixtures={self.public/'huong-dan.txt':'HƯỚNG DẪN SỬ DỤNG\nTra cứu sản phẩm, tạo thông báo và tải biểu mẫu.\nLiên hệ nội bộ: support@example.test\n',
            self.public/'chinh-sach.txt':'CHÍNH SÁCH VĂN PHÒNG\nGiờ làm việc 08:00–17:00. Đơn hàng được đối soát hàng tuần.\n',
            self.public/'bieu-mau.txt':'BIỂU MẪU ĐỀ NGHỊ\nHọ tên: ...\nBộ phận: ...\nNội dung đề nghị: ...\n',
            self.private/'internal-note.txt':'WAMM_LAB_PRIVATE_DOCUMENT\nTÀI LIỆU NỘI BỘ GIẢ LẬP\nNgân sách quý tới: 120.000.000 VND\nKhông có dữ liệu cá nhân hoặc thông tin xác thực thật.\n',
            self.private/'accounts-demo.csv':'username,role,note\nadmin,administrator,fictional training account\nnhanvien,employee,fictional training account\n'}
        for path,text in fixtures.items():
            if not path.exists():path.write_text(text,encoding='utf8')

    def query(self, sql):
        with closing(sqlite3.connect(self.database.as_uri()+'?mode=ro',uri=True)) as db:
            db.row_factory=sqlite3.Row
            return [dict(row) for row in db.execute(sql)]


def diagnostics(host):
    """Real shell composition, restricted to loopback and three harmless commands."""
    pattern=r'(?:127\.0\.0\.1|localhost)(?:\s*[;&|]\s*(?:whoami|hostname|echo\s+WAMM_LAB))*'
    if len(host)>160 or not re.fullmatch(pattern,host,flags=re.IGNORECASE):
        raise ValueError('Lab chỉ nhận localhost hoặc 127.0.0.1, có thể nối whoami, hostname hoặc echo WAMM_LAB bằng ; & |. Không cho phép lệnh hoặc đích khác.')
    if sys.platform=='win32':
        shell=shutil.which('powershell.exe')
        if not shell:raise ValueError('Không có PowerShell để chạy chẩn đoán.')
        command='ping.exe -n 1 '+host
        args=[shell,'-NoProfile','-NonInteractive','-Command',command]
    else:
        command='ping -c 1 '+host
        args=['/bin/sh','-c',command]
    try:
        result=subprocess.run(args,capture_output=True,timeout=6)
    except subprocess.TimeoutExpired:
        return command,'Lệnh vượt thời gian chờ 6 giây.',124
    return command,(result.stdout+result.stderr).decode('utf8',errors='replace')[:10000],result.returncode


def layout(title, active, content, user=None):
    nav=[('/','Tổng quan'),('/products','Sản phẩm'),('/login','Tài khoản'),('/support','Thông báo'),('/documents','Tài liệu'),('/tools','Chẩn đoán'),('/guide','Hướng dẫn lab')]
    navigation=''.join(f'<a class="{"active" if path==active else ""}" href="{path}">{name}</a>' for path,name in nav)
    who=esc(user['name']) if user else 'Khách truy cập'
    return f'''<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(title)} · An Phúc Workspace</title><link rel="stylesheet" href="/assets/style.css"><link rel="icon" href="data:,"></head><body>
    <aside class="sidebar"><a class="brand" href="/">AP<span>An Phúc<br><small>WORKSPACE</small></span></a><div class="nav-title">KHÔNG GIAN LÀM VIỆC</div><nav>{navigation}</nav><div class="lab-note"><strong>Môi trường thực hành</strong><p>Dữ liệu giả lập, chỉ chạy trên localhost.</p><a href="/guide">Xem các điểm thử nghiệm</a></div></aside>
    <main><header><span>Cổng thông tin vận hành</span><span class="user">{who}</span></header><section class="page"><div class="eyebrow">AN PHÚC OFFICE</div><h1>{esc(title)}</h1>{content}</section><footer>WAMM Web Lab · Thực hành phân tích request HTTP · Dữ liệu hoàn toàn giả lập</footer></main></body></html>'''


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.1'
        def log_message(self,*args): pass

        def user(self):
            try:
                cookies=SimpleCookie(self.headers.get('Cookie',''));key=cookies['LabSession'].value
                with state.lock: entry=state.sessions.get(key)
                return entry['user'] if entry and entry['expires']>time.time() else None
            except (KeyError,ValueError):return None

        def send(self, content, status=200, content_type='text/html; charset=utf-8', cookie=None):
            data=content.encode('utf8') if isinstance(content,str) else content
            self.send_response(status)
            self.send_header('Content-Type',content_type)
            self.send_header('Content-Length',str(len(data)))
            self.send_header('Cache-Control','no-store')
            self.send_header('X-WAMM-Lab','1')
            if cookie:self.send_header('Set-Cookie',cookie)
            self.end_headers()
            if self.command!='HEAD':self.wfile.write(data)

        def page(self,title,active,body,status=200,cookie=None):
            self.send(layout(title,active,body,self.user()),status,cookie=cookie)

        def parameters(self):
            if self.command=='POST':
                if self.headers.get('Transfer-Encoding'):raise ValueError('Transfer-Encoding không được hỗ trợ')
                size=int(self.headers.get('Content-Length','0'))
                if not 0<=size<=65536:raise ValueError('Request quá lớn')
                return parse_qs(self.rfile.read(size).decode('utf8',errors='replace'),keep_blank_values=True)
            return parse_qs(urlsplit(self.path).query,keep_blank_values=True)

        def do_HEAD(self):self.do_GET()
        def do_POST(self):self.do_GET()
        def do_GET(self):
            route=urlsplit(self.path).path
            try:
                params=self.parameters()
                get=lambda key,default='':params.get(key,[default])[0]
                if route=='/assets/style.css':
                    return self.send((BASE/'style.css').read_bytes(),content_type='text/css; charset=utf-8')
                if route=='/api/health':return self.send(json.dumps({'app':'WAMM Web Lab','status':'ok'}),content_type='application/json')
                if route=='/':return self.home(state)
                if route=='/products':return self.products(state,get('search'))
                if route=='/login':return self.login(state,get('username'),get('password'))
                if route=='/support':return self.support(get('message'),get('audience','Toàn công ty'))
                if route=='/documents':return self.documents(state)
                if route=='/documents/view':return self.document(state,get('file','huong-dan.txt'))
                if route=='/tools':return self.tools(get('host'))
                if route=='/guide':return self.guide()
                return self.page('Không tìm thấy trang','', '<p>Đường dẫn không có trong lab.</p>',404)
            except (ValueError,sqlite3.Error) as exc:
                return self.page('Không xử lý được yêu cầu','',f'<div class="notice error">{esc(exc)}</div><a class="button" href="/">Về trang tổng quan</a>',400)

        def home(self,state):
            orders=state.query('SELECT * FROM orders')
            rows=''.join(f'<tr><td>{esc(o["code"])}</td><td>{esc(o["customer"])}</td><td>{o["value"]:,} đ</td><td><span class="tag">{esc(o["status"])}</span></td></tr>' for o in orders)
            body=f'''<p class="intro">Quản lý vật tư, chia sẻ thông báo và tra cứu tài liệu của văn phòng trong một không gian.</p>
            <div class="stats"><div><small>SẢN PHẨM ĐANG CÓ</small><strong>12</strong><span>3 nhóm hàng</span></div><div><small>ĐƠN HÀNG GẦN ĐÂY</small><strong>4</strong><span>Đang được theo dõi</span></div><div><small>TÀI LIỆU CÔNG KHAI</small><strong>3</strong><span>Biểu mẫu và hướng dẫn</span></div></div>
            <div class="grid"><article><div class="section-head"><h2>Đơn hàng gần đây</h2><span class="muted">Dữ liệu minh họa</span></div><table><thead><tr><th>Mã đơn</th><th>Bộ phận</th><th>Giá trị</th><th>Trạng thái</th></tr></thead><tbody>{rows}</tbody></table></article><article><h2>Thông báo nội bộ</h2><p class="date">VẬN HÀNH · 13/12/2026</p><h3>Đối soát vật tư cuối tháng</h3><p>Các bộ phận cập nhật nhu cầu mua sắm và sử dụng biểu mẫu mới trước đợt tổng hợp.</p><a href="/support">Soạn bản xem trước</a><hr><h3>Bạn cần hỗ trợ?</h3><p>Kiểm tra kết nối local hoặc tìm tài liệu trong thư viện.</p><a href="/tools">Mở công cụ chẩn đoán</a></article></div>
            <div class="quick"><a href="/products"><b>Tra cứu sản phẩm</b><span>Tìm kiếm tên hàng và xem tồn kho</span></a><a href="/documents"><b>Thư viện tài liệu</b><span>Tải hướng dẫn và biểu mẫu nội bộ</span></a><a href="/login"><b>Tài khoản làm việc</b><span>Đăng nhập vào không gian cá nhân</span></a></div>'''
            self.page('Tổng quan văn phòng','/',body)

        def products(self,state,keyword):
            sql=f"SELECT * FROM products WHERE name LIKE '%{keyword}%' AND active=1"
            try:rows=state.query(sql);error=''
            except sqlite3.Error as exc:rows=[];error=f'<div class="notice error">SQLite báo lỗi: {esc(exc)}</div>'
            cards=''.join(f'<div class="product"><div class="category">{esc(r["category"])}</div><div class="product-mark">{esc(r["name"][:1])}</div><h3>{esc(r["name"])}</h3><strong>{r["price"]:,} đ</strong><p>Còn {r["stock"]} sản phẩm</p><span class="tag">{"Đang cung cấp" if r["active"] else "Bản nháp nội bộ"}</span></div>' for r in rows)
            body=f'''<p class="intro">Tra cứu vật tư theo tên và kiểm tra số lượng trước khi đặt hàng.</p><form method="get" action="/products" class="search"><label for="search">Tên sản phẩm</label><div><input id="search" name="search" value="{esc(keyword)}" placeholder="Ví dụ: Bút"><button>Tìm sản phẩm</button></div></form>{error}<p class="muted">Tìm thấy {len(rows)} sản phẩm.</p><div class="products">{cards}</div><details><summary>Góc thực hành SQL Injection</summary><p>Câu truy vấn đang ghép trực tiếp dữ liệu nhập. So sánh kết quả thông thường với điều kiện luôn đúng, quan sát sản phẩm bản nháp.</p><pre>{esc(sql)}</pre><p>Thử trong ô tìm kiếm: <code>' OR 1=1-- </code>. Không có câu lệnh ghi hoặc xóa dữ liệu.</p></details>'''
            self.page('Danh mục sản phẩm','/products',body)

        def login(self,state,username,password):
            result=''
            if self.command=='POST':
                sql=f"SELECT id,username,name,role FROM users WHERE username='{username}' AND password='{password}'"
                try:rows=state.query(sql)
                except sqlite3.Error as exc:rows=[];result=f'<div class="notice error">SQLite báo lỗi: {esc(exc)}</div>'
                if rows:
                    user=rows[0];sid=uuid.uuid4().hex
                    with state.lock:state.sessions[sid]={'user':user,'expires':time.time()+3600}
                    return self.page('Đã đăng nhập','/login',f'<article class="success"><h2>Chào {esc(user["name"])}</h2><p>Tài khoản: <b>{esc(user["username"])}</b></p><p>Vai trò: <b>{esc(user["role"])}</b></p><p>Đây là tài khoản và phiên đăng nhập giả lập của lab.</p><a class="button" href="/">Về trang tổng quan</a></article>',cookie=f'LabSession={sid}; HttpOnly; SameSite=Lax; Path=/')
                if not result:result='<div class="notice error">Tên đăng nhập hoặc mật khẩu không đúng.</div>'
            self.page('Tài khoản làm việc','/login',f'''<div class="grid"><article><h2>Đăng nhập nhân viên</h2><p>Truy cập tài khoản thuộc văn phòng An Phúc.</p>{result}<form method="post" action="/login"><label for="username">Tên đăng nhập</label><input id="username" name="username" autocomplete="off" required><label for="password">Mật khẩu</label><input id="password" name="password" type="password" autocomplete="off" required><button>Đăng nhập</button></form></article><article><h2>Tài khoản thực hành</h2><p>Nhân viên: <code>nhanvien</code> / <code>demo123</code></p><p>Quản trị: <code>admin</code> / <code>admin-demo</code></p><details><summary>Góc thực hành SQL Injection</summary><p>Thử nhập <code>' OR 1=1-- </code> vào tên đăng nhập và mật khẩu bất kỳ. Quan sát tài khoản được trả về khi không có lớp chặn.</p></details><p class="muted">Không nhập mật khẩu thật vào môi trường lab.</p></article></div>''')

        def support(self,message,audience):
            # Intentionally reflected HTML for this localhost XSS exercise.
            preview=message if message else '<p>Thông báo sẽ xuất hiện tại đây sau khi bạn bấm xem trước.</p>'
            self.page('Soạn thông báo','/support',f'''<p class="intro">Chuẩn bị nội dung hiển thị cho bảng tin nội bộ. Bản xem trước hỗ trợ định dạng HTML.</p><div class="grid"><article><h2>Nội dung thông báo</h2><form method="get" action="/support"><label for="audience">Người nhận</label><select name="audience" id="audience"><option>Toàn công ty</option><option>Phòng Hành chính</option></select><label for="message">Thông điệp</label><textarea id="message" name="message" rows="7" placeholder="Nhập nội dung thông báo…">{esc(message)}</textarea><button>Xem trước thông báo</button></form></article><article><div class="section-head"><h2>Bản xem trước</h2><span class="tag">{esc(audience)}</span></div><div id="message-preview" class="preview">{preview}</div></article></div><details><summary>Góc thực hành XSS</summary><p>Nội dung được phản chiếu thành HTML ở response, vì vậy payload nằm trong HTTP và WAMM có thể quan sát. Thử <code>&lt;iframe src="javascript:alert(\u0060xss\u0060)"&gt;</code>. Chỉ dùng hộp thoại hoặc dấu hiệu vô hại, không dùng dữ liệu người thật.</p></details>''')

        def documents(self,state):
            links=''.join(f'<a class="document" href="/documents/view?{urlencode({"file":p.name})}"><span class="file-mark">TXT</span><span><b>{esc(p.name)}</b><small>Tài liệu công khai · UTF-8</small></span><span>Mở tài liệu</span></a>' for p in sorted(state.public.iterdir()) if p.is_file())
            self.page('Thư viện tài liệu','/documents',f'<p class="intro">Hướng dẫn và biểu mẫu dùng trong văn phòng.</p><article>{links}</article><details><summary>Góc thực hành Path Traversal</summary><p>Chức năng xem tệp nhận tham số <code>file</code>. Một tài liệu giả lập riêng nằm tại <code>../private/internal-note.txt</code>. Thử thay đổi tham số từ trang xem tệp để kiểm tra việc vượt khỏi thư mục công khai.</p><p>Đọc tệp chỉ được phép trong vùng dữ liệu lab. Mọi đường dẫn ra ngoài vùng này sẽ bị từ chối.</p></details>')

        def document(self,state,filename):
            requested=(state.public/filename).resolve()
            if not requested.is_relative_to(state.files.resolve()):
                return self.page('Không được phép đọc tệp','/documents','<div class="notice error">Đường dẫn vượt khỏi vùng tệp của lab.</div>',403)
            if not requested.is_file():return self.page('Không tìm thấy tài liệu','/documents','<p>Tệp không tồn tại trong lab.</p>',404)
            text=requested.read_text(encoding='utf8')[:30000]
            self.page('Xem tài liệu','/documents',f'''<form method="get" action="/documents/view"><label for="file">Đường dẫn tệp</label><div class="search-row"><input id="file" name="file" value="{esc(filename)}"><button>Mở tài liệu</button></div></form><article><h2>{esc(filename)}</h2><pre id="document-content">{esc(text)}</pre></article><p class="muted">Các tệp của lab đều là dữ liệu giả.</p><a href="/documents">Về thư viện</a>''')

        def tools(self,host):
            result=''
            if host:
                try:
                    command,output,code=diagnostics(host)
                    result=f'<article><h2>Kết quả chẩn đoán</h2><p>Lệnh trong lab</p><pre>{esc(command)}</pre><p>Mã kết thúc: {code}</p><pre id="command-output">{esc(output)}</pre></article>'
                except ValueError as exc:result=f'<div class="notice error">{esc(exc)}</div>'
            self.page('Chẩn đoán kết nối','/tools',f'''<p class="intro">Kiểm tra phản hồi của máy chủ local trước khi báo sự cố.</p><article><form method="get" action="/tools"><label for="host">Máy chủ cần kiểm tra</label><div class="search-row"><input id="host" name="host" value="{esc(host or '127.0.0.1')}"><button>Chạy kiểm tra</button></div></form></article>{result}<details><summary>Góc thực hành OS Command Injection</summary><p>Dữ liệu nhập được ghép vào lệnh ping. Thử <code>127.0.0.1; whoami</code> để quan sát một lệnh bổ sung được chạy khi request được cho qua.</p><p>Lab giới hạn đích loopback, thời gian 6 giây và chỉ cho phép lệnh whoami, hostname, echo WAMM_LAB. Việc chèn lệnh là thật trong phạm vi này, không có shell tùy ý hoặc đích mạng bên ngoài.</p></details>''')

        def guide(self):
            self.page('Hướng dẫn thực hành','/guide','''<p class="intro">Thao tác trên các form của website để quan sát nội dung HTTP, kết quả học máy và tác động ở ứng dụng đích.</p><div class="guide-grid"><article><h2>SQL Injection</h2><p>Mở Sản phẩm, tìm kiếm tên hàng rồi thử điều kiện luôn đúng. Bạn cũng có thể thử tại form đăng nhập.</p><p><code>' OR 1=1-- </code></p><a href="/products">Mở danh mục</a></article><article><h2>XSS phản chiếu</h2><p>Mở Thông báo, nhập payload vào nội dung và bấm Xem trước. Nội dung sẽ được gửi bằng query thật.</p><p><code>&lt;iframe src="javascript:alert(\u0060xss\u0060)"&gt;</code></p><a href="/support">Mở trình soạn</a></article><article><h2>Path Traversal</h2><p>Mở một tài liệu và đổi đường dẫn để đọc tệp giả lập nằm ngoài thư mục công khai.</p><p><code>../private/internal-note.txt</code></p><a href="/documents">Mở thư viện</a></article><article><h2>OS Command Injection</h2><p>Nhập địa chỉ loopback kèm dấu phân tách và lệnh chẩn đoán được phép.</p><p><code>127.0.0.1; whoami</code></p><a href="/tools">Mở chẩn đoán</a></article></div><article><h2>Đối chiếu qua WAMM</h2><ol><li>Truy cập website qua cổng proxy, thường là 8088.</li><li>Thực hiện thao tác bình thường trước, sau đó nhập payload vào đúng form.</li><li>Quan sát thông báo WAMM và nhật ký trên dashboard.</li><li>Monitor cho request đi tiếp. Block chỉ từ chối attack có điểm trên ngưỡng.</li></ol><p>Hiệu ứng SQLi, XSS, traversal và lệnh bổ sung là kết quả của lab. Nhãn/điểm là kết quả model riêng biệt. Nếu model nhầm hoặc điểm thấp, ghi nhận đúng kết quả thay vì tự thay nhãn theo trang đang mở.</p></article>''')
    return Handler


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--port',type=int,default=8080)
    ap.add_argument('--data-dir',type=Path,default=BASE/'data')
    args=ap.parse_args()
    server=ThreadingHTTPServer(('127.0.0.1',args.port),make_handler(LabState(args.data_dir)))
    print(f'WAMM Web Lab ready at http://127.0.0.1:{server.server_port}',flush=True)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()


if __name__=='__main__':main()
