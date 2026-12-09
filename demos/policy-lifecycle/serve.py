"""RQ2/RQ5 research notes: local Markdown document backed by SQLite."""
import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import re
from pathlib import Path
import sqlite3
from threading import Thread
from urllib.parse import unquote, urlsplit
import webbrowser

PACKAGE = Path(__file__).resolve().parent
ROOT = PACKAGE / 'site'
SEED = PACKAGE / 'seed'
LOCAL_DB = PACKAGE / '.data' / 'issues.sqlite3'
MAX_CONTENT = 256 * 1024
NOTE_ROUTE = re.compile(r'/api/notes/(issues|[0-9a-f]{32})')
IMAGE_ROUTE = re.compile(r'/api/note-images/([0-9a-f]{64})')
MAX_IMAGE = 10 * 1024 * 1024
NOTE_IMAGE_REF = re.compile(r'/api/note-images/([0-9a-f]{64})(?![0-9a-f])')
IMAGE_SUFFIX = {'image/png': '.png', 'image/jpeg': '.jpg', 'image/gif': '.gif', 'image/webp': '.webp'}


def image_type(data):
    if data.startswith(b'\x89PNG\r\n\x1a\n') and data[12:16] == b'IHDR':
        return 'image/png'
    if data.startswith(b'\xff\xd8\xff'):
        return 'image/jpeg'
    if data.startswith((b'GIF87a', b'GIF89a')):
        return 'image/gif'
    if data.startswith(b'RIFF') and data[8:12] == b'WEBP':
        return 'image/webp'
    return None


def referenced_images(documents):
    return sorted({image_id for note in documents for image_id in NOTE_IMAGE_REF.findall(note['content'])})


def document_fingerprint(note):
    fields = json.dumps([note['title'], note['content']], ensure_ascii=False, separators=(',', ':'))
    return hashlib.sha256(fields.encode('utf-8')).hexdigest()


def load_snapshot(source, manifest):
    snapshot = json.loads(manifest)
    documents = snapshot['notes']
    if snapshot.get('version') != 1 or not isinstance(documents, list):
        raise ValueError('Unsupported records snapshot')
    ids = set()
    for note in documents:
        if (set(note) != {'id', 'title', 'content', 'revision', 'updated_at'}
                or not NOTE_ROUTE.fullmatch('/api/notes/' + note['id']) or note['id'] in ids
                or not 1 <= len(note['title'].strip()) <= 120
                or len(note['content'].encode('utf-8')) > MAX_CONTENT
                or type(note['revision']) is not int or note['revision'] < 0):
            raise ValueError('Invalid record in snapshot')
        ids.add(note['id'])
    images = []
    for image_id in referenced_images(documents):
        files = list((source / 'images').glob(image_id + '.*'))
        if len(files) != 1 or not files[0].is_file() or files[0].stat().st_size > MAX_IMAGE:
            raise ValueError(f'Missing or invalid record image: {image_id}')
        path = files[0]
        data = path.read_bytes()
        mime = image_type(data)
        if IMAGE_SUFFIX.get(mime) != path.suffix or hashlib.sha256(data).hexdigest() != image_id:
            raise ValueError(f'Record image does not match its reference: {image_id}')
        images.append((image_id, mime, data))
    replaces = snapshot.get('replaces', {})
    if not isinstance(replaces, dict) or any(
        note_id not in ids or not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)
        for note_id, digest in replaces.items()
    ):
        raise ValueError('Invalid previous record fingerprints')
    return documents, images, replaces


def export_snapshot(database, destination):
    if (destination / 'documents.json').exists():
        raise ValueError('Choose a new directory for the records snapshot')
    with closing(sqlite3.connect(database.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        documents = [dict(row) for row in db.execute(
            'SELECT id, title, content, revision, updated_at FROM documents ORDER BY rowid')]
        images = []
        for image_id in referenced_images(documents):
            row = db.execute('SELECT mime, data FROM note_images WHERE id=?', (image_id,)).fetchone()
            if (row is None or image_type(row['data']) != row['mime'] or row['mime'] not in IMAGE_SUFFIX
                    or hashlib.sha256(row['data']).hexdigest() != image_id):
                raise ValueError(f'Missing or invalid record image: {image_id}')
            images.append((image_id, row['mime'], row['data']))
    media = destination / 'images'
    media.mkdir(parents=True, exist_ok=True)
    for image_id, mime, data in images:
        (media / (image_id + IMAGE_SUFFIX[mime])).write_bytes(data)
    (destination / 'documents.json').write_text(
        json.dumps({'version': 1, 'notes': documents}, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


class NotesStore:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('CREATE TABLE IF NOT EXISTS documents '
                       '(id TEXT PRIMARY KEY, content TEXT NOT NULL, revision INTEGER NOT NULL, updated_at TEXT)')
            db.execute('BEGIN IMMEDIATE')
            if 'title' not in {r['name'] for r in db.execute('PRAGMA table_info(documents)')}:
                db.execute("ALTER TABLE documents ADD COLUMN title TEXT NOT NULL DEFAULT '研究记录'")
            db.execute("INSERT OR IGNORE INTO documents(id, content, revision) VALUES ('issues', '', 0)")
            db.execute('CREATE TABLE IF NOT EXISTS note_images '
                       '(id TEXT PRIMARY KEY, mime TEXT NOT NULL, data BLOB NOT NULL)')

    def initialize_from(self, seed):
        manifest_path = seed / 'documents.json'
        if not manifest_path.is_file():
            return
        manifest = manifest_path.read_bytes()
        publication = 'seed:' + hashlib.sha256(manifest).hexdigest()
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS snapshot_metadata (name TEXT PRIMARY KEY)')
            if db.execute('SELECT 1 FROM snapshot_metadata WHERE name=?', (publication,)).fetchone():
                return
            initialized = db.execute("SELECT 1 FROM snapshot_metadata WHERE name='initial_seed'").fetchone()
            existing_notes = db.execute(
                "SELECT 1 FROM documents WHERE id != 'issues' OR revision != 0 OR content != ''").fetchone()
            existing_images = db.execute('SELECT 1 FROM note_images LIMIT 1').fetchone()
            fresh = not (initialized or existing_notes or existing_images)
            documents, images, replaces = load_snapshot(seed, manifest)
            if fresh:
                db.executemany('INSERT INTO note_images VALUES (?, ?, ?)', images)
                db.executemany('INSERT OR REPLACE INTO documents(id, title, content, revision, updated_at) '
                               'VALUES (:id, :title, :content, :revision, :updated_at)', documents)
            elif replaces:
                db.executemany('INSERT OR IGNORE INTO note_images VALUES (?, ?, ?)', images)
                for note in documents:
                    self.install_published_note(db, note, replaces.get(note['id']))
            db.execute("INSERT OR IGNORE INTO snapshot_metadata VALUES ('initial_seed')")
            db.execute('INSERT INTO snapshot_metadata VALUES (?)', (publication,))

    @staticmethod
    def install_published_note(db, note, previous):
        current = db.execute('SELECT title, content, revision FROM documents WHERE id=?',
                             (note['id'],)).fetchone()
        if current is not None:
            if previous is None:
                return
            current_fingerprint = document_fingerprint(current)
            latest = document_fingerprint(note)
            if current_fingerprint == latest:
                return
            if current_fingerprint == previous:
                revision = max(current['revision'] + 1, note['revision'])
                db.execute('UPDATE documents SET title=?, content=?, revision=?, updated_at=? WHERE id=?',
                           (note['title'], note['content'], revision, note['updated_at'], note['id']))
                return
            published_id = hashlib.sha256((note['id'] + ':' + latest).encode()).hexdigest()[:32]
            note = {**note, 'id': published_id, 'title': note['title'][:114] + '（发布版）'}
        db.execute('INSERT OR IGNORE INTO documents(id, title, content, revision, updated_at) '
                   'VALUES (:id, :title, :content, :revision, :updated_at)', note)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def list_notes(self):
        with self.connect() as db:
            return [dict(row) for row in db.execute('SELECT id, title FROM documents ORDER BY rowid')]

    def store_image(self, data, mime):
        image_id = hashlib.sha256(data).hexdigest()
        with self.connect() as db:
            db.execute('INSERT OR IGNORE INTO note_images VALUES (?, ?, ?)', (image_id, mime, data))
        return '/api/note-images/' + image_id

    def read_image(self, image_id):
        with self.connect() as db:
            return db.execute('SELECT mime, data FROM note_images WHERE id=?', (image_id,)).fetchone()

    def read(self, note_id):
        with self.connect() as db:
            row = db.execute('SELECT * FROM documents WHERE id=?', (note_id,)).fetchone()
            return dict(row) if row else None

    def write(self, note_id, content, revision, title):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            current = db.execute('SELECT revision, title FROM documents WHERE id=?', (note_id,)).fetchone()
            now = datetime.now(timezone.utc).isoformat(timespec='milliseconds')
            if current is None:
                if revision != 0 or title is None:
                    return None
                db.execute('INSERT INTO documents(id, title, content, revision, updated_at) VALUES (?, ?, ?, 1, ?)',
                           (note_id, title, content, now))
            else:
                if revision != current['revision']:
                    return None
                title = current['title'] if title is None else title
                db.execute('UPDATE documents SET title=?, content=?, revision=?, updated_at=? WHERE id=?',
                           (title, content, revision + 1, now, note_id))
            return {'id': note_id, 'title': title, 'content': content, 'revision': revision + 1, 'updated_at': now}


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, store, **kwargs):
        self.store = store
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def log_message(self, fmt, *args):
        # Request paths only; Markdown contents are never written to logs.
        super().log_message(fmt, *args)

    def valid_host(self):
        allowed = {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}
        return self.headers.get('Host') in allowed

    def json_response(self, status, value):
        data = json.dumps(value, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)

    def end_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'same-origin')
        super().end_headers()

    def do_GET(self):
        if not self.valid_host():
            return self.json_response(403, {'error': '仅支持本机访问。'})
        path = urlsplit(self.path).path
        image = IMAGE_ROUTE.fullmatch(path)
        if image:
            try:
                row = self.store.read_image(image[1])
            except sqlite3.Error:
                return self.json_response(503, {'error': '暂时无法读取图片。'})
            if row is None:
                return self.json_response(404, {'error': '找不到图片。'})
            self.send_response(200)
            self.send_header('Content-Type', row['mime'])
            self.send_header('Content-Length', str(len(row['data'])))
            self.send_header('Cache-Control', 'private, max-age=31536000, immutable')
            self.send_header('Content-Security-Policy', "default-src 'none'; sandbox")
            self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(row['data'])
            return
        match = NOTE_ROUTE.fullmatch(path)
        if path in ('/api/notes', '/api/issues') or match:
            try:
                if path == '/api/notes':
                    return self.json_response(200, {'notes': self.store.list_notes(), 'image_upload': True})
                doc = self.store.read(match[1] if match else 'issues')
                if doc is None:
                    return self.json_response(404, {'error': '找不到这篇记录。'})
                return self.json_response(200, doc if match else self.legacy_view(doc))
            except sqlite3.Error:
                return self.json_response(503, {'error': '暂时无法读取记录，请稍后重试。'})
        if path.startswith('/api/'):
            return self.json_response(404, {'error': '接口不存在。'})
        resolved = Path(self.translate_path(self.path)).resolve()
        if not resolved.is_relative_to(ROOT) or any(part.startswith('.') for part in Path(unquote(path)).parts):
            return self.send_error(404)
        if resolved.suffix in ('.sqlite', '.sqlite3', '.db'):
            return self.send_error(404)
        return super().do_GET() if self.command != 'HEAD' else super().do_HEAD()

    def do_HEAD(self):
        return self.do_GET()

    def list_directory(self, path):
        self.send_error(404)
        return None

    def do_POST(self):
        if not self.valid_host() or self.headers.get('Origin') != 'http://' + self.headers.get('Host', ''):
            return self.json_response(403, {'error': '请从当前页面插入图片。'})
        if urlsplit(self.path).path != '/api/note-images':
            return self.json_response(404, {'error': '接口不存在。'})
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_IMAGE:
            return self.json_response(413, {'error': '请选择非空图片，每张最大 10 MB。'})
        data = self.rfile.read(length)
        mime = image_type(data)
        if len(data) != length or not mime or mime != self.headers.get_content_type():
            return self.json_response(415, {'error': '支持 PNG、JPEG、GIF 和 WebP 图片。'})
        try:
            url = self.store.store_image(data, mime)
        except sqlite3.Error:
            return self.json_response(503, {'error': '图片保存失败，请重新插入。'})
        self.json_response(201, {'url': url})

    def do_PUT(self):
        if not self.valid_host() or self.headers.get('Origin') != 'http://' + self.headers.get('Host', ''):
            return self.json_response(403, {'error': '请从当前页面保存。'})
        path = urlsplit(self.path).path
        match = NOTE_ROUTE.fullmatch(path)
        if path != '/api/issues' and not match:
            return self.json_response(404, {'error': '接口不存在。'})
        if self.headers.get_content_type() != 'application/json':
            return self.json_response(415, {'error': '需要 JSON 请求。'})
        try:
            length = int(self.headers.get('Content-Length', '-1'))
            if length < 0 or length > MAX_CONTENT * 4:
                return self.json_response(413, {'error': '内容太长，请缩短后保存。'})
            value = json.loads(self.rfile.read(length).decode('utf-8'))
            fields = {'content', 'revision', 'title'} if match else {'content', 'revision'}
            if (not isinstance(value, dict) or set(value) != fields
                    or not isinstance(value['content'], str) or type(value['revision']) is not int
                    or value['revision'] < 0):
                raise ValueError('invalid document')
            title = value.get('title')
            if match:
                if not isinstance(title, str) or not 1 <= len(title.strip()) <= 120:
                    raise ValueError('invalid title')
                title = title.strip()
                title.encode('utf-8')
            if len(value['content'].encode('utf-8')) > MAX_CONTENT:
                return self.json_response(413, {'error': '内容太长，请缩短后保存。'})
        except (ValueError, UnicodeError):
            return self.json_response(400, {'error': '记录格式不正确。'})
        try:
            result = self.store.write(match[1] if match else 'issues', value['content'], value['revision'], title)
            if result is None:
                return self.json_response(409, {'error': '另一个窗口已更新记录。你的草稿已保留，请先读取已保存版本。'})
            return self.json_response(200, result if match else self.legacy_view(result))
        except sqlite3.Error:
            return self.json_response(503, {'error': '暂时无法保存，草稿仍保留在当前页面。'})

    @staticmethod
    def legacy_view(doc):
        return {key: doc[key] for key in ('content', 'revision', 'updated_at')}


def make_server(host, port, db_path, seed=None):
    if Path(db_path).resolve().is_relative_to(ROOT):
        raise ValueError('Database must be outside the served document root')
    store = NotesStore(db_path)
    if seed is not None:
        store.initialize_from(seed)
    return ThreadingHTTPServer((host, port), partial(Handler, store=store))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Run the local policy flowchart and its editable records.')
    parser.add_argument('--port', type=int, default=8768)
    parser.add_argument('--db', type=Path, default=LOCAL_DB)
    parser.add_argument('--open', action=argparse.BooleanOptionalAction, default=False,
                        help='Open the local page in your browser')
    parser.add_argument('--export-records', type=Path, metavar='DIRECTORY', help='Export saved notes and attached images')
    args = parser.parse_args()
    try:
        if args.export_records:
            export_snapshot(args.db, args.export_records)
            print(f'Records exported to {args.export_records.resolve()}')
        else:
            with make_server('127.0.0.1', args.port, args.db, seed=SEED) as server:
                url = f'http://127.0.0.1:{server.server_port}/'
                print(f'Policy lifecycle ready at {url}', flush=True)
                if args.open:
                    Thread(target=webbrowser.open, args=(url,), daemon=True).start()
                server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f'{exc}\n')
