import os
import sqlite3
import secrets
import hashlib
import time
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

DB_PATH = os.path.join(os.path.dirname(__file__), 'database.db')
LOGIN_ATTEMPTS = {}
MAX_ATTEMPTS = 5
LOCKOUT_TIME = 300

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            is_active BOOLEAN DEFAULT 1,
            role TEXT DEFAULT 'user'
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            ip_address TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            success BOOLEAN,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT,
            ip_address TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    conn.commit()
    conn.close()

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    password_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt.encode('utf-8'),
        100000
    )
    return password_hash.hex(), salt

def verify_password(password, stored_hash, salt):
    password_hash, _ = hash_password(password, salt)
    return password_hash == stored_hash

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Silakan login terlebih dahulu!', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Silakan login terlebih dahulu!', 'warning')
            return redirect(url_for('login'))
        conn = get_db()
        user = conn.execute('SELECT role FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        conn.close()
        if not user or user['role'] != 'admin':
            flash('Akses ditolak! Hanya admin yang bisa mengakses halaman ini.', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

def log_activity(user_id, action, ip_address):
    conn = get_db()
    conn.execute(
        'INSERT INTO activity_logs (user_id, action, ip_address) VALUES (?, ?, ?)',
        (user_id, action, ip_address)
    )
    conn.commit()
    conn.close()

def check_rate_limit(ip_address):
    current_time = time.time()
    if ip_address in LOGIN_ATTEMPTS:
        attempts, lockout_until = LOGIN_ATTEMPTS[ip_address]
        if current_time < lockout_until:
            remaining = int(lockout_until - current_time)
            return False, remaining
        elif current_time >= lockout_until:
            LOGIN_ATTEMPTS[ip_address] = (0, 0)
    return True, 0

def record_failed_attempt(ip_address):
    current_time = time.time()
    if ip_address in LOGIN_ATTEMPTS:
        attempts, _ = LOGIN_ATTEMPTS[ip_address]
        attempts += 1
        if attempts >= MAX_ATTEMPTS:
            LOGIN_ATTEMPTS[ip_address] = (attempts, current_time + LOCKOUT_TIME)
        else:
            LOGIN_ATTEMPTS[ip_address] = (attempts, 0)
    else:
        LOGIN_ATTEMPTS[ip_address] = (1, 0)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        if len(username) < 4:
            flash('Username minimal 4 karakter!', 'danger')
            return redirect(url_for('register'))

        if len(password) < 8:
            flash('Password minimal 8 karakter!', 'danger')
            return redirect(url_for('register'))

        if password != confirm_password:
            flash('Password tidak cocok!', 'danger')
            return redirect(url_for('register'))

        if not any(c.isupper() for c in password):
            flash('Password harus mengandung huruf besar!', 'danger')
            return redirect(url_for('register'))

        if not any(c.isdigit() for c in password):
            flash('Password harus mengandung angka!', 'danger')
            return redirect(url_for('register'))

        password_hash, salt = hash_password(password)

        conn = get_db()
        try:
            conn.execute(
                'INSERT INTO users (username, password_hash, salt, email) VALUES (?, ?, ?, ?)',
                (username, password_hash, salt, email)
            )
            conn.commit()
            flash('Registrasi berhasil! Silakan login.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username atau email sudah terdaftar!', 'danger')
            return redirect(url_for('register'))
        finally:
            conn.close()

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    ip_address = request.remote_addr

    allowed, remaining = check_rate_limit(ip_address)
    if not allowed:
        flash(f'Terlalu banyak percobaan gagal. Coba lagi dalam {remaining} detik.', 'danger')
        return redirect(url_for('login'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        remember = request.form.get('remember')

        conn = get_db()
        user = conn.execute(
            'SELECT * FROM users WHERE username = ? AND is_active = 1',
            (username,)
        ).fetchone()

        if user and verify_password(password, user['password_hash'], user['salt']):
            session.permanent = True
            app.permanent_session_lifetime = timedelta(hours=24) if remember else timedelta(minutes=30)

            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']

            conn.execute(
                'UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?',
                (user['id'],)
            )
            conn.execute(
                'INSERT INTO login_logs (user_id, ip_address, success) VALUES (?, ?, 1)',
                (user['id'], ip_address)
            )
            conn.commit()
            conn.close()

            log_activity(user['id'], 'Login berhasil', ip_address)

            if ip_address in LOGIN_ATTEMPTS:
                del LOGIN_ATTEMPTS[ip_address]

            flash(f'Selamat datang, {user["username"]}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            conn.execute(
                'INSERT INTO login_logs (user_id, ip_address, success) VALUES (?, ?, 0)',
                (user['id'] if user else None, ip_address)
            )
            conn.commit()
            conn.close()

            record_failed_attempt(ip_address)

            flash('Username atau password salah!', 'danger')

    return render_template('login.html')

@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    logs = conn.execute(
        'SELECT * FROM activity_logs WHERE user_id = ? ORDER BY timestamp DESC LIMIT 10',
        (session['user_id'],)
    ).fetchall()
    conn.close()
    return render_template('dashboard.html', user=user, logs=logs)

@app.route('/admin')
@admin_required
def admin_panel():
    conn = get_db()
    users = conn.execute('SELECT * FROM users ORDER BY created_at DESC').fetchall()
    login_logs = conn.execute(
        'SELECT ll.*, u.username FROM login_logs ll LEFT JOIN users u ON ll.user_id = u.id ORDER BY ll.timestamp DESC LIMIT 20'
    ).fetchall()
    conn.close()
    return render_template('admin.html', users=users, login_logs=login_logs)

@app.route('/logout')
def logout():
    if 'user_id' in session:
        log_activity(session['user_id'], 'Logout', request.remote_addr)
    session.clear()
    flash('Anda telah logout.', 'info')
    return redirect(url_for('index'))

@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'POST':
        old_password = request.form.get('old_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')

        conn = get_db()
        user = conn.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()

        if not verify_password(old_password, user['password_hash'], user['salt']):
            flash('Password lama salah!', 'danger')
            return redirect(url_for('change_password'))

        if new_password != confirm_password:
            flash('Password baru tidak cocok!', 'danger')
            return redirect(url_for('change_password'))

        if len(new_password) < 8:
            flash('Password baru minimal 8 karakter!', 'danger')
            return redirect(url_for('change_password'))

        password_hash, salt = hash_password(new_password)
        conn.execute(
            'UPDATE users SET password_hash = ?, salt = ? WHERE id = ?',
            (password_hash, salt, session['user_id'])
        )
        conn.commit()
        conn.close()

        log_activity(session['user_id'], 'Password diubah', request.remote_addr)
        flash('Password berhasil diubah!', 'success')
        return redirect(url_for('dashboard'))

    return render_template('change_password.html')

@app.route('/profile')
@login_required
def profile():
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    logs = conn.execute(
        'SELECT * FROM login_logs WHERE user_id = ? ORDER BY timestamp DESC LIMIT 5',
        (session['user_id'],)
    ).fetchall()
    conn.close()
    return render_template('profile.html', user=user, logs=logs)

@app.route('/api/check-session')
def check_session():
    return {'logged_in': 'user_id' in session}

init_db()

conn = get_db()
admin_exists = conn.execute('SELECT id FROM users WHERE username = ?', ('admin',)).fetchone()
if not admin_exists:
    password_hash, salt = hash_password('Admin123!')
    conn.execute(
        'INSERT INTO users (username, password_hash, salt, email, role) VALUES (?, ?, ?, ?, ?)',
        ('admin', password_hash, salt, 'admin@kenzt.dev', 'admin')
    )
    conn.commit()
    print("=" * 50)
    print("AKUN DEFAULT DIBUAT:")
    print("Username: admin")
    print("Password: Admin123!")
    print("=" * 50)
conn.close()

if __name__ == '__main__':
    print("\nServer berjalan di: http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, debug=False)
