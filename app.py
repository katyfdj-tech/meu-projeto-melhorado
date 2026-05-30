import json
import os
import sqlite3
from datetime import datetime
from flask import Flask
from flask import render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'chave-super-secreta-adapta-2024'
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, 'registros.json')
DB_FILE = os.path.join(BASE_DIR, 'database.db')


def safe_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT DEFAULT 'user',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )'''
    )
    admin = conn.execute(
        'SELECT id FROM users WHERE username = ?', ('admin',)
    ).fetchone()
    if not admin:
        conn.execute(
            (
                'INSERT INTO users (username, password_hash, role) '
                'VALUES (?, ?, ?)'
            ),
            ('admin', generate_password_hash('admin123'), 'admin'),
        )
    conn.commit()
    conn.close()


def load_all_registros():
    try:
        with open(DATA_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def save_registros(data):
    with open(DATA_FILE, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


init_db()


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = get_db()
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()
        conn.close()
        if user and check_password_hash(
            user['password_hash'], password
        ):
            session['username'] = user['username']
            session['role'] = user['role']
            session['user_id'] = user['id']
            flash('Login realizado com sucesso!', 'success')
            return redirect(url_for('index'))
        else:
            flash('Usuário ou senha inválidos!', 'error')
    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        confirm = request.form.get('confirm_password', '')
        if not username or not password:
            flash('Preencha todos os campos!', 'error')
            return render_template('register.html')
        if password != confirm:
            flash('Senhas não conferem!', 'error')
            return render_template('register.html')
        conn = get_db()
        try:
            conn.execute(
                (
                    'INSERT INTO users (username, password_hash, role) '
                    'VALUES (?, ?, ?)'
                ),
                (username, generate_password_hash(password), 'user'),
            )
            conn.commit()
            flash('Conta criada com sucesso! Faça login.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Nome de usuário já existe!', 'error')
        finally:
            conn.close()
    return render_template('register.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('Logout realizado!', 'info')
    return redirect(url_for('login'))


@app.route('/')
def index():
    if 'username' not in session:
        return redirect(url_for('login'))
    username = session['username']
    role = session['role']
    all_reg = load_all_registros()
    if role == 'admin':
        registros = all_reg
    else:
        registros = [r for r in all_reg if r.get('username') == username]
    receita_total = sum(
        safe_float(r.get('valor'))
        for r in registros
        if r.get('tipo') == 'receita'
    )
    despesa_total = sum(
        safe_float(r.get('valor'))
        for r in registros
        if r.get('tipo') == 'despesa'
    )
    saldo = receita_total - despesa_total
    return render_template(
        'index.html',
        registros=registros,
        receita_total=receita_total,
        despesa_total=despesa_total,
        saldo=saldo,
        username=username,
        role=role,
    )


@app.route('/adicionar', methods=['POST'])
def adicionar():
    if 'username' not in session:
        return redirect(url_for('login'))
    descricao = request.form.get('descricao', '').strip()
    tipo = request.form.get('tipo', '')
    valor_text = request.form.get('valor', '').strip()

    if (
        not descricao
        or not valor_text
        or tipo not in ('receita', 'despesa')
    ):
        flash('Preencha todos os campos corretamente!', 'error')
        return redirect(url_for('index'))

    try:
        valor = float(valor_text)
    except ValueError:
        flash('Informe um valor numérico válido!', 'error')
        return redirect(url_for('index'))

    all_reg = load_all_registros()
    all_reg.append({
        'descricao': descricao,
        'valor': valor,
        'tipo': tipo,
        'username': session['username'],
        'data': datetime.now().strftime('%d/%m/%Y %H:%M')
    })
    save_registros(all_reg)
    return redirect(url_for('index'))


@app.route('/remover/<int:index>', methods=['POST'])
def remover(index):
    if 'username' not in session:
        return redirect(url_for('login'))
    all_reg = load_all_registros()
    if 0 <= index < len(all_reg):
        reg = all_reg[index]
        if (
            session['role'] == 'admin'
            or reg.get('username') == session['username']
        ):
            all_reg.pop(index)
            save_registros(all_reg)
    return redirect(url_for('index'))


@app.route('/admin')
def admin():
    if 'username' not in session or session['role'] != 'admin':
        return redirect(url_for('index'))
    conn = get_db()
    usuarios = conn.execute(
        'SELECT id, username, role, created_at '
        'FROM users'
    ).fetchall()
    conn.close()
    return render_template(
        'admin.html',
        usuarios=usuarios,
        username=session['username'],
        role=session['role'],
    )


@app.route('/alterar-senha', methods=['GET', 'POST'])
def alterar_senha():
    if 'username' not in session:
        return redirect(url_for('login'))
    if request.method == 'POST':
        senha_atual = request.form['senha_atual']
        nova_senha = request.form['nova_senha']
        confirmar = request.form['confirmar_senha']

        if nova_senha != confirmar:
            flash('Nova senha e confirmação não conferem!', 'error')
            return render_template('alterar_senha.html')

        conn = get_db()
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?',
            (session['username'],),
        ).fetchone()

        if not user or not check_password_hash(
            user['password_hash'], senha_atual
        ):
            conn.close()
            flash('Senha atual incorreta!', 'error')
            return render_template('alterar_senha.html')

        conn.execute(
            'UPDATE users SET password_hash = ? WHERE username = ?',
            (generate_password_hash(nova_senha), session['username']),
        )
        conn.commit()
        conn.close()
        flash('Senha alterada com sucesso!', 'success')
        return redirect(url_for('index'))

    return render_template('alterar_senha.html')


if __name__ == '__main__':
    app.run(debug=True)
