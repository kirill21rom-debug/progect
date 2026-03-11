from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from datetime import datetime, timedelta
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import os
import json
import base64
import hashlib
import secrets
import struct

# Получаем абсолютный путь к директории проекта
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, 'templates')
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
SECRETS_FOLDER = os.path.join(BASE_DIR, '.secrets')
ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg', 'gif', 'doc', 'docx', 'txt', 'zip'}

print(f"Базовый каталог: {BASE_DIR}")
print(f"Каталог шаблонов: {TEMPLATES_DIR}")
print(f"Папка для загрузок: {UPLOAD_FOLDER}")

# Создаем папки если их нет
for folder in [TEMPLATES_DIR, UPLOAD_FOLDER, SECRETS_FOLDER]:
    if not os.path.exists(folder):
        os.makedirs(folder)
        print(f"Создана папка: {folder}")

app = Flask(__name__, template_folder=TEMPLATES_DIR)


# === КОНФИГУРАЦИЯ БЕЗОПАСНОСТИ ===
class SecurityConfig:
    # Генерация ключей при первом запуске
    @staticmethod
    def generate_or_load_keys():
        keys_file = os.path.join(SECRETS_FOLDER, 'encryption_keys.json')

        if os.path.exists(keys_file):
            with open(keys_file, 'r') as f:
                keys = json.load(f)
                print("Ключи шифрования загружены из файла")
        else:
            print("Генерация новых ключей шифрования...")

            # Ключ для шифрования БД (Fernet)
            db_key = Fernet.generate_key()

            # Ключ для шифрования файлов
            file_key = Fernet.generate_key()

            # Мастер-ключ (должен храниться отдельно в production)
            master_key = base64.b64encode(os.urandom(32)).decode()

            # Соль для деривации ключей
            salt = os.urandom(16)

            keys = {
                'db_key': base64.b64encode(db_key).decode(),
                'file_key': base64.b64encode(file_key).decode(),
                'master_key': master_key,
                'salt': base64.b64encode(salt).decode(),
                'pepper': base64.b64encode(os.urandom(16)).decode()  # Pepper для хеширования
            }

            with open(keys_file, 'w') as f:
                json.dump(keys, f)
            os.chmod(keys_file, 0o600)  # Только для владельца

            print("Новые ключи шифрования сгенерированы и сохранены")

        return keys


# Загружаем ключи
KEYS = SecurityConfig.generate_or_load_keys()

# Инициализируем шифрование
DB_CIPHER = Fernet(base64.b64decode(KEYS['db_key']))
FILE_CIPHER = Fernet(base64.b64decode(KEYS['file_key']))
SALT = base64.b64decode(KEYS['salt'])
PEPPER = base64.b64decode(KEYS['pepper'])

app.config['SECRET_KEY'] = KEYS['master_key']  # Используем мастер-ключ как секрет Flask
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{os.path.join(BASE_DIR, "military.db")}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # 10 MB максимум

# Конфигурация шифрования
app.config['ENCRYPTION_ENABLED'] = True

db = SQLAlchemy(app)
migrate = Migrate(app, db)


# === ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ШИФРОВАНИЯ ===
class DataEncryption:
    @staticmethod
    def encrypt_field(data):
        """Шифрование текстовых полей БД"""
        if not app.config['ENCRYPTION_ENABLED'] or not data:
            return data

        try:
            if isinstance(data, str):
                data = data.encode('utf-8')
            encrypted = DB_CIPHER.encrypt(data)
            return base64.b64encode(encrypted).decode('utf-8')
        except Exception as e:
            print(f"Ошибка шифрования: {e}")
            return data

    @staticmethod
    def decrypt_field(encrypted_data):
        """Дешифрование текстовых полей БД"""
        if not app.config['ENCRYPTION_ENABLED'] or not encrypted_data:
            return encrypted_data

        try:
            # Проверяем, зашифрованы ли данные (смотрим на формат base64)
            if isinstance(encrypted_data, str) and encrypted_data.startswith('gAAAA'):
                encrypted_bytes = base64.b64decode(encrypted_data.encode('utf-8'))
                decrypted = DB_CIPHER.decrypt(encrypted_bytes)
                return decrypted.decode('utf-8')
            return encrypted_data
        except Exception as e:
            print(f"Ошибка дешифрования: {e}")
            # Если не удалось расшифровать, возвращаем как есть (для обратной совместимости)
            return encrypted_data

    @staticmethod
    def encrypt_file(file_data):
        """Шифрование содержимого файлов"""
        if not app.config['ENCRYPTION_ENABLED']:
            return file_data

        try:
            encrypted = FILE_CIPHER.encrypt(file_data)
            return encrypted
        except Exception as e:
            print(f"Ошибка шифрования файла: {e}")
            return file_data

    @staticmethod
    def decrypt_file(encrypted_data):
        """Дешифрование содержимого файлов"""
        if not app.config['ENCRYPTION_ENABLED']:
            return encrypted_data

        try:
            decrypted = FILE_CIPHER.decrypt(encrypted_data)
            return decrypted
        except Exception as e:
            print(f"Ошибка дешифрования файла: {e}")
            return encrypted_data

    @staticmethod
    def hash_password(password):
        """Безопасное хеширование паролей с salt и pepper"""
        # Добавляем pepper к паролю
        peppered_password = password.encode() + PEPPER

        # Используем PBKDF2 с SHA256
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=SALT,
            iterations=100000,
            backend=default_backend()
        )

        # Генерируем ключ и преобразуем в строку
        key = kdf.derive(peppered_password)
        return base64.b64encode(key).decode()

    @staticmethod
    def verify_password(password, hashed_password):
        """Проверка пароля"""
        try:
            # Добавляем pepper к паролю
            peppered_password = password.encode() + PEPPER

            # Проверяем пароль
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=SALT,
                iterations=100000,
                backend=default_backend()
            )

            kdf.verify(peppered_password, base64.b64decode(hashed_password))
            return True
        except Exception:
            return False


# === МОДЕЛИ ===
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False)
    surname = db.Column(db.String(50), nullable=False)
    login = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(20), nullable=False)
    class_name = db.Column(db.String(10), nullable=False)
    is_online = db.Column(db.Boolean, default=False)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        # Используем улучшенное хеширование
        self.password_hash = DataEncryption.hash_password(password)

    def check_password(self, password):
        # Проверяем через улучшенную систему
        if self.password_hash and len(self.password_hash) == 44:  # Проверяем формат нового хеша
            return DataEncryption.verify_password(password, self.password_hash)
        else:
            # Для обратной совместимости с старыми паролями
            return check_password_hash(self.password_hash, password)


class UserFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    file_name = db.Column(db.String(255), nullable=False)
    original_name = db.Column(db.String(255), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    file_type = db.Column(db.String(50), nullable=False)
    category = db.Column(db.String(50), default='other')
    description = db.Column(db.Text)
    upload_date = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship('User', backref=db.backref('files', lazy=True))


class TripStatus(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    status = db.Column(db.String(20), default='unknown')
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    user = db.relationship('User', backref=db.backref('trip_status', uselist=False))


class SecurityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=True)
    action = db.Column(db.String(100), nullable=False)
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.Text)
    details = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


# === СЕРВИС ЛОГИРОВАНИЯ ===
class SecurityLogger:
    @staticmethod
    def log_action(action, user_id=None, details=None):
        """Логирование действий пользователей"""
        try:
            log = SecurityLog(
                user_id=user_id,
                action=action,
                ip_address=request.remote_addr if request else None,
                user_agent=request.user_agent.string if request else None,
                details=details
            )
            db.session.add(log)
            db.session.commit()
        except Exception as e:
            print(f"Ошибка логирования: {e}")
            db.session.rollback()


# Создание таблиц
def init_db():
    with app.app_context():
        try:
            db.create_all()
            print("База данных инициализирована")

            # Проверяем существование admin пользователя
            admin = User.query.filter_by(login='admin').first()
            if not admin:
                admin = User(
                    name='Admin',
                    surname='System',
                    login='admin',
                    status='teacher',
                    class_name='Администрация'
                )
                admin.set_password('admin123')
                db.session.add(admin)
                db.session.commit()
                print("Создан администратор: admin / admin123")

        except Exception as e:
            print(f"Ошибка при создании таблиц: {e}")
            db.drop_all()
            db.create_all()
            print("Таблицы пересозданы успешно")


def allowed_file(filename):
    return '.' in filename and \
        filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


# === МАРШРУТЫ ===

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        session.pop('_flashes', None)

    if request.method == 'POST':
        try:
            name = request.form.get('name', '').strip()
            surname = request.form.get('surname', '').strip()
            login = request.form.get('login', '').strip()
            password = request.form.get('password', '')
            password2 = request.form.get('password2', '')
            status = request.form.get('status', 'student')
            class_name = request.form.get('class', 'Не указан').strip()

            print(f"Регистрация: {name} {surname}, логин: {login}")

            session.pop('_flashes', None)

            # Валидация
            if not all([name, surname, login, password]):
                flash('Все обязательные поля должны быть заполнены!', 'error')
                return render_template('register.html',
                                       name=name,
                                       surname=surname,
                                       login=login,
                                       class_name=class_name,
                                       status=status)

            if password != password2:
                flash('Пароли не совпадают!', 'error')
                return render_template('register.html',
                                       name=name,
                                       surname=surname,
                                       login=login,
                                       class_name=class_name,
                                       status=status)

            if len(password) < 6:
                flash('Пароль должен содержать минимум 6 символов!', 'error')
                return render_template('register.html',
                                       name=name,
                                       surname=surname,
                                       login=login,
                                       class_name=class_name,
                                       status=status)

            existing_user = User.query.filter_by(login=login).first()
            if existing_user:
                flash('Пользователь с таким логином уже существует!', 'error')
                return render_template('register.html',
                                       name=name,
                                       surname=surname,
                                       login=login,
                                       class_name=class_name,
                                       status=status)

            user = User(
                name=name,
                surname=surname,
                login=login,
                status=status,
                class_name=class_name,
                is_online=False
            )
            user.set_password(password)

            db.session.add(user)
            db.session.commit()

            SecurityLogger.log_action('REGISTRATION_SUCCESS', user.id)

            flash('Регистрация успешна! Теперь вы можете войти.', 'success')
            print(f"Пользователь {login} зарегистрирован")

            return redirect(url_for('login'))

        except Exception as e:
            db.session.rollback()
            SecurityLogger.log_action('REGISTRATION_ERROR', None, str(e))
            print(f"Ошибка регистрации: {e}")
            flash(f'Ошибка при регистрации: {str(e)}', 'error')
            return render_template('register.html',
                                   name=request.form.get('name', ''),
                                   surname=request.form.get('surname', ''),
                                   login=request.form.get('login', ''),
                                   class_name=request.form.get('class', ''),
                                   status=request.form.get('status', 'student'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        session.pop('_flashes', None)

    if request.method == 'POST':
        login_input = request.form.get('login', '').strip()
        password = request.form.get('password', '')

        print(f"Попытка входа: {login_input}")

        user = User.query.filter_by(login=login_input).first()

        if user and user.check_password(password):
            session['user_id'] = user.id
            session['username'] = f"{user.name} {user.surname}"
            session['status'] = user.status
            session['class'] = user.class_name
            session['login'] = user.login

            try:
                user.is_online = True
                user.last_seen = datetime.utcnow()
                db.session.commit()
            except Exception as e:
                print(f"Ошибка при обновлении статуса: {e}")

            SecurityLogger.log_action('LOGIN_SUCCESS', user.id, f"IP: {request.remote_addr}")

            flash('Вы успешно вошли в систему!', 'success')
            print(f"Успешный вход: {user.login}")

            if user.status == 'teacher':
                return redirect(url_for('teacher_dashboard'))
            else:
                return redirect(url_for('student_main'))
        else:
            session.pop('_flashes', None)
            SecurityLogger.log_action('LOGIN_FAILED', None, f"Логин: {login_input}")
            flash('Неверный логин или пароль!', 'error')
            print("Неверные учетные данные")

    return render_template('login.html')


@app.route('/student/main')
def student_main():
    if 'user_id' not in session:
        flash('Пожалуйста, войдите в систему.', 'warning')
        return redirect(url_for('login'))

    user = User.query.get(session['user_id'])
    if not user:
        session.clear()
        return redirect(url_for('login'))

    return render_template('student_main.html', user=user)


@app.route('/teacher/dashboard')
def teacher_dashboard():
    if 'user_id' not in session:
        flash('Пожалуйста, войдите в систему.', 'warning')
        return redirect(url_for('login'))

    user = User.query.get(session['user_id'])
    if not user or user.status != 'teacher':
        flash('Доступ только для преподавателей', 'error')
        return redirect(url_for('student_main'))

    users = User.query.all()
    return render_template('teacher_dashboard.html', users=users, current_user=user)


@app.route('/student/profile')
def student_profile():
    if 'user_id' not in session:
        flash('Пожалуйста, войдите в систему.', 'warning')
        return redirect(url_for('login'))

    user = User.query.get(session['user_id'])
    if not user:
        return redirect(url_for('login'))

    return render_template('profile.html', user=user)


@app.route('/teacher/profile')
def teacher_profile():
    if 'user_id' not in session:
        flash('Пожалуйста, войдите в систему.', 'warning')
        return redirect(url_for('login'))

    user = User.query.get(session['user_id'])
    if not user or user.status != 'teacher':
        flash('Доступ только для преподавателей', 'error')
        return redirect(url_for('student_main'))

    return render_template('profile_teacher.html', user=user)


@app.route('/profile')
def profile():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user = User.query.get(session['user_id'])
    if not user:
        session.clear()
        return redirect(url_for('login'))

    if user.status == 'teacher':
        return redirect(url_for('teacher_profile'))
    else:
        return redirect(url_for('student_profile'))


@app.route('/logout')
def logout():
    user_id = session.get('user_id')

    if user_id:
        user = User.query.get(user_id)
        if user:
            try:
                user.is_online = False
                db.session.commit()
                SecurityLogger.log_action('LOGOUT', user_id)
            except Exception as e:
                print(f"Ошибка при обновлении статуса: {e}")

    session.clear()
    flash('Вы вышли из системы.', 'info')
    return redirect(url_for('index'))


@app.route('/uploads/<filename>')
def uploaded_file(filename):
    try:
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)

        if not os.path.exists(file_path):
            return "Файл не найден", 404

        if 'user_id' in session:
            user = User.query.get(session['user_id'])
            if user:
                if user.status == 'teacher':
                    SecurityLogger.log_action('TEACHER_FILE_ACCESS', user.id, f"Файл: {filename}")
                    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)

                user_file = UserFile.query.filter_by(file_name=filename).first()
                if user_file and user_file.user_id == user.id:
                    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)

        return "Доступ запрещен", 403

    except Exception as e:
        print(f"Ошибка доступа к файлу: {e}")
        return "Ошибка сервера", 500


@app.route('/upload_file', methods=['POST'])
def upload_file():
    if 'user_id' not in session:
        SecurityLogger.log_action('UNAUTHORIZED_UPLOAD_ATTEMPT')
        return jsonify({'success': False, 'message': 'Требуется авторизация'})

    user = User.query.get(session['user_id'])
    if not user:
        SecurityLogger.log_action('USER_NOT_FOUND_UPLOAD', session['user_id'])
        return jsonify({'success': False, 'message': 'Пользователь не найден'})

    if user.status != 'student':
        SecurityLogger.log_action('NON_STUDENT_UPLOAD_ATTEMPT', user.id)
        return jsonify({'success': False, 'message': 'Только ученики могут загружать файлы'})

    if 'file' not in request.files:
        return jsonify({'success': False, 'message': 'Файл не выбран'})

    file = request.files['file']

    if file.filename == '':
        return jsonify({'success': False, 'message': 'Файл не выбран'})

    if file and allowed_file(file.filename):
        try:
            category = request.form.get('category', 'other')
            description = request.form.get('description', '')

            original_filename = secure_filename(file.filename)
            filename_parts = original_filename.rsplit('.', 1)

            if len(filename_parts) > 1:
                unique_filename = f"{user.id}_{int(datetime.utcnow().timestamp())}_{secrets.token_hex(8)}.{filename_parts[1]}"
                file_type = filename_parts[1].lower()
            else:
                unique_filename = f"{user.id}_{int(datetime.utcnow().timestamp())}_{secrets.token_hex(8)}"
                file_type = 'unknown'

            unique_filename = secure_filename(unique_filename)
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)

            # Читаем и шифруем файл
            file_content = file.read()
            encrypted_content = DataEncryption.encrypt_file(file_content)

            with open(file_path, 'wb') as f:
                f.write(encrypted_content)

            file_size = os.path.getsize(file_path)

            user_file = UserFile(
                user_id=user.id,
                file_name=unique_filename,
                original_name=original_filename,
                file_size=file_size,
                file_type=file_type,
                category=category,
                description=description
            )

            db.session.add(user_file)
            db.session.commit()

            SecurityLogger.log_action('FILE_UPLOAD_SUCCESS', user.id, f"Файл: {original_filename}")

            return jsonify({
                'success': True,
                'message': 'Файл успешно загружен',
                'file_id': user_file.id,
                'file_name': original_filename
            })

        except Exception as e:
            db.session.rollback()
            SecurityLogger.log_action('FILE_UPLOAD_ERROR', user.id, str(e))
            print(f"Ошибка загрузки файла: {e}")
            return jsonify({'success': False, 'message': f'Ошибка: {str(e)}'})
    else:
        SecurityLogger.log_action('INVALID_FILE_FORMAT', user.id)
        return jsonify({'success': False, 'message': 'Недопустимый формат файла'})


@app.route('/get_user_files')
def get_user_files():
    if 'user_id' not in session:
        return jsonify({'files': []})

    user = User.query.get(session['user_id'])
    if not user:
        return jsonify({'files': []})

    files = UserFile.query.filter_by(user_id=user.id).order_by(UserFile.upload_date.desc()).all()

    files_data = []
    for file in files:
        files_data.append({
            'id': file.id,
            'file_name': file.original_name,
            'file_size': file.file_size,
            'file_type': file.file_type,
            'category': file.category,
            'description': file.description,
            'upload_date': file.upload_date.isoformat(),
            'student_name': f"{user.name} {user.surname}",
            'student_class': user.class_name
        })

    return jsonify({'files': files_data})


@app.route('/delete_file/<int:file_id>', methods=['DELETE'])
def delete_file(file_id):
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Требуется авторизация'})

    user = User.query.get(session['user_id'])
    if not user:
        return jsonify({'success': False, 'message': 'Пользователь не найден'})

    user_file = UserFile.query.get(file_id)
    if not user_file:
        return jsonify({'success': False, 'message': 'Файл не найден'})

    if user_file.user_id != user.id:
        SecurityLogger.log_action('UNAUTHORIZED_FILE_DELETE', user.id)
        return jsonify({'success': False, 'message': 'Нет прав на удаление'})

    try:
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], user_file.file_name)
        if os.path.exists(file_path):
            os.remove(file_path)

        db.session.delete(user_file)
        db.session.commit()
        SecurityLogger.log_action('FILE_DELETE_SUCCESS', user.id)

        return jsonify({'success': True, 'message': 'Файл удален'})

    except Exception as e:
        db.session.rollback()
        SecurityLogger.log_action('FILE_DELETE_ERROR', user.id, str(e))
        return jsonify({'success': False, 'message': f'Ошибка: {str(e)}'})


@app.route('/get_all_student_files')
def get_all_student_files():
    if 'user_id' not in session:
        return jsonify({'files': []})

    teacher = User.query.get(session['user_id'])
    if not teacher or teacher.status != 'teacher':
        return jsonify({'files': []})

    students = User.query.filter_by(status='student').all()
    student_ids = [s.id for s in students]

    files = UserFile.query.filter(UserFile.user_id.in_(student_ids)).order_by(
        UserFile.user_id, UserFile.upload_date.desc()
    ).all()

    files_data = []
    for file in files:
        student = User.query.get(file.user_id)
        files_data.append({
            'id': file.id,
            'student_id': file.user_id,
            'student_name': f"{student.name} {student.surname}",
            'student_class': student.class_name,
            'file_name': file.original_name,
            'file_size': file.file_size,
            'file_type': file.file_type,
            'category': file.category,
            'description': file.description,
            'upload_date': file.upload_date.isoformat()
        })

    return jsonify({'files': files_data})


@app.route('/update_profile', methods=['POST'])
def update_profile():
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Требуется авторизация'})

    user = User.query.get(session['user_id'])
    if not user:
        return jsonify({'success': False, 'message': 'Пользователь не найден'})

    try:
        user.name = request.form.get('name', user.name)
        user.surname = request.form.get('surname', user.surname)
        user.class_name = request.form.get('class_name', user.class_name)

        db.session.commit()
        session['username'] = f"{user.name} {user.surname}"
        session['class'] = user.class_name

        return jsonify({'success': True, 'message': 'Профиль обновлен'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)})


@app.route('/get_trip_status/<int:user_id>')
def get_trip_status(user_id):
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Требуется авторизация'})

    user = User.query.get(session['user_id'])
    if not user or user.status != 'teacher':
        return jsonify({'success': False, 'message': 'Доступ только для преподавателей'})

    trip_status = TripStatus.query.filter_by(user_id=user_id).first()

    if trip_status:
        return jsonify({
            'success': True,
            'status': trip_status.status,
            'updated_at': trip_status.updated_at.isoformat()
        })
    else:
        return jsonify({
            'success': True,
            'status': 'unknown',
            'updated_at': None
        })


@app.route('/save_trip_status/<int:user_id>', methods=['POST'])
def save_trip_status(user_id):
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Требуется авторизация'})

    teacher = User.query.get(session['user_id'])
    if not teacher or teacher.status != 'teacher':
        return jsonify({'success': False, 'message': 'Доступ только для преподавателей'})

    student = User.query.get(user_id)
    if not student:
        return jsonify({'success': False, 'message': 'Ученик не найден'})

    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': 'Неверный формат данных'})

    new_status = data.get('status', 'unknown')

    if new_status not in ['yes', 'no', 'unknown']:
        return jsonify({'success': False, 'message': 'Недопустимый статус'})

    try:
        trip_status = TripStatus.query.filter_by(user_id=user_id).first()

        if trip_status:
            trip_status.status = new_status
            trip_status.updated_at = datetime.utcnow()
        else:
            trip_status = TripStatus(user_id=user_id, status=new_status)
            db.session.add(trip_status)

        db.session.commit()

        return jsonify({
            'success': True,
            'message': 'Статус сохранен',
            'status': new_status,
            'updated_at': trip_status.updated_at.isoformat()
        })

    except Exception as e:
        db.session.rollback()
        print(f"Ошибка сохранения статуса: {e}")
        return jsonify({'success': False, 'message': f'Ошибка: {str(e)}'})


@app.route('/teacher/view_student/<int:student_id>')
def view_student_profile(student_id):
    if 'user_id' not in session:
        flash('Пожалуйста, войдите в систему.', 'warning')
        return redirect(url_for('login'))

    teacher = User.query.get(session['user_id'])
    if not teacher or teacher.status != 'teacher':
        flash('Доступ только для преподавателей', 'error')
        return redirect(url_for('student_main'))

    student = User.query.get(student_id)
    if not student:
        flash('Ученик не найден', 'error')
        return redirect(url_for('teacher_dashboard'))

    files = UserFile.query.filter_by(user_id=student.id).order_by(UserFile.upload_date.desc()).all()

    # Получаем статус поездки из базы данных
    trip_status = TripStatus.query.filter_by(user_id=student.id).first()

    return render_template('student_profile_view.html',
                           student=student,
                           teacher=teacher,
                           files=files,
                           trip_status=trip_status)


@app.route('/student/details')
def student_details():
    if 'user_id' not in session:
        flash('Пожалуйста, войдите в систему.', 'warning')
        return redirect(url_for('login'))

    user = User.query.get(session['user_id'])
    if not user:
        return redirect(url_for('login'))

    return render_template('student_details.html', user=user)


# === НОВЫЕ API МАРШРУТЫ ===

@app.route('/api/get_trip_statuses')
def api_get_trip_statuses():
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Требуется авторизация'})

    teacher = User.query.get(session['user_id'])
    if not teacher or teacher.status != 'teacher':
        return jsonify({'success': False, 'message': 'Доступ только для преподавателей'})

    # Получаем всех учеников
    students = User.query.filter_by(status='student').all()
    status_dict = {}

    for student in students:
        trip_status = TripStatus.query.filter_by(user_id=student.id).first()
        status_dict[student.id] = trip_status.status if trip_status else 'unknown'

    return jsonify({'success': True, 'statuses': status_dict})


@app.route('/api/save_trip_status/<int:user_id>', methods=['POST'])
def api_save_trip_status(user_id):
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Требуется авторизация'})

    teacher = User.query.get(session['user_id'])
    if not teacher or teacher.status != 'teacher':
        return jsonify({'success': False, 'message': 'Доступ только для преподавателей'})

    student = User.query.get(user_id)
    if not student:
        return jsonify({'success': False, 'message': 'Ученик не найден'})

    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': 'Неверный формат данных'})

    new_status = data.get('status', 'unknown')

    if new_status not in ['yes', 'no', 'unknown']:
        return jsonify({'success': False, 'message': 'Недопустимый статус'})

    try:
        trip_status = TripStatus.query.filter_by(user_id=user_id).first()

        if trip_status:
            trip_status.status = new_status
            trip_status.updated_at = datetime.utcnow()
        else:
            trip_status = TripStatus(user_id=user_id, status=new_status)
            db.session.add(trip_status)

        db.session.commit()

        # Логируем действие
        SecurityLogger.log_action('TRIP_STATUS_CHANGED', teacher.id,
                                  f"Статус ученика {student.id}: {new_status}")

        return jsonify({
            'success': True,
            'message': 'Статус сохранен',
            'status': new_status,
            'updated_at': trip_status.updated_at.isoformat()
        })

    except Exception as e:
        db.session.rollback()
        print(f"Ошибка сохранения статуса: {e}")
        return jsonify({'success': False, 'message': f'Ошибка: {str(e)}'})


# === СОЗДАНИЕ ШАБЛОНОВ ===
def create_basic_templates():
    basic_templates = {
        'index.html': '''<!DOCTYPE html>
<html lang="ru">
<head><meta charset="UTF-8"><title>Главная</title></head>
<body>
<h1>Добро пожаловать в систему</h1>
<a href="{{ url_for('login') }}">Войти</a> | 
<a href="{{ url_for('register') }}">Зарегистрироваться</a>
</body>
</html>''',

        'login.html': '''<!DOCTYPE html>
<html lang="ru">
<head><meta charset="UTF-8"><title>Вход</title></head>
<body>
<h1>Вход в систему</h1>
{% with messages = get_flashed_messages(with_categories=true) %}
  {% if messages %}
    {% for category, message in messages %}
      <div style="color: {% if category == 'error' %}red{% else %}green{% endif %}; 
                  padding: 10px; margin: 10px 0; border: 1px solid {% if category == 'error' %}red{% else %}green{% endif %};">
        {{ message }}
      </div>
    {% endfor %}
  {% endif %}
{% endwith %}
<form method="POST">
  <input type="text" name="login" placeholder="Логин" required><br><br>
  <input type="password" name="password" placeholder="Пароль" required><br><br>
  <button type="submit">Войти</button>
</form>
<br>
<a href="{{ url_for('register') }}">Регистрация</a> | 
<a href="{{ url_for('index') }}">На главную</a>
</body>
</html>''',

        'register.html': '''<!DOCTYPE html>
<html lang="ru">
<head><meta charset="UTF-8"><title>Регистрация</title></head>
<body>
<h1>Регистрация</h1>
{% with messages = get_flashed_messages(with_categories=true) %}
  {% if messages %}
    <div style="margin: 20px 0;">
      {% for category, message in messages %}
        <div style="color: {% if category == 'error' %}red{% else %}green{% endif %}; 
                    padding: 10px; margin: 10px 0; border: 1px solid {% if category == 'error' %}red{% else %}green{% endif %};">
          {{ message }}
          <button onclick="this.parentElement.style.display='none'" 
                  style="float: right; background: none; border: none; cursor: pointer;">
            ✕
          </button>
        </div>
      {% endfor %}
    </div>
  {% endif %}
{% endwith %}
<form method="POST">
  <input type="text" name="name" placeholder="Имя" required 
         value="{{ name if name else '' }}"><br><br>
  <input type="text" name="surname" placeholder="Фамилия" required 
         value="{{ surname if surname else '' }}"><br><br>
  <input type="text" name="login" placeholder="Логин" required 
         value="{{ login if login else '' }}"><br><br>
  <input type="password" name="password" placeholder="Пароль" required><br><br>
  <input type="password" name="password2" placeholder="Повторите пароль" required><br><br>
  <input type="text" name="class" placeholder="Класс" 
         value="{{ class_name if class_name else '' }}"><br><br>
  <select name="status">
    <option value="student" {% if status == 'student' %}selected{% endif %}>Ученик</option>
    <option value="teacher" {% if status == 'teacher' %}selected{% endif %}>Учитель</option>
  </select><br><br>
  <button type="submit">Зарегистрироваться</button>
</form>
<br>
<a href="{{ url_for('login') }}">Уже есть аккаунт? Войти</a> | 
<a href="{{ url_for('index') }}">На главную</a>
</body>
</html>''',

        'student_main.html': '''<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Главная ученика</title>
</head>
<body>
    <h1>Личный кабинет ученика</h1>
    <h2>Добро пожаловать, {{ user.name }} {{ user.surname }}!</h2>
    <p>Класс: {{ user.class_name }}</p>

    <h3>Меню:</h3>
    <ul>
        <li><a href="{{ url_for('student_profile') }}">Личный профиль</a></li>
        <li><a href="{{ url_for('student_details') }}">Детальная информация</a></li>
        <li><a href="{{ url_for('logout') }}">Выйти</a></li>
    </ul>
</body>
</html>''',

        'teacher_dashboard.html': '''<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Панель учителя</title>
</head>
<body>
    <h1>Панель управления преподавателя</h1>
    <h2>Добро пожаловать, {{ current_user.name }} {{ current_user.surname }}!</h2>

    <h3>Список пользователей:</h3>
    <table border="1">
        <tr>
            <th>ID</th>
            <th>Имя</th>
            <th>Фамилия</th>
            <th>Логин</th>
            <th>Статус</th>
            <th>Класс</th>
            <th>Действия</th>
        </tr>
        {% for user in users %}
        <tr>
            <td>{{ user.id }}</td>
            <td>{{ user.name }}</td>
            <td>{{ user.surname }}</td>
            <td>{{ user.login }}</td>
            <td>{{ "Учитель" if user.status == 'teacher' else "Ученик" }}</td>
            <td>{{ user.class_name }}</td>
            <td>
                {% if user.status == 'student' %}
                <a href="{{ url_for('view_student_profile', student_id=user.id) }}">Просмотр</a>
                {% endif %}
            </td>
        </tr>
        {% endfor %}
    </table>

    <br>
    <a href="{{ url_for('teacher_profile') }}">Мой профиль</a> | 
    <a href="{{ url_for('logout') }}">Выйти</a>
</body>
</html>''',

        'profile.html': '''<!DOCTYPE html>
<html lang="ru">
<head><meta charset="UTF-8"><title>Профиль ученика</title></head>
<body>
<h1>Профиль ученика</h1>
<p><strong>Имя:</strong> {{ user.name }}</p>
<p><strong>Фамилия:</strong> {{ user.surname }}</p>
<p><strong>Логин:</strong> {{ user.login }}</p>
<p><strong>Статус:</strong> Ученик</p>
<p><strong>Класс:</strong> {{ user.class_name }}</p>
<br>
<a href="{{ url_for('student_main') }}">На главную</a> | 
<a href="{{ url_for('logout') }}">Выйти</a>
</body>
</html>''',

        'profile_teacher.html': '''<!DOCTYPE html>
<html lang="ru">
<head><meta charset="UTF-8"><title>Профиль учителя</title></head>
<body>
<h1>Профиль преподавателя</h1>
<p><strong>Имя:</strong> {{ user.name }}</p>
<p><strong>Фамилия:</strong> {{ user.surname }}</p>
<p><strong>Логин:</strong> {{ user.login }}</p>
<p><strong>Статус:</strong> Преподаватель</p>
<p><strong>Класс:</strong> {{ user.class_name }}</p>
<br>
<a href="{{ url_for('teacher_dashboard') }}">Панель управления</a> | 
<a href="{{ url_for('logout') }}">Выйти</a>
</body>
</html>''',

        'student_details.html': '''<!DOCTYPE html>
<html lang="ru">
<head><meta charset="UTF-8"><title>Детали ученика</title></head>
<body>
<h1>Детальная информация</h1>
<p><strong>Имя:</strong> {{ user.name }}</p>
<p><strong>Фамилия:</strong> {{ user.surname }}</p>
<p><strong>Логин:</strong> {{ user.login }}</p>
<p><strong>Класс:</strong> {{ user.class_name }}</p>
<p><strong>Статус:</strong> Ученик</p>
<br>
<a href="{{ url_for('student_main') }}">На главную</a>
</body>
</html>''',

        'student_profile_view.html': '''<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Профиль ученика</title>
</head>
<body>
    <h1>Профиль ученика</h1>
    <h2>{{ student.name }} {{ student.surname }}</h2>
    <p><strong>Класс:</strong> {{ student.class_name }}</p>
    <p><strong>Логин:</strong> {{ student.login }}</p>

    <!-- Блок статуса поездки -->
    <h3>Статус поездки:</h3>
    <p><strong>Текущий статус:</strong> 
        {% if trip_status %}
            {% if trip_status.status == 'yes' %}
                ✅ Едет в поездку
            {% elif trip_status.status == 'no' %}
                ❌ Не едет в поездку
            {% else %}
                ❓ Не указано
            {% endif %}
            <br><small>Обновлено: {{ trip_status.updated_at.strftime('%d.%m.%Y %H:%M') if trip_status.updated_at else 'Нет данных' }}</small>
        {% else %}
            ❓ Статус не установлен
        {% endif %}
    </p>

    <h3>Загруженные файлы:</h3>
    {% if files %}
    <table border="1">
        <tr>
            <th>Название файла</th>
            <th>Тип</th>
            <th>Размер</th>
            <th>Категория</th>
            <th>Дата загрузки</th>
            <th>Скачать</th>
        </tr>
        {% for file in files %}
        <tr>
            <td>{{ file.original_name }}</td>
            <td>{{ file.file_type }}</td>
            <td>{{ file.file_size }} байт</td>
            <td>{{ file.category }}</td>
            <td>{{ file.upload_date.strftime('%d.%m.%Y %H:%M') }}</td>
            <td><a href="{{ url_for('uploaded_file', filename=file.file_name) }}" target="_blank">Скачать</a></td>
        </tr>
        {% endfor %}
    </table>
    {% else %}
    <p>У ученика пока нет загруженных файлов.</p>
    {% endif %}

    <br>
    <a href="{{ url_for('teacher_dashboard') }}">Назад к панели управления</a>
</body>
</html>'''
    }

    for template_name, template_content in basic_templates.items():
        template_path = os.path.join(TEMPLATES_DIR, template_name)
        if not os.path.exists(template_path):
            print(f"Создаю шаблон: {template_name}")
            try:
                with open(template_path, 'w', encoding='utf-8') as f:
                    f.write(template_content)
            except Exception as e:
                print(f"Ошибка создания шаблона: {e}")


if __name__ == '__main__':
    # Инициализация БД
    init_db()

    # Создание шаблонов
    create_basic_templates()

    print(f"\n=== СЕРВЕР ЗАПУЩЕН ===")
    print(f"URL: http://127.0.0.1:5000")
    print(f"Шифрование: ВКЛЮЧЕНО")
    print(f"Папка ключей: {SECRETS_FOLDER}")
    print("=====================\n")

    app.run(debug=True, port=5000, use_reloader=False)
