import os
import uuid
import mimetypes
from datetime import datetime
from flask import (Flask, render_template, request, redirect, url_for,
                   flash, session, send_from_directory, abort)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps

# ── App configuration ──────────────────────────────────────────────────────────
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'cloudvault-dev-secret-2024-change-in-prod')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///cloudvault.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.path.join(app.root_path, 'static', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50 MB

db = SQLAlchemy(app)

# ── Models ─────────────────────────────────────────────────────────────────────
class User(db.Model):
    __tablename__ = 'users'
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(80),  unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    is_admin      = db.Column(db.Boolean, default=False, nullable=False)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)
    files         = db.relationship('File', backref='owner', lazy=True,
                                    cascade='all, delete-orphan')

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def file_count(self):
        return len(self.files)

    @property
    def total_storage(self):
        return sum(f.file_size for f in self.files)

    @property
    def total_storage_human(self):
        return _human_size(self.total_storage)


class File(db.Model):
    __tablename__ = 'files'
    id            = db.Column(db.Integer, primary_key=True)
    user_id       = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    original_name = db.Column(db.String(255), nullable=False)
    stored_name   = db.Column(db.String(255), nullable=False, unique=True)
    file_size     = db.Column(db.BigInteger, default=0)
    mime_type     = db.Column(db.String(120), default='application/octet-stream')
    uploaded_at   = db.Column(db.DateTime, default=datetime.utcnow)

    @property
    def size_human(self):
        return _human_size(self.file_size)

    @property
    def icon(self):
        mime = self.mime_type or ''
        if mime.startswith('image/'):                          return '🖼️'
        if mime.startswith('video/'):                          return '🎬'
        if mime.startswith('audio/'):                          return '🎵'
        if 'pdf' in mime:                                      return '📄'
        if 'zip' in mime or 'tar' in mime or 'gz' in mime:    return '🗜️'
        if 'word' in mime or mime.endswith('/msword'):         return '📝'
        if 'excel' in mime or 'spreadsheet' in mime:          return '📊'
        if 'text' in mime:                                     return '📃'
        return '📁'


# ── Helpers ────────────────────────────────────────────────────────────────────
def _human_size(size):
    """Convert bytes to a human-readable string."""
    for unit in ('B', 'KB', 'MB', 'GB'):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    """Decorator: user must be logged in AND have is_admin = True."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        user = db.session.get(User, session['user_id'])
        if not user or not user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated


def current_user():
    if 'user_id' in session:
        return db.session.get(User, session['user_id'])
    return None


def allowed_file(filename):
    return '.' in filename and len(filename) < 255


# ── Context processor: expose current_user & is_admin to every template ────────
@app.context_processor
def inject_user():
    user = current_user()
    return {
        'current_user': user,
        'is_admin': user.is_admin if user else False,
    }


# ── Routes: Auth ───────────────────────────────────────────────────────────────
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm  = request.form.get('confirm_password', '')

        if not all([username, email, password, confirm]):
            flash('All fields are required.', 'danger')
        elif len(username) < 3:
            flash('Username must be at least 3 characters.', 'danger')
        elif len(password) < 6:
            flash('Password must be at least 6 characters.', 'danger')
        elif password != confirm:
            flash('Passwords do not match.', 'danger')
        elif User.query.filter_by(username=username).first():
            flash('Username already taken.', 'danger')
        elif User.query.filter_by(email=email).first():
            flash('Email already registered.', 'danger')
        else:
            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            session['user_id'] = user.id
            session['username'] = user.username
            flash(f'Welcome to CloudVault, {username}!', 'success')
            return redirect(url_for('dashboard'))
    return render_template('signup.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        identifier = request.form.get('identifier', '').strip()
        password   = request.form.get('password', '')
        user = (User.query.filter_by(username=identifier).first() or
                User.query.filter_by(email=identifier.lower()).first())
        if user and user.check_password(password):
            session['user_id'] = user.id
            session['username'] = user.username
            flash(f'Welcome back, {user.username}!', 'success')
            return redirect(url_for('dashboard'))
        flash('Invalid credentials. Please try again.', 'danger')
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


# ── Routes: Dashboard & Files ──────────────────────────────────────────────────
@app.route('/dashboard')
@login_required
def dashboard():
    user  = current_user()
    files = File.query.filter_by(user_id=user.id).order_by(File.uploaded_at.desc()).all()
    total_size       = sum(f.file_size for f in files)
    total_size_human = _human_size(total_size) if files else '0 B'
    return render_template('dashboard.html', user=user, files=files,
                           total_size=total_size_human, file_count=len(files))


@app.route('/upload', methods=['POST'])
@login_required
def upload():
    if 'file' not in request.files:
        flash('No file part in request.', 'danger')
        return redirect(url_for('dashboard'))

    file = request.files['file']
    if file.filename == '':
        flash('No file selected.', 'warning')
        return redirect(url_for('dashboard'))

    if not allowed_file(file.filename):
        flash('Invalid file name.', 'danger')
        return redirect(url_for('dashboard'))

    original_name = secure_filename(file.filename)
    ext           = os.path.splitext(original_name)[1]
    stored_name   = f"{uuid.uuid4().hex}{ext}"
    save_path     = os.path.join(app.config['UPLOAD_FOLDER'], stored_name)

    file.save(save_path)
    file_size    = os.path.getsize(save_path)
    mime_type, _ = mimetypes.guess_type(original_name)
    mime_type    = mime_type or 'application/octet-stream'

    record = File(
        user_id=session['user_id'],
        original_name=original_name,
        stored_name=stored_name,
        file_size=file_size,
        mime_type=mime_type,
    )
    db.session.add(record)
    db.session.commit()
    flash(f'"{original_name}" uploaded successfully!', 'success')
    return redirect(url_for('dashboard'))


@app.route('/download/<int:file_id>')
@login_required
def download(file_id):
    record = File.query.get_or_404(file_id)
    user   = current_user()
    # Regular users can only download their own files; admins can download any
    if record.user_id != user.id and not user.is_admin:
        abort(403)
    return send_from_directory(
        app.config['UPLOAD_FOLDER'],
        record.stored_name,
        as_attachment=True,
        download_name=record.original_name,
    )


@app.route('/delete/<int:file_id>', methods=['POST'])
@login_required
def delete(file_id):
    record = File.query.get_or_404(file_id)
    user   = current_user()
    # Regular users can only delete their own files; admins can delete any
    if record.user_id != user.id and not user.is_admin:
        abort(403)

    _delete_file_record(record)
    flash(f'"{record.original_name}" deleted.', 'info')

    # Return admin to the admin panel if that's where they came from
    if user.is_admin and request.referrer and '/admin' in request.referrer:
        return redirect(url_for('admin_panel'))
    return redirect(url_for('dashboard'))


def _delete_file_record(record):
    """Remove physical file and database record."""
    path = os.path.join(app.config['UPLOAD_FOLDER'], record.stored_name)
    if os.path.exists(path):
        os.remove(path)
    db.session.delete(record)
    db.session.commit()


# ── Routes: Admin ──────────────────────────────────────────────────────────────
@app.route('/admin')
@admin_required
def admin_panel():
    users = User.query.order_by(User.created_at.desc()).all()
    files = (File.query
             .join(User, File.user_id == User.id)
             .order_by(File.uploaded_at.desc())
             .all())

    total_users   = len(users)
    total_files   = len(files)
    total_storage = _human_size(sum(f.file_size for f in files))

    return render_template(
        'admin.html',
        users=users,
        files=files,
        total_users=total_users,
        total_files=total_files,
        total_storage=total_storage,
    )


@app.route('/admin/delete-user/<int:user_id>', methods=['POST'])
@admin_required
def admin_delete_user(user_id):
    user = User.query.get_or_404(user_id)

    # Prevent admin from deleting themselves
    if user.id == session['user_id']:
        flash('You cannot delete your own admin account.', 'danger')
        return redirect(url_for('admin_panel'))

    username = user.username

    # Delete all physical files belonging to this user first
    for f in user.files:
        path = os.path.join(app.config['UPLOAD_FOLDER'], f.stored_name)
        if os.path.exists(path):
            os.remove(path)

    # SQLAlchemy cascade='all, delete-orphan' removes the File rows too
    db.session.delete(user)
    db.session.commit()
    flash(f'User "{username}" and all their files have been deleted.', 'info')
    return redirect(url_for('admin_panel'))


@app.route('/admin/delete-file/<int:file_id>', methods=['POST'])
@admin_required
def admin_delete_file(file_id):
    record = File.query.get_or_404(file_id)
    name   = record.original_name
    _delete_file_record(record)
    flash(f'File "{name}" deleted.', 'info')
    return redirect(url_for('admin_panel'))


# ── Error handlers ─────────────────────────────────────────────────────────────
@app.errorhandler(403)
def forbidden(e):
    return render_template('error.html', code=403,
                           message="You don't have permission to access this resource."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', code=404,
                           message="The page you're looking for doesn't exist."), 404


@app.errorhandler(413)
def too_large(e):
    flash('File is too large. Maximum allowed size is 50 MB.', 'danger')
    return redirect(url_for('dashboard'))


# ── Startup ────────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    with app.app_context():
        db.create_all()
    app.run(debug=True, host='0.0.0.0', port=5000)
