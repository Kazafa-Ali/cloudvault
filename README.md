# ☁ CloudVault — Mini Google Drive (Flask)

A production-ready, self-hosted file storage & sharing system built with Flask.

## Features
- **User auth** — signup, login, logout with bcrypt password hashing
- **File uploads** — any file type, up to 50 MB
- **Private dashboard** — each user sees only their own files
- **Download & delete** — full file lifecycle management
- **Drag & drop** — upload files by dropping them onto the upload zone
- **Responsive UI** — works on desktop and mobile (Bootstrap 5)

## Project Structure
```
cloudvault/
├── app.py                  # Flask application (routes, models, config)
├── requirements.txt
├── README.md
├── static/
│   └── uploads/            # Uploaded files stored here (git-ignored)
└── templates/
    ├── base.html            # Shared layout, navbar, flash messages
    ├── login.html           # Login page
    ├── signup.html          # Registration page
    ├── dashboard.html       # Main file manager
    └── error.html           # 403 / 404 error pages
```

## Quick Start

```bash
# 1. Create and activate a virtual environment
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py
```

Open **http://localhost:5000** in your browser.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | dev key | Flask session secret — **change in production** |
| `MAX_CONTENT_LENGTH` | 50 MB | Maximum upload size |
| `UPLOAD_FOLDER` | `static/uploads/` | Physical file storage path |

Set environment variables before running:
```bash
export SECRET_KEY="your-very-secret-key-here"
python app.py
```

## Security Notes
- Passwords are hashed with **Werkzeug's PBKDF2-SHA256**
- Files are stored under **UUID-based names** (not original names) to prevent path traversal
- Every download/delete request verifies the **requesting user owns the file**
- Flask's `secure_filename()` sanitises all upload file names

## Production Deployment
For production, use **gunicorn** behind nginx:
```bash
pip install gunicorn
gunicorn -w 4 -b 127.0.0.1:5000 app:app
```

> ⚠ For production, switch `SQLALCHEMY_DATABASE_URI` to PostgreSQL or MySQL
> and store uploads on S3/GCS rather than local disk.
