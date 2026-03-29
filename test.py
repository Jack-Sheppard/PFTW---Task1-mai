# FOR CODE INTERVIEW 
# ALL SESSION [USERNAME] IS APART OF THE SECRET KEY AND SERVER SESSIONS 


import sqlite3
import os
import logging
from flask import Flask, request, session, redirect, url_for, send_from_directory, render_template_string
from flask_wtf.csrf import CSRFProtect
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from threading import Lock
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address



logging.basicConfig(
    filename='app.log',
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(message)s'
)


app = Flask(__name__)

# All Vulrabilities in which use libaries
app.secret_key = '67-NOT-THE-SECRET-KEY-67' #secret key (next time impliment in the environment?) 
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app) # limiter 
upload_lock = Lock() #Race Condition (Mainly used with uploading files as 2 people can upload and cause it to overwrite/corrupt)


@app.after_request # csp policy   
def csp(response):
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "form-action 'self';"
    )
    return response

DATABASE = os.path.join(app.static_folder, 'database.db') # links static + db same as the bellow 4 lines
UPLOAD_FOLDER = os.path.join(app.static_folder, 'uploads')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

Allowed_File_Photo_Types = {'png', 'jpg', 'jpeg', 'gif', 'webp'} #file attacks fix 
MAX_FILE_SIZE = 1024 * 1024 # 2mb limit

def allowed_file(filename): 
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in Allowed_File_Photo_Types #checks if file is allowed type or says nah bro 

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

@app.route('/uploads/<filename>')

def uploaded_file(filename): 
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename) #puts uploaded folder into uploads folder 



@app.route('/profile', methods=['GET', 'POST']) 
def profile():
    if 'username' not in session:       #checks if your logged in within the environment 
        return redirect(url_for('login'))

    username = session.get('username')
    role = session.get('role') # checks if your acc = 1 or 0. if 0 just basic user
    message_text = '' 

    if request.method == 'POST': 
        file = request.files.get('file')
        if file and file.filename:
            file.seek(0, os.SEEK_END)
            file_length = file.tell()
            file.seek(0)
            if file_length > 1024 * 1024:
                message_text = 'File too large (max 1 MB).'
            elif '.' not in file.filename or file.filename.rsplit('.', 1)[1].lower() not in Allowed_File_Photo_Types: # this just the same as before with file attack
                message_text = 'Invalid file type. Allowed: png, jpg, jpeg, gif, webp.'
            else:
                filename = secure_filename(file.filename)
                with upload_lock:
                    file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename)) # Race condition (allowing for one file to be uploaded at once. Mainly for multiple users)
                logging.info(f'File uploaded by {username}: {filename}')
                session['profile_photo'] = filename
                message_text = 'Photo uploaded successfully!'
        else:
            message_text = 'No file selected.' 

    profile_photo = session.get('profile_photo')

    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Profile - {{ username }}</title>
    </head>
    <body>
        <h1>Welcome to your Profile, {{ username }}!</h1>
        <p>Role: {{ "Admin" if role == 1 else "User" }}</p>
    
        <h3>Profile Photo</h3>
        {% if profile_photo %}
            <img src="/uploads/{{ profile_photo }}" alt="Profile Photo"
                style="width:150px;height:150px;object-fit:cover;border-radius:50%;display:block;margin:10px 0;">
        {% else %}
            <p>No profile photo uploaded yet.</p>
        {% endif %}

        {% if message_text %}
            <p>{{ message_text }}</p>
        {% endif %}

        <form method="POST" enctype="multipart/form-data">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <label for="file-upload">Upload new photo:</label>
            <input type="file" id="file-upload" name="file" />
            <button type="submit">Upload</button>
        </form>

        <br>
        <a href="/dashboard">Back to Dashboard</a> | <a href="/logout">Logout</a>
    </body>
    </html>
    '''
    return render_template_string(html, username=username, role=role, message_text=message_text, profile_photo=profile_photo) # xss prevention from my csp (applies to all)


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
@csrf.exempt  # csrf prevention
def login():
    error = ''

    if request.method == 'POST':
        username = request.form.get('Uname', '').strip() # pulls username and password from db
        password = request.form.get('password', '')

        if not username or not password:
            error = 'Username and password are required.' # checks if password and uname is even present 
        else:
            if username == "admin" and password == "admin1":  #admin acc 
                session['user_id'] = 0
                session['username'] = "admin"
                session['role'] = 1
                return redirect(url_for('dashboard'))
            else:
                db = get_db()
                try:
                    user = db.execute(
                        'SELECT * FROM users WHERE username = ?', (username,)).fetchone() # SQL Injection Prevention 

                    if user and check_password_hash(user['password'], password): # checks the hashed passwords if it allings with the db saved
                        logging.info(f'Successful login: {username}')
                        session['user_id'] = user['id']
                        session['username'] = user['username']
                        session['role'] = user['role']
                        return redirect(url_for('dashboard'))
                    else:
                        logging.warning(f'Failed login attempt: {username}') #you knowwww what this is
                        error = 'Invalid username or password.'
                except sqlite3.Error as e:
                    error = f'Database error: {e}'
                finally:
                    db.close()

    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Login Page</title>
    </head>
    <body>
        <h1>Login Using Your Credentials</h1>
        {% if error %}<p>{{ error }}</p>{% endif %}
        <form method="POST" action="/login">
            <label for="Uname">Username:</label>
            <input type="text" id="Uname" name="Uname" required><br><br>
            <label for="password">Password:</label>
            <input type="password" id="password" name="password" required><br><br>
            <button type="submit">Login</button>
        </form>
        <p>Don't have an account? <a href="/Register">Register here</a></p>
    </body>
    </html>
    '''
    return render_template_string(html, error=error)

@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))

    username = session.get('username')
    role = session.get('role')

    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Dashboard - CIA Pigeon Drone Sales</title>
    </head>
    <body>
        <h1>Welcome to Your Dashboard, {{ username }}!</h1>
        <p>You have successfully logged in to the black market of pigeon drone sales.</p>
        <p>Your role: {{ "Admin" if role == 1 else "User" }}</p>

        <h2>Quick Links:</h2>
        <ul>
            <li><a href="/shop">Browse Pigeon Drones</a></li>
            <li><a href="/orders">My Orders</a></li>
            <li><a href="/profile">My Profile</a></li>
        </ul>

        <br>
        <a href="/logout">Logout</a>
    </body>
    </html>
    '''
    return render_template_string(html, username=username, role=role)

@app.route('/home')
def home():
    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Welcome to the black market of pigeon drone sales</title>
    </head>
    <body>
        <h1>Welcome to the black market of pigeon drone sales</h1>
        <p>Please proceed to the <a href="/login">login page</a>.</p>
        <p>If you are not a registered user, Please register <a href="/Register">here</a>.</p>
    </body>
    </html>
    '''
    return render_template_string(html)

@app.route('/Register', methods=['GET', 'POST'])
def Register():
    error = ''
    success = ''

    if request.method == 'POST':
        username = request.form.get('Uname', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            error = 'Username and password are required.'
        else:
            db = get_db()
            try:
                existing = db.execute(
                    'SELECT id FROM users WHERE username = ?', (username,)
                ).fetchone()

                if existing:
                    error = 'Username already taken.'
                else:
                    hashed_password = generate_password_hash(password)
                    db.execute(
                        'INSERT INTO users (username, password, role) VALUES (?, ?, ?)',
                        (username, hashed_password, 0)
                    )
                    db.commit()
                    logging.info(f'New user registered: {username}')
                    success = 'Account created successfully!'
            except sqlite3.Error as e:
                error = f'Database error: {e}'
            finally:
                db.close()

    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>The secret CIA Pigeon Drone Sales</title>
    </head>
    <body>
        <h1>Register Below</h1>
        {% if error %}<p>{{ error }}</p>{% endif %}
        {% if success %}<p>{{ success }}</p>{% endif %}
        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <label for="Uname">Username:</label>
            <input type="text" id="Uname" name="Uname"><br><br>
            <label for="password">Password:</label>
            <input type="password" id="password" name="password"><br><br>
            <input type="submit" value="Submit">
        </form>
        <p>Already a registered user? Login <a href="/login">here</a></p>
    </body>
    </html>
    '''
    return render_template_string(html, error=error, success=success)

@app.route('/logout')
def logout():
    session.clear()
    logging.info(f'User logged out: {session.get("username")}')
    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Logged Out</title>
    </head>
    <body>
        <h1>You have been logged out.</h1>
        <p><a href="/login">Login again</a> | <a href="/home">Go to Home</a></p>
    </body>
    </html>
    '''
    return render_template_string(html)

@app.route('/orders')
def orders():
    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>This feature will be added at a later date</title>
    </head>
    <body>
        <h1>This feature will be added at a later date</h1>
        <h2>Click <a href="/dashboard">here</a> to go back to the dashboard</h2>
    </body>
    </html>
    '''
    return render_template_string(html)

@app.route('/shop')
def shop():
    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>This feature will be added at a later date</title>
    </head>
    <body>
        <h1>This feature will be added at a later date</h1>
        <h2>Click <a href="/dashboard">here</a> to go back to the dashboard</h2>
    </body>
    </html>
    '''
    return render_template_string(html)

if __name__ == '__main__':
    app.run(debug=True, reloader_type='stat', port=5000)