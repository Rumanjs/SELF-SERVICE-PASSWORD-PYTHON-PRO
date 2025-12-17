from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session
import json, os, secrets
from dotenv import load_dotenv

# Load environment variables from a .env file (if present)
load_dotenv()
from datetime import datetime, timedelta
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
import smtplib
from email.message import EmailMessage

app = Flask(__name__)
app.secret_key = 'secret-key-change-later'

DATA_FILE = 'requests.json'
USERS_FILE = 'users.json'

# SMTP configuration (set these as environment variables)
SMTP_SERVER = os.environ.get('SMTP_SERVER')
SMTP_PORT = int(os.environ.get('SMTP_PORT', 587))
SMTP_USER = os.environ.get('SMTP_USER')
SMTP_PASSWORD = os.environ.get('SMTP_PASSWORD')
SMTP_USE_TLS = os.environ.get('SMTP_USE_TLS', 'true').lower() in ('1', 'true', 'yes')
FROM_EMAIL = os.environ.get('FROM_EMAIL', SMTP_USER or 'no-reply@example.com')


def send_otp_email(entry):
    """Send the OTP to the entry email address. Returns (success:bool, info:str)."""
    if not SMTP_SERVER or not SMTP_USER or not SMTP_PASSWORD:
        return False, 'SMTP not configured'
    try:
        msg = EmailMessage()
        msg['Subject'] = 'Your OTP for Password Reset'
        msg['From'] = FROM_EMAIL
        msg['To'] = entry.get('email')
        body = f"Hello {entry.get('username')},\n\nYour OTP code is: {entry.get('otp')}\nIt expires at {entry.get('otp_expires')}\n\nIf you did not request this, ignore this message."
        msg.set_content(body)

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=10) as s:
            if SMTP_USE_TLS:
                s.starttls()
            s.login(SMTP_USER, SMTP_PASSWORD)
            s.send_message(msg)
        return True, 'sent'
    except Exception as e:
        return False, str(e)


def send_test_email(to_address, subject=None, body=None):
    """Send a simple test email to `to_address` using SMTP env vars."""
    if not SMTP_SERVER or not SMTP_USER or not SMTP_PASSWORD:
        return False, 'SMTP not configured'
    try:
        msg = EmailMessage()
        msg['Subject'] = subject or 'Test email from self-service app'
        msg['From'] = FROM_EMAIL
        msg['To'] = to_address
        msg.set_content(body or 'This is a test email sent from the self-service password app.')

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=10) as s:
            if SMTP_USE_TLS:
                s.starttls()
            s.login(SMTP_USER, SMTP_PASSWORD)
            s.send_message(msg)
        return True, 'sent'
    except Exception as e:
        return False, str(e)


def load_requests():
    if not os.path.exists(DATA_FILE):
        return []
    with open(DATA_FILE) as f:
        return json.load(f)


def save_requests(data):
    with open(DATA_FILE, 'w') as f:
        json.dump(data, f, indent=2)


def save_request(entry):
    data = load_requests()
    data.append(entry)
    save_requests(data)


def load_users():
    if not os.path.exists(USERS_FILE):
        return []
    with open(USERS_FILE) as f:
        return json.load(f)


def save_users(data):
    with open(USERS_FILE, 'w') as f:
        json.dump(data, f, indent=2)


def find_user(identifier):
    """Find a user by username or email. Matching is case-insensitive and trims whitespace."""
    if not identifier:
        return None
    ident = identifier.strip().lower()
    users = load_users()
    for u in users:
        uname = (u.get('username') or '').strip().lower()
        email = (u.get('email') or '').strip().lower()
        if ident == uname or ident == email:
            return u
    return None


def add_user(username, email, password):
    users = load_users()
    users.append({
        'username': username,
        'email': email,
        'password': generate_password_hash(password)
    })
    save_users(users)


def update_user_password(username, new_password):
    users = load_users()
    for u in users:
        if u.get('username') == username:
            u['password'] = generate_password_hash(new_password)
            save_users(users)
            return True
    return False


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('user'):
            flash('Please login to access this page', 'danger')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated


def generate_otp():
    return f"{secrets.randbelow(1000000):06d}"


def validate_password(password):
    """Validate password strength. Returns (is_valid: bool, error_message: str)."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter."
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter."
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one digit."
    if not any(c in "!@#$%^&*()-_=+[]{}|;:',.<>?/" for c in password):
        return False, "Password must contain at least one special character."
    return True, ""


@app.route('/')
def index():
    # auth page (login/register)
    if session.get('user'):
        return redirect(url_for('welcome'))
    # show forgot-password hint if set after failed login
    forgot_for = session.pop('forgot_for', None)
    return render_template('auth.html', forgot_for=forgot_for)


@app.route('/auth', methods=['POST'])
def auth():
    action = request.form.get('action')
    if action == 'register':
        username = request.form.get('reg_username','').strip()
        email = request.form.get('reg_email','').strip()
        password = request.form.get('reg_password','')
        confirm = request.form.get('reg_confirm','')

        if not username or not email or not password:
            flash('All registration fields are required', 'danger')
            return redirect(url_for('index'))

        if password != confirm:
            flash('Passwords do not match', 'danger')
            return redirect(url_for('index'))

        # Validate password strength
        is_valid, error_msg = validate_password(password)
        if not is_valid:
            flash(error_msg, 'danger')
            return redirect(url_for('index'))

        if find_user(username) or any(u.get('email') == email for u in load_users()):
            flash('Username or email already exists', 'danger')
            return redirect(url_for('index'))

        add_user(username, email, password)
        session['user'] = username
        flash('Registration successful — you are now logged in', 'success')
        return redirect(url_for('welcome'))

    elif action == 'login':
        username = request.form.get('login_username','').strip()
        password = request.form.get('login_password','')

        user = find_user(username)
        if not user or not check_password_hash(user.get('password',''), password):
            # if user exists but password wrong, show forgot-password option on next load
            if user:
                session['forgot_for'] = username
            flash('Invalid username or password', 'danger')
            return redirect(url_for('index'))

        session['user'] = username
        flash('Logged in successfully', 'success')
        return redirect(url_for('welcome'))

    else:
        flash('Unknown action', 'danger')
        return redirect(url_for('index'))


@app.route('/welcome')
@login_required
def welcome():
    user = find_user(session.get('user'))
    return render_template('welcome.html', user=user)


@app.route('/request_form')
def request_form():
    # Allow anonymous users to request a password reset.
    user = None
    if session.get('user'):
        user = find_user(session.get('user'))
    return render_template('request_form.html', user=user)


@app.route('/request', methods=['POST'])
def req():
    username = request.form.get('username','').strip()
    email = request.form.get('email','').strip()
    reason = request.form.get('reason','').strip()

    if not username or not email:
        flash("Username & Email are required", "danger")
        return redirect(url_for('request_form'))

    otp = generate_otp()
    expires = (datetime.utcnow() + timedelta(minutes=10)).isoformat() + 'Z'

    entry = {
        "username": username,
        "email": email,
        "reason": reason,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "otp": otp,
        "otp_expires": expires,
        "otp_verified": False,
        "completed": False
    }

    save_request(entry)
    # attempt to send OTP by email
    requests = load_requests()
    idx = len(requests) - 1
    success, info = send_otp_email(entry)
    # store send status on the saved entry
    requests[idx]['otp_sent'] = bool(success)
    requests[idx]['otp_send_error'] = info
    save_requests(requests)

    # Render the same page with OTP displayed
    user = None
    if session.get('user'):
        user = find_user(session.get('user'))
    return render_template('request_form.html', user=user, entry=entry, index=idx)


@app.route('/otp/<int:index>', methods=['GET'])
@login_required
def otp_page(index):
    data = load_requests()
    if index < 0 or index >= len(data):
        flash('Request not found', 'danger')
        return redirect(url_for('welcome'))
    entry = data[index]
    # For demo purposes we show the OTP on the page. In production, send via email/sms.
    return render_template('otp.html', entry=entry, index=index)


@app.route('/verify_otp/<int:index>', methods=['POST'])
@login_required
def verify_otp(index):
    data = load_requests()
    if index < 0 or index >= len(data):
        flash('Request not found', 'danger')
        return redirect(url_for('welcome'))
    entry = data[index]
    provided = request.form.get('otp','').strip()
    if not provided:
        flash('Enter the OTP', 'danger')
        return redirect(url_for('otp_page', index=index))

    now = datetime.utcnow()
    expires = datetime.fromisoformat(entry.get('otp_expires').replace('Z',''))
    if now > expires:
        flash('OTP expired', 'danger')
        return redirect(url_for('otp_page', index=index))

    if provided != entry.get('otp'):
        flash('Invalid OTP', 'danger')
        return redirect(url_for('otp_page', index=index))

    entry['otp_verified'] = True
    save_requests(data)
    flash('OTP verified — you can now reset your password', 'success')
    return redirect(url_for('reset_password', index=index))


@app.route('/verify_and_reset/<int:index>', methods=['POST'])
def verify_and_reset(index):
    data = load_requests()
    if index < 0 or index >= len(data):
        flash('Request not found', 'danger')
        return redirect(url_for('request_form'))

    entry = data[index]

    # Verify OTP
    provided_otp = request.form.get('otp','').strip()
    if not provided_otp:
        flash('Enter the OTP', 'danger')
        return redirect(url_for('request_form'))

    now = datetime.utcnow()
    expires = datetime.fromisoformat(entry.get('otp_expires').replace('Z',''))
    if now > expires:
        flash('OTP expired', 'danger')
        return redirect(url_for('request_form'))

    if provided_otp != entry.get('otp'):
        flash('Invalid OTP', 'danger')
        return redirect(url_for('request_form'))

    # OTP verified, now reset password
    user = None
    if session.get('user'):
        user = find_user(session.get('user'))

    newpw = request.form.get('password','')
    confirm = request.form.get('confirm','')
    if not newpw or newpw != confirm:
        flash('Passwords missing or do not match', 'danger')
        return render_template('request_form.html', user=user, entry=entry, index=index)

    # Validate password strength
    is_valid, error_msg = validate_password(newpw)
    if not is_valid:
        flash(error_msg, 'danger')
        return render_template('request_form.html', user=user, entry=entry, index=index)

    # Update user's password
    username = entry.get('username')
    updated = update_user_password(username, newpw)
    if not updated:
        flash('User not found; cannot update password', 'danger')
        return render_template('request_form.html', user=user, entry=entry, index=index)

    entry['completed'] = True
    save_requests(data)

    # Send success notification email if SMTP is configured
    success_msg = f"Hello {entry.get('username')},\n\nYour password has been successfully reset. You can now log in with your new password.\n\nIf you did not request this change, please contact support immediately."
    ok, info = send_test_email(entry.get('email'), 'Password Reset Successful', success_msg)
    if ok:
        flash('Password reset successfully! A confirmation email has been sent.', 'success')
    else:
        flash('Password reset successfully! You can now log in with your new password.', 'success')
    return redirect(url_for('index'))


@app.route('/reset/<int:index>', methods=['GET','POST'])
@login_required
def reset_password(index):
    data = load_requests()
    if index < 0 or index >= len(data):
        flash('Request not found', 'danger')
        return redirect(url_for('welcome'))
    entry = data[index]

    if request.method == 'GET':
        if not entry.get('otp_verified'):
            flash('OTP not verified', 'danger')
            return redirect(url_for('otp_page', index=index))
        return render_template('reset_password.html', entry=entry, index=index)

    # POST
    newpw = request.form.get('password','')
    confirm = request.form.get('confirm','')
    if not newpw or newpw != confirm:
        flash('Passwords missing or do not match', 'danger')
        return redirect(url_for('reset_password', index=index))

    # Validate password strength
    is_valid, error_msg = validate_password(newpw)
    if not is_valid:
        flash(error_msg, 'danger')
        return redirect(url_for('reset_password', index=index))

    # Update user's password
    username = entry.get('username')
    updated = update_user_password(username, newpw)
    if not updated:
        flash('User not found; cannot update password', 'danger')
        return redirect(url_for('welcome'))

    entry['completed'] = True
    save_requests(data)
    flash('Password reset successfully', 'success')
    return redirect(url_for('welcome'))


@app.route('/requests')
@login_required
def view_requests():
    requests_data = load_requests()
    return render_template('requests.html', requests_data=requests_data, count=len(requests_data))


@app.route('/api/requests')
@login_required
def api_requests():
    return jsonify(load_requests())


@app.route('/delete/<int:index>', methods=['POST'])
@login_required
def delete_request(index):
    data = load_requests()
    if 0 <= index < len(data):
        data.pop(index)
        save_requests(data)
        flash("Request deleted successfully!", "success")
    else:
        flash("Request not found!", "danger")
    return redirect(url_for('view_requests'))


@app.route('/clear', methods=['POST'])
@login_required
def clear_all():
    save_requests([])
    flash("All requests cleared!", "success")
    return redirect(url_for('view_requests'))


@app.route('/logout')
def logout():
    session.pop('user', None)
    flash('Logged out', 'success')
    return redirect(url_for('index'))


@app.route('/profile')
@login_required
def profile():
    user = find_user(session.get('user'))
    return render_template('profile.html', user=user)


@app.route('/profile/update', methods=['POST'])
@login_required
def profile_update():
    current = request.form.get('current_password','')
    new = request.form.get('new_password','')
    confirm = request.form.get('confirm_password','')
    user = find_user(session.get('user'))
    if not user:
        flash('User not found', 'danger')
        return redirect(url_for('profile'))
    if not check_password_hash(user.get('password',''), current):
        flash('Current password is incorrect', 'danger')
        return redirect(url_for('profile'))
    if not new or new != confirm:
        flash('New passwords missing or do not match', 'danger')
        return redirect(url_for('profile'))

    # Validate password strength
    is_valid, error_msg = validate_password(new)
    if not is_valid:
        flash(error_msg, 'danger')
        return redirect(url_for('profile'))

    update_user_password(user.get('username'), new)
    flash('Password updated successfully', 'success')
    return redirect(url_for('profile'))


@app.route('/profile/reset', methods=['GET','POST'])
@login_required
def profile_reset():
    user = find_user(session.get('user'))
    if not user:
        flash('User not found', 'danger')
        return redirect(url_for('profile'))
    if request.method == 'GET':
        return render_template('reset_password_profile.html', user=user)

    # POST
    newpw = request.form.get('password','')
    confirm = request.form.get('confirm','')
    if not newpw or newpw != confirm:
        flash('Passwords missing or do not match', 'danger')
        return redirect(url_for('profile_reset'))

    # Validate password strength
    is_valid, error_msg = validate_password(newpw)
    if not is_valid:
        flash(error_msg, 'danger')
        return redirect(url_for('profile_reset'))

    update_user_password(user.get('username'), newpw)
    flash('Password updated successfully', 'success')
    return redirect(url_for('profile'))


@app.route('/smtp-test', methods=['GET','POST'])
def smtp_test():
    result = None
    error = None
    default_to = os.environ.get('SMTP_USER') or ''
    if request.method == 'POST':
        to_addr = request.form.get('to') or default_to
        subject = request.form.get('subject') or 'SMTP Test'
        body = request.form.get('body') or 'This is a test email from the self-service app.'
        ok, info = send_test_email(to_addr, subject, body)
        if ok:
            result = f"Test email sent to {to_addr}"
        else:
            error = f"Failed to send: {info}"
    return render_template('smtp_test.html', default_to=default_to, result=result, error=error)


if __name__ == "__main__":
    # ensure data files exist
    if not os.path.exists(DATA_FILE):
        save_requests([])
    if not os.path.exists(USERS_FILE):
        save_users([])
    app.run(host="0.0.0.0", port=5000, debug=False)
