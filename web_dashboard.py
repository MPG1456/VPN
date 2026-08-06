from flask import Flask, render_template, request, redirect, url_for, jsonify, session, flash
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from database import Database
from server_config import Config
import secrets
import json
from datetime import datetime, timedelta

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'web_login'

db = Database()


class WebUser(UserMixin):
    def __init__(self, user_id, username, role='user'):
        self.id = user_id
        self.username = username
        self.role = role
    
    def is_admin(self):
        return self.role == 'admin'

@login_manager.user_loader
def load_user(user_id):
    try:
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, username, role FROM admin_users WHERE id = ?", (int(user_id),))
            admin = cursor.fetchone()
            if admin:
                return WebUser(admin[0], admin[1], 'admin')
        
        user = db.get_user(int(user_id))
        if user:
            return WebUser(user['id'], user['username'])
        
        return None
    except Exception as e:
        print(f"Load user error: {e}")
        return None


def format_bytes(bytes_val):
    if bytes_val is None or bytes_val < 0:
        return "0 B"
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_val < 1024.0:
            return f"{bytes_val:.2f} {unit}"
        bytes_val /= 1024.0
    return f"{bytes_val:.2f} PB"

def get_remaining_quota(user):
    if not user:
        return 0
    return max(0, user['total_quota'] - user['used_quota'])


@app.route('/')
def index():
    if current_user.is_authenticated:
        if hasattr(current_user, 'is_admin') and current_user.is_admin():
            return redirect(url_for('admin_dashboard'))
        return redirect(url_for('user_portal'))
    return redirect(url_for('web_login'))

@app.route('/login', methods=['GET', 'POST'])
def web_login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        remember_me = request.form.get('remember_me') == 'on'
        
        if not username or not password:
            flash('Please enter username and password', 'danger')
            return render_template('login.html')
        
        admin = db.authenticate_admin(username, password)
        if admin:
            user = WebUser(admin['id'], admin['username'], 'admin')
            login_user(user, remember=remember_me)
            flash('Welcome Admin!', 'success')
            return redirect(url_for('admin_dashboard'))
        
        user = db.authenticate_user(username, password)
        if user:
            web_user = WebUser(user['id'], user['username'])
            login_user(web_user, remember=remember_me)
            flash('Welcome!', 'success')
            return redirect(url_for('user_portal'))
        
        flash('Invalid credentials', 'danger')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Logged out successfully', 'success')
    return redirect(url_for('web_login'))


@app.route('/admin')
@login_required
def admin_dashboard():
    if not hasattr(current_user, 'is_admin') or not current_user.is_admin():
        flash('Admin access required', 'danger')
        return redirect(url_for('user_portal'))
    
    with db.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users ORDER BY id")
        users = cursor.fetchall()
    
    active_sessions = db.get_active_vpn_sessions()
    
    traffic = db.get_traffic_history(limit=50)
    
    stats = db.get_stats()
    
    quota_requests = db.get_quota_requests()
    
    return render_template('dashboard.html',
                         users=users,
                         active_sessions=active_sessions,
                         traffic=traffic,
                         stats=stats,
                         quota_requests=quota_requests,
                         format_bytes=format_bytes,
                         get_remaining_quota=get_remaining_quota)

@app.route('/admin/users')
@login_required
def admin_users():
    if not hasattr(current_user, 'is_admin') or not current_user.is_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    with db.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users ORDER BY id")
        users = cursor.fetchall()
    
    return render_template('users.html', users=users)

@app.route('/admin/api/users', methods=['GET'])
@login_required
def api_users():
    if not hasattr(current_user, 'is_admin') or not current_user.is_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    with db.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users ORDER BY id")
        users = [dict(row) for row in cursor.fetchall()]
    
    return jsonify(users)

@app.route('/admin/api/stats', methods=['GET'])
@login_required
def api_stats():
    if not hasattr(current_user, 'is_admin') or not current_user.is_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    stats = db.get_stats()
    return jsonify(stats)

@app.route('/admin/kick/<int:user_id>', methods=['POST'])
@login_required
def admin_kick_user(user_id):
    if not hasattr(current_user, 'is_admin') or not current_user.is_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    sessions = db.get_active_vpn_sessions()
    for session in sessions:
        if session['user_id'] == user_id:
            db.end_vpn_session(session['id'])
            return jsonify({'success': True, 'message': 'User kicked'})
    
    return jsonify({'error': 'No active session found'}), 404

@app.route('/admin/ban/<int:user_id>', methods=['POST'])
@login_required
def admin_ban_user(user_id):
    if not hasattr(current_user, 'is_admin') or not current_user.is_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    db.ban_user(user_id)
    
    admin_kick_user(user_id)
    
    return jsonify({'success': True, 'message': 'User banned'})

@app.route('/admin/unban/<int:user_id>', methods=['POST'])
@login_required
def admin_unban_user(user_id):
    if not hasattr(current_user, 'is_admin') or not current_user.is_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    db.unban_user(user_id)
    return jsonify({'success': True, 'message': 'User unbanned'})

@app.route('/admin/create_user', methods=['POST'])
@login_required
def admin_create_user():
    if not hasattr(current_user, 'is_admin') or not current_user.is_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    quota = int(request.form.get('quota', Config.DEFAULT_QUOTA_LIMIT))
    bandwidth = int(request.form.get('bandwidth', Config.DEFAULT_BANDWIDTH_LIMIT))
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    user_id = db.create_user(username, password, quota, bandwidth)
    if user_id:
        return jsonify({'success': True, 'user_id': user_id})
    else:
        return jsonify({'error': 'Username already exists'}), 400

@app.route('/admin/quota_requests', methods=['GET'])
@login_required
def admin_quota_requests():
    if not hasattr(current_user, 'is_admin') or not current_user.is_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    requests = db.get_quota_requests()
    return render_template('quota_requests.html', requests=requests)

@app.route('/admin/approve_quota/<int:request_id>', methods=['POST'])
@login_required
def admin_approve_quota(request_id):
    if not hasattr(current_user, 'is_admin') or not current_user.is_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    success = db.approve_quota_request(request_id, current_user.id)
    if success:
        return jsonify({'success': True})
    return jsonify({'error': 'Request not found'}), 404


@app.route('/portal')
@login_required
def user_portal():
    if hasattr(current_user, 'is_admin') and current_user.is_admin():
        return redirect(url_for('admin_dashboard'))
    
    user = db.get_user(current_user.id)
    if not user:
        flash('User not found', 'danger')
        return redirect(url_for('logout'))
    
    requests = db.get_quota_requests(user_id=current_user.id)
    
    traffic = db.get_traffic_history(user_id=current_user.id, limit=20)
    
    return render_template('portal.html',
                         user=user,
                         requests=requests,
                         traffic=traffic,
                         remaining_quota=get_remaining_quota(user),
                         format_bytes=format_bytes)

@app.route('/portal/request_quota', methods=['POST'])
@login_required
def portal_request_quota():
    amount = int(request.form.get('amount', 0))
    
    if amount <= 0:
        flash('Invalid amount', 'danger')
        return redirect(url_for('user_portal'))
    
    db.create_quota_request(current_user.id, amount)
    flash(f'Quota request for {format_bytes(amount)} submitted and approved automatically', 'success')
    
    return redirect(url_for('user_portal'))


@app.errorhandler(404)
def not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def server_error(e):
    return render_template('500.html'), 500

@app.route('/favicon.ico')
def favicon():
    return '', 204


def main():
    print("=" * 60)
    print("VPN WEB DASHBOARD")
    print("=" * 60)
    print(f"Web server: http://{Config.WEB_HOST}:{Config.WEB_PORT}")
    print(f"Default admin: admin / admin123")
    print("=" * 60)
    
    app.run(host=Config.WEB_HOST, port=Config.WEB_PORT, debug=False)

if __name__ == "__main__":
    main()