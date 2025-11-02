import streamlit as st
import sqlite3
import os
import re
from datetime import datetime, timedelta
import bcrypt
from cryptography.fernet import Fernet

# =========================================================
# CONFIG
# =========================================================
# we can switch this at runtime if the first DB is corrupted
DB_PATH = "merchant_app.db"
UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

# fixed key for assignment
FERNET_KEY = b"ji_xsn8kbCav8eebF_fa0LZ3f5eyhDBWKmXz9jfaWvA="
fernet = Fernet(FERNET_KEY)

ALLOWED_EXT = {"pdf", "png", "jpg", "jpeg"}
MAX_FILE_SIZE = 2 * 1024 * 1024  # 2 MB


# =========================================================
# DB INIT + MIGRATION
# =========================================================
def get_conn():
    # always connect to the CURRENT DB_PATH
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _create_schema(conn):
    c = conn.cursor()

    # users
    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT,
        password_hash BLOB NOT NULL,
        failed_logins INTEGER DEFAULT 0,
        locked_until TEXT,
        business_name TEXT,
        contact_number TEXT,
        last_login TEXT
    )
    """)

    # merchant balances
    c.execute("""
    CREATE TABLE IF NOT EXISTS merchant_balances (
        user_id INTEGER PRIMARY KEY,
        balance REAL NOT NULL DEFAULT 0,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )
    """)

    # settlements (pay orders)
    c.execute("""
    CREATE TABLE IF NOT EXISTS settlements (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,          -- sender
        amount REAL NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        encrypted_note TEXT,
        settlement_token TEXT,
        recipient_name TEXT,
        redeemed_by INTEGER,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )
    """)

    # audit logs
    c.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT NOT NULL,
        ip_addr TEXT,
        user_agent TEXT,
        created_at TEXT NOT NULL
    )
    """)

    # secure card vault
    c.execute("""
    CREATE TABLE IF NOT EXISTS card_vault (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        cardholder TEXT NOT NULL,
        masked_card TEXT NOT NULL,
        encrypted_card TEXT NOT NULL,
        expiry TEXT,
        encrypted_note TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )
    """)

    # kyc uploads
    c.execute("""
    CREATE TABLE IF NOT EXISTS kyc_uploads (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        filename TEXT NOT NULL,
        uploaded_at TEXT NOT NULL,
        filetype TEXT,
        filesize INTEGER,
        status TEXT NOT NULL DEFAULT 'Pending Verification',
        review_comment TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )
    """)
    conn.commit()


def _migrate_schema(conn):
    c = conn.cursor()

    # kyc_uploads migration
    try:
        c.execute("ALTER TABLE kyc_uploads ADD COLUMN filetype TEXT")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE kyc_uploads ADD COLUMN filesize INTEGER")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE kyc_uploads ADD COLUMN status TEXT NOT NULL DEFAULT 'Pending Verification'")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE kyc_uploads ADD COLUMN review_comment TEXT")
    except sqlite3.OperationalError:
        pass

    # settlements migration
    try:
        c.execute("ALTER TABLE settlements ADD COLUMN recipient_name TEXT")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE settlements ADD COLUMN redeemed_by INTEGER")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE settlements ADD COLUMN settlement_token TEXT")
    except sqlite3.OperationalError:
        pass

    conn.commit()


def init_db():
    """
    Try to init merchant_app.db.
    If it's malformed or locked, we just switch to merchant_app_fresh.db and create that.
    No renaming, no deleting (to avoid WinError 32).
    """
    global DB_PATH
    try:
        conn = get_conn()
        _create_schema(conn)
        _migrate_schema(conn)
        conn.close()
    except sqlite3.DatabaseError:
        # fallback to a new file
        DB_PATH = "merchant_app_fresh.db"
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        _create_schema(conn)
        _migrate_schema(conn)
        conn.close()


init_db()

# =========================================================
# HELPERS
# =========================================================
def validate_password(pw: str):
    if len(pw) < 8:
        return False, "Password must be at least 8 characters."
    if not re.search(r"\d", pw):
        return False, "Password must contain at least one digit."
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", pw):
        return False, "Password must contain at least one symbol."
    return True, ""


def validate_email(email: str):
    if not email:
        return True
    return re.match(r"[^@]+@[^@]+\.[^@]+", email) is not None


def allowed_file(filename: str):
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXT


def log_action(user_id, action, ip="", ua="Streamlit"):
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        INSERT INTO audit_logs (user_id, action, ip_addr, user_agent, created_at)
        VALUES (?, ?, ?, ?, ?)
    """, (user_id, action, ip, ua, datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()


def set_session_user(user_row):
    st.session_state["user"] = dict(user_row)
    st.session_state["last_active"] = datetime.utcnow().isoformat()


def clear_session():
    for k in list(st.session_state.keys()):
        del st.session_state[k]


def check_session_timeout():
    if "user" in st.session_state and "last_active" in st.session_state:
        last = datetime.fromisoformat(st.session_state["last_active"])
        if datetime.utcnow() - last > timedelta(minutes=5):
            uid = st.session_state["user"]["id"]
            log_action(uid, "Session expired (idle)")
            clear_session()
            st.warning("Session expired due to inactivity. Please login again.")
            st.stop()
        else:
            st.session_state["last_active"] = datetime.utcnow().isoformat()


def get_current_user():
    return st.session_state.get("user")


def get_balance(user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT balance FROM merchant_balances WHERE user_id = ?", (user_id,))
    row = c.fetchone()
    if not row:
        c.execute("INSERT INTO merchant_balances (user_id, balance) VALUES (?, ?)", (user_id, 0))
        conn.commit()
        conn.close()
        return 0
    conn.close()
    return row["balance"]


def refresh_user(user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    user = c.fetchone()
    conn.close()
    return user


def get_username(user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT username FROM users WHERE id = ?", (user_id,))
    row = c.fetchone()
    conn.close()
    return row["username"] if row else "Unknown"


def get_settlement_count(user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) as cnt FROM settlements WHERE user_id = ?", (user_id,))
    row = c.fetchone()
    conn.close()
    return row["cnt"] if row else 0


def get_recent_settlements(user_id, limit=10):
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT id, amount, status, created_at, recipient_name
        FROM settlements
        WHERE user_id = ?
        ORDER BY created_at DESC
        LIMIT ?
    """, (user_id, limit))
    rows = c.fetchall()
    conn.close()
    return rows


def get_redeemed_settlements(user_id, limit=10):
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT id, amount, status, created_at, recipient_name
        FROM settlements
        WHERE redeemed_by = ?
        ORDER BY created_at DESC
        LIMIT ?
    """, (user_id, limit))
    rows = c.fetchall()
    conn.close()
    return rows


def get_kyc_uploads(user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT id, filename, filetype, filesize, status, uploaded_at, review_comment
        FROM kyc_uploads
        WHERE user_id = ?
        ORDER BY uploaded_at DESC
    """, (user_id,))
    rows = c.fetchall()
    conn.close()
    return rows


def mask_card(card_num: str) -> str:
    card_num = card_num.replace(" ", "")
    if len(card_num) < 4:
        return "****"
    return "**** **** **** " + card_num[-4:]


def get_cards(user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT id, cardholder, masked_card, expiry, created_at
        FROM card_vault
        WHERE user_id = ?
        ORDER BY created_at DESC
    """, (user_id,))
    rows = c.fetchall()
    conn.close()
    return rows


def get_card(user_id, card_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT * FROM card_vault
        WHERE user_id = ? AND id = ?
    """, (user_id, card_id))
    row = c.fetchone()
    conn.close()
    return row


# =========================================================
# UI
# =========================================================
def app_header():
    st.markdown("""
    <style>
    .topbar {
        background: linear-gradient(110deg, #0f172a 0%, #1f2937 50%, #111827 100%);
        color: white;
        padding: 1rem 1.5rem;
        border-radius: 16px;
        margin-bottom: 1.5rem;
    }
    .topbar-title {font-size: 1.85rem; font-weight: 700;}
    .topbar-sub {color: rgba(255,255,255,0.6); font-size: 0.9rem;}
    .metric-card {
        background: white;
        border-radius: 14px;
        padding: 1rem 1.2rem 1rem 1.2rem;
        box-shadow: 0 10px 20px rgba(15,23,42,0.05);
        border: 1px solid rgba(15,23,42,0.03);
    }
    .metric-title {
        font-size: 0.85rem;
        color: #6b7280;
        margin-bottom: 0.2rem;
    }
    .metric-value {
        font-size: 1.7rem;
        font-weight: 700;
        color: #0f172a;
    }
    .section-title {
        font-size: 1.2rem;
        font-weight: 600;
        margin-top: 1.4rem;
        margin-bottom: 0.5rem;
    }
    </style>
    """, unsafe_allow_html=True)
    st.markdown("""
    <div class="topbar">
      <div class="topbar-title">🧾 Secure Merchant Settlement Portal</div>
      <div class="topbar-sub">Combined pay-order page, encrypted notes, KYC upload with status+download, and audit logs.</div>
    </div>
    """, unsafe_allow_html=True)


def sidebar_menu():
    user = get_current_user()
    st.sidebar.title("Navigation")
    if user:
        st.sidebar.write(f"👤 **{user['username']}**")
        page = st.sidebar.radio("Go to", [
            "Dashboard",
            "Pay Orders (Create / Redeem)",
            "Secure Card Vault",
            "KYC / Documents",
            "Profile",
            "Activity Logs"
        ])
        st.sidebar.markdown("---")
        st.sidebar.button("Logout", on_click=clear_session, use_container_width=True)
        return page
    else:
        return None


# =========================================================
# PAGES
# =========================================================
def page_register():
    st.subheader("Register as Merchant")
    with st.form("register_form"):
        col1, col2 = st.columns(2)
        with col1:
            username = st.text_input("Username *")
            email = st.text_input("Email")
        with col2:
            business_name = st.text_input("Business Name")
            contact_number = st.text_input("Contact Number")
        password = st.text_input("Password *", type="password")
        confirm = st.text_input("Confirm Password *", type="password")
        submitted = st.form_submit_button("Register", use_container_width=True)

    if submitted:
        if not username or not password or not confirm:
            st.error("Please fill all required fields.")
            return
        if password != confirm:
            st.error("Passwords do not match.")
            return
        ok, msg = validate_password(password)
        if not ok:
            st.error(msg)
            return
        if email and not validate_email(email):
            st.error("Invalid email format.")
            return

        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

        conn = get_conn()
        c = conn.cursor()
        try:
            c.execute("""
                INSERT INTO users (username, email, password_hash, business_name, contact_number)
                VALUES (?, ?, ?, ?, ?)
            """, (username, email, password_hash, business_name, contact_number))
            user_id = c.lastrowid
            c.execute("INSERT INTO merchant_balances (user_id, balance) VALUES (?, ?)", (user_id, 12000))
            conn.commit()
            conn.close()
            st.success("Registration successful. You can now login.")
        except sqlite3.IntegrityError:
            st.error("Username already exists.")
        except Exception:
            st.error("An error occurred. Please try again.")


def page_login():
    st.subheader("Merchant Login")
    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Login", use_container_width=True)

    if submitted:
        conn = get_conn()
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = c.fetchone()

        if not user:
            st.error("Invalid credentials.")
            return

        if user["locked_until"]:
            locked_until = datetime.fromisoformat(user["locked_until"])
            if datetime.utcnow() < locked_until:
                st.error("Account locked due to multiple failed attempts. Try again later.")
                return

        if bcrypt.checkpw(password.encode(), user["password_hash"]):
            c.execute("""
                UPDATE users SET failed_logins = 0, locked_until = NULL, last_login = ?
                WHERE id = ?
            """, (datetime.utcnow().isoformat(), user["id"]))
            conn.commit()
            conn.close()

            set_session_user(user)
            log_action(user["id"], "User logged in")
            st.success("Login successful.")
            st.rerun()
        else:
            fails = user["failed_logins"] + 1
            locked_until_val = None
            if fails >= 5:
                locked_until_val = (datetime.utcnow() + timedelta(minutes=5)).isoformat()
            c.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                      (fails, locked_until_val, user["id"]))
            conn.commit()
            conn.close()
            st.error("Invalid credentials.")


def page_dashboard():
    check_session_timeout()
    user = get_current_user()
    st.subheader("📊 Dashboard")

    balance = get_balance(user["id"])
    total_settlements = get_settlement_count(user["id"])
    last_login = user.get("last_login") or "—"

    col1, col2, col3 = st.columns(3)
    with col1:
        st.markdown(f"""
        <div class="metric-card">
          <div class="metric-title">Wallet / Settlement Balance</div>
          <div class="metric-value">PKR {balance:,.2f}</div>
        </div>
        """, unsafe_allow_html=True)
    with col2:
        st.markdown(f"""
        <div class="metric-card">
          <div class="metric-title">Pay Orders Created</div>
          <div class="metric-value">{total_settlements}</div>
        </div>
        """, unsafe_allow_html=True)
    with col3:
        st.markdown(f"""
        <div class="metric-card">
          <div class="metric-title">Last Login</div>
          <div class="metric-value" style="font-size:1rem;">{last_login}</div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown('<div class="section-title">Recent Pay Orders (You created)</div>', unsafe_allow_html=True)
    rows = get_recent_settlements(user["id"])
    if rows:
        st.table(rows)
    else:
        st.info("No pay orders yet.")

    st.markdown('<div class="section-title">Recent Pay Orders (You redeemed)</div>', unsafe_allow_html=True)
    recv = get_redeemed_settlements(user["id"])
    if recv:
        st.table(recv)
    else:
        st.info("No received pay orders yet.")


def page_pay_orders():
    check_session_timeout()
    user = get_current_user()
    st.subheader("💸 Pay Orders (Create / Redeem)")

    tab1, tab2, tab3 = st.tabs(["Create Pay Order", "Redeem Pay Order", "My Pay Orders"])

    # ====== TAB 1: CREATE ======
    with tab1:
        st.write("Create a secure pay order. It will generate an encrypted token which the recipient can redeem.")
        with st.form("create_payorder_form"):
            recipient_name = st.text_input("Recipient name *", placeholder="e.g. Moosa Traders")
            amount = st.text_input("Amount (PKR) *")
            message = st.text_area("Encrypted message / note (optional)", placeholder="e.g. Settlement for invoice #4459")
            submitted = st.form_submit_button("Create pay order", use_container_width=True)

        if submitted:
            if not recipient_name:
                st.error("Recipient name is required.")
                return
            try:
                amt = float(amount)
            except ValueError:
                st.error("Amount must be numeric.")
                return
            if amt <= 0:
                st.error("Amount must be positive.")
                return
            balance = get_balance(user["id"])
            if amt > balance:
                st.error("Amount exceeds your available balance.")
                return
            if len(message) > 2000:
                st.error("Message too long.")
                return

            enc_msg = fernet.encrypt(message.encode()).decode() if message else None
            sender_id = user["id"]
            sender_name = user["username"]

            conn = get_conn()
            c = conn.cursor()
            c.execute("""
                INSERT INTO settlements (user_id, amount, status, created_at, encrypted_note, recipient_name)
                VALUES (?, ?, 'PENDING', ?, ?, ?)
            """, (sender_id, amt, datetime.utcnow().isoformat(), enc_msg, recipient_name))
            payorder_id = c.lastrowid

            # deduct from sender
            c.execute("UPDATE merchant_balances SET balance = balance - ? WHERE user_id = ?", (amt, sender_id))

            # token payload: sender_id|sender_name|payorder_id|amount|recipient_name
            payload = f"{sender_id}|{sender_name}|{payorder_id}|{amt}|{recipient_name}"
            token = fernet.encrypt(payload.encode()).decode()

            c.execute("UPDATE settlements SET settlement_token = ? WHERE id = ?", (token, payorder_id))
            conn.commit()
            conn.close()

            log_action(sender_id, f"Created pay order #{payorder_id} for {amt} to {recipient_name}")

            st.success("Pay order created.")
            st.info("Share this token with the receiver so they can redeem it:")
            st.code(token)

            st.markdown("**Pay Order Slip**")
            st.json({
                "pay_order_id": payorder_id,
                "sender": sender_name,
                "recipient": recipient_name,
                "amount": amt,
                "created_at": datetime.utcnow().isoformat(),
                "encrypted_note": enc_msg is not None
            })

    # ====== TAB 2: REDEEM ======
    with tab2:
        st.write("Paste a pay order token to receive the amount into your wallet.")
        token_input = st.text_area("Pay order token")
        if st.button("Redeem now"):
            if not token_input.strip():
                st.error("Token is required.")
            else:
                try:
                    decoded = fernet.decrypt(token_input.encode()).decode()
                    parts = decoded.split("|")
                    if len(parts) != 5:
                        st.error("Invalid token structure.")
                    else:
                        sender_id = int(parts[0])
                        sender_name = parts[1]
                        payorder_id = int(parts[2])
                        amount = float(parts[3])
                        recipient_name = parts[4]

                        # verify in DB
                        conn = get_conn()
                        c = conn.cursor()
                        c.execute("""
                            SELECT settlement_token, status FROM settlements
                            WHERE id = ? AND user_id = ?
                        """, (payorder_id, sender_id))
                        row = c.fetchone()
                        if not row:
                            st.error("No matching pay order found.")
                            conn.close()
                        elif row["status"] != "PENDING":
                            st.error("This pay order has already been redeemed.")
                            conn.close()
                        elif row["settlement_token"] != token_input:
                            st.error("Token mismatch. Possible tampering.")
                            conn.close()
                        else:
                            # credit current user
                            c.execute("UPDATE merchant_balances SET balance = balance + ? WHERE user_id = ?", (amount, user["id"]))
                            # mark settled + redeemed_by
                            c.execute("UPDATE settlements SET status = 'SETTLED', redeemed_by = ? WHERE id = ?", (user["id"], payorder_id))
                            conn.commit()
                            conn.close()

                            log_action(user["id"], f"Redeemed pay order #{payorder_id} from {sender_name} for {amount}")
                            st.success(f"Pay order redeemed. You received PKR {amount:,.2f}.")
                            st.json({
                                "pay_order_id": payorder_id,
                                "paid_by": sender_name,
                                "received_by": get_username(user["id"]),
                                "amount": amount,
                                "recipient_name_on_token": recipient_name
                            })

                except Exception:
                    st.error("Invalid or tampered token.")

    # ====== TAB 3: LISTS ======
    with tab3:
        st.markdown("### Pay orders I created (as sender)")
        sent = get_recent_settlements(user["id"], limit=50)
        if sent:
            st.table(sent)
        else:
            st.info("None yet.")

        st.markdown("### Pay orders I redeemed (as receiver)")
        received = get_redeemed_settlements(user["id"], limit=50)
        if received:
            st.table(received)
        else:
            st.info("None yet.")


def page_secure_vault():
    check_session_timeout()
    user = get_current_user()
    st.subheader("💳 Secure Card Vault")

    tab1, tab2, tab3 = st.tabs(["Add card", "My cards", "Decrypt raw"])

    # 1) add card
    with tab1:
        st.write("Store customer/test card data encrypted (for assignment demo).")
        with st.form("add_card_form"):
            col1, col2 = st.columns(2)
            with col1:
                cardholder = st.text_input("Cardholder name *", placeholder="e.g. Ahmed Ali")
                expiry = st.text_input("Expiry (MM/YY)", placeholder="05/28")
            with col2:
                card_number = st.text_input("Card number *", placeholder="16 digits, no dashes")
                note = st.text_area("Internal note (optional) – will be encrypted", height=90)
            submitted = st.form_submit_button("Save card securely", use_container_width=True)

        if submitted:
            raw = card_number.replace(" ", "")
            if not cardholder or not card_number:
                st.error("Cardholder and card number are required.")
            elif not raw.isdigit():
                st.error("Card number must be digits only.")
            elif len(raw) < 13 or len(raw) > 19:
                st.error("Card number length must be between 13 and 19 digits.")
            else:
                masked = mask_card(raw)
                enc_card = fernet.encrypt(raw.encode()).decode()
                enc_note = fernet.encrypt(note.encode()).decode() if note else None

                conn = get_conn()
                c = conn.cursor()
                c.execute("""
                    INSERT INTO card_vault (user_id, cardholder, masked_card, encrypted_card, expiry, encrypted_note, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (user["id"], cardholder, masked, enc_card, expiry, enc_note, datetime.utcnow().isoformat()))
                conn.commit()
                conn.close()

                log_action(user["id"], f"Card added to vault: {masked}")
                st.success("Card saved securely (encrypted).")

    # 2) list + decrypt
    with tab2:
        st.write("Your stored (masked) cards:")
        cards = get_cards(user["id"])
        if cards:
            st.table(cards)
            selected_id = st.selectbox("Select a card to view full details", [c["id"] for c in cards])
            if st.button("Decrypt selected card"):
                card = get_card(user["id"], selected_id)
                if card:
                    try:
                        full_card = fernet.decrypt(card["encrypted_card"].encode()).decode()
                        st.success("Decrypted card number:")
                        st.code(full_card)
                        if card["encrypted_note"]:
                            try:
                                note_plain = fernet.decrypt(card["encrypted_note"].encode()).decode()
                                st.write("Note:")
                                st.code(note_plain)
                            except Exception:
                                st.warning("Note could not be decrypted.")
                    except Exception:
                        st.error("Could not decrypt card.")
        else:
            st.info("No cards saved yet.")

    # 3) decrypt arbitrary ciphertext
    with tab3:
        st.write("Paste any ciphertext from DB to test secure error handling.")
        ciphertext = st.text_area("Ciphertext")
        if st.button("Decrypt ciphertext"):
            try:
                plain = fernet.decrypt(ciphertext.encode()).decode()
                st.success("Decrypted value:")
                st.code(plain)
            except Exception:
                st.error("Invalid ciphertext.")


def page_upload():
    check_session_timeout()
    user = get_current_user()
    st.subheader("📄 KYC / Documents")

    st.write("Upload your KYC / onboarding documents. They are stored locally and marked **Pending Verification**. You can also **download** what you uploaded to prove data integrity.")

    file = st.file_uploader("Upload KYC / invoice (pdf/png/jpg, max 2MB)")
    if file is not None:
        if not allowed_file(file.name):
            st.error("File type not allowed.")
        elif file.size > MAX_FILE_SIZE:
            st.error("File too large (>2MB).")
        else:
            filename = f"{user['id']}_{int(datetime.utcnow().timestamp())}_{file.name}"
            path = os.path.join(UPLOAD_DIR, filename)
            with open(path, "wb") as f:
                f.write(file.getbuffer())

            ext = file.name.rsplit(".", 1)[1].lower()
            conn = get_conn()
            c = conn.cursor()
            c.execute("""
                INSERT INTO kyc_uploads (user_id, filename, filetype, filesize, status, uploaded_at, review_comment)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (user["id"], filename, ext, file.size, "Pending Verification", datetime.utcnow().isoformat(), "Awaiting OPS review"))
            conn.commit()
            conn.close()

            log_action(user["id"], f"KYC uploaded: {filename}")
            st.success("File uploaded successfully and marked as Pending Verification.")

    st.markdown("### Your previous uploads")
    uploads = get_kyc_uploads(user["id"])
    if uploads:
        for row in uploads:
            col1, col2, col3 = st.columns([3, 1, 2])
            with col1:
                st.write(f"**{row['filename']}**")
                st.write(f"Type: {row['filetype']} | Size: {row['filesize']} bytes")
                st.write(f"Status: {row['status']}")
                if row['review_comment']:
                    st.write(f"Review: {row['review_comment']}")
            filepath = os.path.join(UPLOAD_DIR, row["filename"])
            with col2:
                if os.path.exists(filepath):
                    with open(filepath, "rb") as f:
                        st.download_button("Download", f, file_name=row["filename"])
                else:
                    st.warning("File missing on disk.")
            with col3:
                st.write(row["uploaded_at"])
        st.info("Use case: OPS (another role) can later change status to Verified/Rejected. For this assignment we show secure upload + listing + download.")
    else:
        st.info("No documents uploaded yet.")


def page_profile():
    check_session_timeout()
    user = get_current_user()
    st.subheader("👤 Profile / Merchant Info")

    with st.form("profile_form"):
        email = st.text_input("Email", value=user.get("email") or "")
        business_name = st.text_input("Business Name", value=user.get("business_name") or "")
        contact_number = st.text_input("Contact Number", value=user.get("contact_number") or "")
        submitted = st.form_submit_button("Update profile", use_container_width=True)

    if submitted:
        if email and not validate_email(email):
            st.error("Invalid email.")
            return
        conn = get_conn()
        c = conn.cursor()
        c.execute("""
            UPDATE users SET email = ?, business_name = ?, contact_number = ?
            WHERE id = ?
        """, (email, business_name, contact_number, user["id"]))
        conn.commit()
        conn.close()
        log_action(user["id"], "Profile updated")
        st.success("Profile updated.")
        new_user = refresh_user(user["id"])
        set_session_user(new_user)


def page_logs():
    check_session_timeout()
    user = get_current_user()
    st.subheader("📝 Activity Logs")

    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT action, ip_addr, user_agent, created_at
        FROM audit_logs
        WHERE user_id = ?
        ORDER BY created_at DESC
        LIMIT 80
    """, (user["id"],))
    rows = c.fetchall()
    conn.close()
    st.table(rows)


# =========================================================
# MAIN
# =========================================================
def main():
    st.set_page_config(page_title="Secure Merchant Portal", page_icon="🧾", layout="wide")
    app_header()

    user = get_current_user()
    if not user:
        tabs = st.tabs(["Login", "Register"])
        with tabs[0]:
            page_login()
        with tabs[1]:
            page_register()
    else:
        page = sidebar_menu()
        if page == "Dashboard":
            page_dashboard()
        elif page == "Pay Orders (Create / Redeem)":
            page_pay_orders()
        elif page == "Secure Card Vault":
            page_secure_vault()
        elif page == "KYC / Documents":
            page_upload()
        elif page == "Profile":
            page_profile()
        elif page == "Activity Logs":
            page_logs()
        else:
            page_dashboard()


if __name__ == "__main__":
    main()
