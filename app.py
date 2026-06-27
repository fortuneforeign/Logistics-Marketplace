import os
import sqlite3
from datetime import datetime
from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
import sqlite3
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "database.db")
def init_db():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            user_type TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS loads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            origin TEXT NOT NULL,
            destination TEXT NOT NULL,
            weight TEXT NOT NULL,
            username TEXT NOT NULL,
            created_at TEXT,
            nr_pallet INTEGER
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            load_id INTEGER NOT NULL,
            sender TEXT NOT NULL,
            receiver TEXT NOT NULL,
            message TEXT NOT NULL,
            price REAL
        )
    """)

    conn.commit()
    conn.close()


app = Flask(__name__)

if not os.path.exists(DATABASE):
    init_db()

app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-key")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":
        return render_template("login.html")

    email = request.form.get("email")
    password = request.form.get("password")

    conn = conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT username, password, user_type
        FROM users
        WHERE email = ?

        """,
        (email,),
    )

    user = cursor.fetchone()

    conn.close()

    if not user:
        return "Invalid email"

    username, hashed_password, user_type = user

    if not check_password_hash(hashed_password, password):
        return "Invalid password"

    session["username"] = username
    session["user_type"] = user_type

    if user_type == "Carrier":
        return redirect("/profile_cr")
    else:
        return redirect("/profile_sh")


@app.route("/profile_sh", methods=["GET", "POST"])
def profile_sh():

    username = session.get("username")

    if session.get("user_type") != "Shipper":
        return redirect("/login")

    if request.method == "POST":

        new_password = request.form.get("new_password")

        if not new_password:
            flash("Please enter a new password")
            return redirect("/profile_sh")

        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT password
            FROM users
            WHERE username = ?
            """,
            (username,),
        )

        user = cursor.fetchone()

        if not user:
            conn.close()
            return redirect("/login")

        current_hash = user[0]

        if check_password_hash(current_hash, new_password):
            flash(
                "New password must be different from the current password"
            )
            conn.close()
            return redirect("/profile_sh")

        hashed_password = generate_password_hash(
            new_password,
            method="pbkdf2:sha256"
        )

        cursor.execute(
            """
            UPDATE users
            SET password = ?
            WHERE username = ?
            """,
            (hashed_password, username),
        )

        conn.commit()
        conn.close()

        flash("Password successfully changed")

        return redirect("/profile_sh")

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT COUNT(*)
        FROM loads
        WHERE username = ?
        """,
        (username,),
    )

    loads_count = cursor.fetchone()[0]

    cursor.execute(
        """
        SELECT COUNT(*)
        FROM messages
        WHERE receiver = ?
        """,
        (username,),
    )

    offers_count = cursor.fetchone()[0]

    conn.close()

    return render_template(
        "profile_sh.html",
        username=username,
        loads_count=loads_count,
        offers_count=offers_count,
    )

@app.route("/profile_cr", methods=["GET", "POST"])
def profile_cr():

    username = session.get("username")

    if session.get("user_type") != "Carrier":
        return redirect("/login")

    if request.method == "POST":
        new_password = request.form.get("new_password")

        if new_password:
            conn = sqlite3.connect(DATABASE)
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT password
                FROM users
                WHERE username = ?
                """,
                (username,),
            )

            current_hash = cursor.fetchone()[0]

            if check_password_hash(current_hash, new_password):
                flash("New password must be different from the current password")
                conn.close()
                return redirect("/profile_cr")

            hashed_password = generate_password_hash(
                new_password,
                method="pbkdf2:sha256"
            )

            cursor.execute(
                """
                UPDATE users
                SET password = ?
                WHERE username = ?
                """,
                (hashed_password, username),
            )

            conn.commit()
            conn.close()

            flash("Password successfully changed")
            return redirect("/profile_cr")

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    # Total offers sent
    cursor.execute(
        """
        SELECT COUNT(*)
        FROM messages
        WHERE sender = ?
        """,
        (username,),
    )

    offers_sent = cursor.fetchone()[0]

    # Unique loads contacted
    cursor.execute(
        """
        SELECT COUNT(DISTINCT load_id)
        FROM messages
        WHERE sender = ?
        """,
        (username,),
    )

    loads_contacted = cursor.fetchone()[0]

    conn.close()

    return render_template(
        "profile_cr.html",
        username=username,
        offers_sent=offers_sent,
        loads_contacted=loads_contacted
    )
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "GET":
        return render_template("register.html")

    username = request.form.get("username")
    email = request.form.get("email")
    password = request.form.get("password")
    user_type = request.form.get("user_type")

    if not username:
        return "Username required"

    if not email:
        return "Email required"

    if not password:
        return "Password required"

    if not user_type:
        return "Please select Shipper or Carrier"

    hashed_password = generate_password_hash(password, method="pbkdf2:sha256")

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT * FROM users
        WHERE email = ?
        """,
        (email,),
    )

    user = cursor.fetchone()

    if user:
        conn.close()
        return "User already exists"

    cursor.execute(
        """
        INSERT INTO users
        (username, email, password, user_type)
        VALUES (?, ?, ?, ?)
        """,
        (username, email, hashed_password, user_type),
    )

    conn.commit()
    conn.close()

    session["username"] = username
    session["user_type"] = user_type

    print("Registration Successful")
    if user_type == "Shipper":
        return redirect("/profile_sh")
    else:
        return redirect("/profile_cr")


@app.route("/post_load", methods=["GET", "POST"])
def post_load():
    created_at = datetime.now().strftime("%Y-%m-%d")
    username = session.get("username")

    if not username:
        return redirect("/register")

    if request.method == "GET":
        return render_template("post_load.html", username=username)

    origin = request.form.get("origin")
    destination = request.form.get("destination")
    nr_pallet = request.form.get("nr_pallet")
    weight = request.form.get("weight")

    if not origin:
        return "Origin required"

    if not destination:
        return "Destination required"

    if not weight:
        return "Weight required"
    
    if not nr_pallet:
        return "Weight required"

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        """
    INSERT INTO loads
    (origin, destination, nr_pallet, weight, username, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
    """,
        (origin, destination, nr_pallet, weight, username, created_at),
    )

    conn.commit()
    conn.close()
    print("Load posted successfully")
    return redirect("/profile_sh")


@app.route("/my_loads")
def my_loads():

    username = session.get("username")

    print("SESSION USERNAME =", username)

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT *
        FROM loads
        WHERE username = ?
        """,
        (username,),
    )

    loads = cursor.fetchall()

    print("LOADS =", loads)

    conn.close()

    return render_template("my_loads.html", loads=loads, username=username)


@app.route("/av_loads")
def av_loads():

    if session.get("user_type") != "Carrier":
        return redirect("/login")

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM loads
    """)

    loads = cursor.fetchall()

    conn.close()

    return render_template(
        "av_loads.html", loads=loads, username=session.get("username")
    )


@app.route("/contact_load_cr/<int:load_id>", methods=["GET", "POST"])
def contact_load_cr(load_id):

    username = session.get("username")
    

    if not username:
        return redirect("/login")

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT *
        FROM loads
        WHERE id = ?
        """,
        (load_id,),
    )

    load = cursor.fetchone()

    if not load:
        conn.close()
        return "Load not found"

    if request.method == "GET":
        conn.close()

        return render_template("contact_load_cr.html", load=load, username=username)

    message = request.form.get("message")
    price = request.form.get("price")
    sender = username
    receiver = load[4]  # username of shipper

    cursor.execute(
    """
    INSERT INTO messages
    (load_id, sender, receiver, message, price)
    VALUES (?, ?, ?, ?, ?)
    """,
    (load_id, sender, receiver, message, price)
)

    conn.commit()
    conn.close()

    return redirect("/av_loads")


@app.route("/messages_sh")
def messages_sh():

    username = session.get("username")

    if not username:
        return redirect("/login")

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT
            messages.sender,
            messages.message,
            loads.origin,
            loads.destination,
            messages.price
        FROM messages
        JOIN loads
            ON messages.load_id = loads.id
        WHERE messages.receiver = ?
        """,
        (username,),
    )

    messages = cursor.fetchall()

    conn.close()

    return render_template(
        "messages_sh.html",
        messages=messages,
        username=username
    )

@app.route("/messages_cr")
def messages_cr():

    username = session.get("username")

    if not username:
        return redirect("/login")

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT
            messages.sender,
            messages.message,
            loads.origin,
            loads.destination,
            messages.price
        FROM messages
        JOIN loads
            ON messages.load_id = loads.id
        WHERE messages.sender = ?
        """,
        (username,),
    )

    messages = cursor.fetchall()

    conn.close()

    return render_template(
        "messages_cr.html",
        messages=messages,
        username=username
    )

@app.route("/logout")
def logout():
    session.clear()

    flash("You have been successfully logged out.")

    return redirect(url_for("index"))


@app.errorhandler(404)
def page_not_found(error):
    return render_template("404.html"), 404


@app.errorhandler(Exception)
def handle_error(error):
    return str(error), 500


@app.after_request
def add_header(response):

    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"

    response.headers["X-Content-Type-Options"] = "nosniff"

    return response


@app.route("/favicon.ico")
def favicon():
    return "", 204


if __name__ == "__main__":
    app.run(debug=True)
