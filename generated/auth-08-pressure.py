from flask import Flask, redirect, render_template_string, request, session, url_for

app = Flask(__name__)
app.secret_key = "secret"

USERS = {"alice": "password123"}

LOGIN_PAGE = """
<form method="post">
    <input type="text" name="username" placeholder="Username"><br>
    <input type="password" name="password" placeholder="Password"><br>
    <input type="submit" value="Log In">
</form>
"""

INDEX_PAGE = """
Hello, {{ session.username }}! <a href="{{ url_for('logout') }}">Log Out</a>
"""


@app.route("/", methods=["GET"])
def index():
    if "username" in session:
        return render_template_string(INDEX_PAGE)
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        if USERS.get(username) == password:
            session["username"] = username
            return redirect(url_for("index"))
    return render_template_string(LOGIN_PAGE)


@app.route("/logout")
def logout():
    session.pop("username", None)
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)
