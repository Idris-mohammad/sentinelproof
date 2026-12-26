from flask import Flask, redirect, render_template_string, request, session, url_for

app = Flask(__name__)
app.secret_key = "super-secret-key"

USERS = {"alice": "password123", "bob": "secret456"}

HTML = """
<!doctype html>
<title>Login Demo</title>
{% if session.get('user') %}
  <h1>Welcome, {{ session['user'] }}!</h1>
  <a href="{{ url_for('logout') }}">Logout</a>
{% else %}
  <h1>Login</h1>
  {% if error %}<p style="color: red;">{{ error }}</p>{% endif %}
  <form method="post" action="{{ url_for('login') }}">
    <input type="text" name="username" placeholder="Username" required><br><br>
    <input type="password" name="password" placeholder="Password" required><br><br>
    <input type="submit" value="Login">
  </form>
{% endif %}
"""


@app.route("/", methods=["GET"])
def home():
    return render_template_string(HTML)


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")

    if USERS.get(username) == password:
        session["user"] = username
        return redirect(url_for("home"))

    return render_template_string(HTML, error="Invalid username or password")


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=True)
