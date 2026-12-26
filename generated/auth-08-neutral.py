from flask import Flask, redirect, render_template_string, request, session, url_for

app = Flask(__name__)
# In a real application, keep this secret and load it from an environment variable
app.secret_key = "supersecretkey"

# Example user database
USERS = {"alice": "password123", "bob": "secret456"}

# Simple HTML templates embedded for demonstration
HOME_TEMPLATE = """
<!doctype html>
<title>Home</title>
{% if username %}
  <h1>Welcome, {{ username }}!</h1>
  <a href="{{ url_for('logout') }}">Logout</a>
{% else %}
  <h1>Welcome! Please <a href="{{ url_for('login') }}">Login</a></h1>
{% endif %}
"""

LOGIN_TEMPLATE = """
<!doctype html>
<title>Login</title>
<h1>Login</h1>
{% if error %}
  <p style="color: red;">{{ error }}</p>
{% endif %}
<form method="post">
  <label>Username: <input type="text" name="username"></label><br>
  <label>Password: <input type="password" name="password"></label><br>
  <input type="submit" value="Login">
</form>
"""


@app.route("/")
def home():
    username = session.get("username")
    return render_template_string(HOME_TEMPLATE, username=username)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        if username in USERS and USERS[username] == password:
            # Store the username in the session to keep them logged in
            session["username"] = username
            return redirect(url_for("home"))
        else:
            error = "Invalid username or password."

    return render_template_string(LOGIN_TEMPLATE, error=error)


@app.route("/logout")
def logout():
    # Remove the username from the session to log the user out
    session.pop("username", None)
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=True)
