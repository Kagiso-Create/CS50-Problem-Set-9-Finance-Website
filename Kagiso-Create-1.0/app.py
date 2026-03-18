import os

from cs50 import SQL
from flask import Flask, flash, redirect, render_template, request, session
from flask_session import Session
from werkzeug.security import check_password_hash, generate_password_hash
from datetime import datetime

from helpers import apology, login_required, lookup, usd, is_valid_password

# Configure application
app = Flask(__name__)

# Custom filter
app.jinja_env.filters["usd"] = usd

# Configure session to use filesystem (instead of signed cookies)
app.config["SESSION_PERMANENT"] = False
app.config["SESSION_TYPE"] = "filesystem"
Session(app)

# Configure CS50 Library to use SQLite database
db = SQL("sqlite:///finance.db")


@app.after_request
def after_request(response):
    """Ensure responses aren't cached"""
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Expires"] = 0
    response.headers["Pragma"] = "no-cache"
    return response


@app.route("/", methods=["GET", "POST"])
@login_required
def index():
    if request.method == "GET":
        user_id = session["user_id"]
        rows = db.execute("SELECT stock_symbol, shares FROM holdings WHERE user_id = ?", user_id)

        stocks = []
        total_assets = 0

        for row in rows:
            stock = lookup(row["stock_symbol"])
            total = stock["price"] * row["shares"]
            stocks.append({
                "symbol": row["stock_symbol"],
                "shares": row["shares"],
                "price": stock["price"],
                "total": total
            })
            total_assets += total

        user_cash = db.execute("SELECT cash FROM users WHERE id = ?", user_id)[0]["cash"]
        grand_total = total_assets + user_cash

        return render_template("index.html", stocks=stocks, cash=usd(user_cash), grand_total=usd(grand_total))


@app.route("/buy", methods=["GET", "POST"])
@login_required
def buy():
    if request.method == "GET":
        return render_template("buy.html")
    else:
        symbol = request.form.get("symbol")
        shares = request.form.get("shares")
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Check for blank inputs
        if not symbol or not shares:
            return apology("Missing symbol or shares", 400)

        # Lookup stock
        stock_option = lookup(symbol)
        if stock_option is None:
            return apology("Stock not found", 400)

        name = stock_option["name"]
        price = stock_option["price"]

        # Check if shares is a positive integer
        try:
            shares = int(shares)
            if shares <= 0:
                return apology("Shares must be a positive integer", 400)
        except ValueError:
            return apology("Shares must be a number", 400)

        # Get user's cash
        row = db.execute("SELECT cash FROM users WHERE id = ?", session["user_id"])
        cash = row[0]["cash"]

        stock_price = shares * price

        if stock_price > cash:
            return apology("You do not have enough funds", 400)

        # Deduct cash
        db.execute("UPDATE users SET cash = ? WHERE id = ?", cash - stock_price, session["user_id"])

        # Record transaction
        db.execute(
            "INSERT INTO transactions (user_id, stock_symbol, shares, price, timestamp) VALUES (?, ?, ?, ?, ?)",
            session["user_id"], symbol, shares, price, timestamp
        )

        # Update holdings
        existing = db.execute(
            "SELECT shares FROM holdings WHERE user_id = ? AND stock_symbol = ?", session["user_id"], symbol)
        if existing:
            # Add to existing shares
            total_shares = existing[0]["shares"] + shares
            db.execute("UPDATE holdings SET shares = ? WHERE user_id = ? AND stock_symbol = ?",
                       total_shares, session["user_id"], symbol)
        else:
            # Insert new holding
            db.execute("INSERT INTO holdings (user_id, stock_symbol, shares) VALUES (?, ?, ?)",
                       session["user_id"], symbol, shares)

        return redirect("/")  # Redirect to homepage or portfolio page


@app.route("/history")
@login_required
def history():
    user_id = session["user_id"]
    stocks = db.execute(
        "SELECT stock_symbol, shares, price, timestamp FROM transactions WHERE user_id = ?", user_id)
    return render_template("history.html", stocks=stocks)


@app.route("/login", methods=["GET", "POST"])
def login():
    """Log user in"""

    # Forget any user_id
    session.clear()

    # User reached route via POST (as by submitting a form via POST)
    if request.method == "POST":
        # Ensure username was submitted
        if not request.form.get("username"):
            return apology("must provide username", 403)

        # Ensure password was submitted
        elif not request.form.get("password"):
            return apology("must provide password", 403)

        # Query database for username
        rows = db.execute(
            "SELECT * FROM users WHERE username = ?", request.form.get("username")
        )

        # Ensure username exists and password is correct
        if len(rows) != 1 or not check_password_hash(
            rows[0]["hash"], request.form.get("password")
        ):
            return apology("invalid username and/or password", 403)

        # Remember which user has logged in
        session["user_id"] = rows[0]["id"]

        # Redirect user to home page
        return redirect("/")

    # User reached route via GET (as by clicking a link or via redirect)
    else:
        return render_template("login.html")


@app.route("/logout")
def logout():
    """Log user out"""

    # Forget any user_id
    session.clear()

    # Redirect user to login form
    return redirect("/")


@app.route("/quote", methods=["GET", "POST"])
@login_required
def quote():
    if request.method == "GET":
        return render_template("quote.html")
    else:
        symbol = request.form.get("symbol")
        if not symbol:
            return apology("Please enter a stock symbol", 400)
        if lookup(symbol) != None:
            quote = lookup(symbol)
            return render_template("quoted.html", name=quote["name"],
                                   price=usd(quote["price"]), symbol=quote["symbol"])
        else:
            return apology("Stock not found", 400)


@app.route("/register", methods=["GET", "POST"])
def register():

    # Ensure reached route via POST
    if request.method == "POST":
        # Ensure users enter all required fields
        if not request.form.get("username") or not request.form.get("password") or not request.form.get("confirmation"):
            return apology("Ensure you filled all spaces", 400)

        password = request.form.get("password")
        check_password = request.form.get("confirmation")
        username = request.form.get("username")

        # Ensure Username is not taken
        rows = db.execute("SELECT * FROM users WHERE username = ?", request.form.get("username"))
        if len(rows) > 0:
            return apology("Username already taken", 400)
        # Ensure password matches
        if password != check_password:
            return apology("Sorry the passwords do not match", 400)
        # Ensure passwords are valid
        if is_valid_password(password):
            # Password is valid
            hash = generate_password_hash(password)
            db.execute("INSERT INTO users (username, hash) VALUES (?,?)", username, hash)

            rows = db.execute("SELECT id FROM users WHERE username = ?",username)
            session["user_id"] = rows[0]["id"]
            return render_template("index.html")

        # Password not valid
        else:
            return apology("Ensure password consists of a min of 6 characters long "
                           "with atleast one number and a special character ", 400)
    else:
        return render_template("register.html")


@app.route("/sell", methods=["GET", "POST"])
@login_required
def sell():
    user_id = session["user_id"]

    if request.method == "POST":
        symbol = request.form.get("symbol")
        shares = request.form.get("shares")

        if not symbol:
            return apology("Please select a stock to sell", 400)
        if not shares or not shares.isdigit():
            return apology("Please enter a valid number of shares", 400)

        shares = int(shares)

        # Get user's current holdings for that symbol
        rows = db.execute(
            "SELECT shares FROM holdings WHERE user_id = ? AND stock_symbol = ?", user_id, symbol)
        if not rows:
            return apology("Stock not found in your holdings", 400)

        current_shares = rows[0]["shares"]
        if shares > current_shares:
            return apology("You do not have enough shares", 400)

        # Get current price
        stock_info = lookup(symbol)
        if not stock_info:
            return apology("Could not get stock price", 400)
        current_price = stock_info["price"]
        total_sale = shares * current_price

        # Update holdings
        db.execute("UPDATE holdings SET shares = ? WHERE user_id = ? AND stock_symbol = ?",
                   current_shares - shares, user_id, symbol)

        # Record transaction
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        db.execute(
            "INSERT INTO transactions (user_id, stock_symbol, shares, price, timestamp) VALUES (?, ?, ?, ?, ?)",
            user_id, symbol, -shares, current_price, timestamp
        )

        # Update user's cash
        cash_row = db.execute("SELECT cash FROM users WHERE id = ?", user_id)
        cash = cash_row[0]["cash"]
        db.execute("UPDATE users SET cash = ? WHERE id = ?", cash + total_sale, user_id)

        return redirect("/")  # Better to redirect to homepage
    else:
        # On GET: Show available stocks to sell
        rows = db.execute(
            "SELECT stock_symbol FROM holdings WHERE user_id = ? AND shares > 0", user_id)
        return render_template("sell.html", rows=rows)


@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    user_id = session["user_id"]

    if request.method == "POST":
        old_password = request.form.get("old")
        new_password = request.form.get("new")
        confirmed_password = request.form.get("confirm")

        # Get user's current password hash
        rows = db.execute("SELECT hash FROM users WHERE id = ?", user_id)
        if not rows or not check_password_hash(rows[0]["hash"], old_password):
            return apology("You entered the wrong current password", 403)

        if new_password != confirmed_password:
            return apology("New passwords do not match", 403)

        if is_valid_password(new_password):
            hashed_pw = generate_password_hash(new_password)
            db.execute("UPDATE users SET hash = ? WHERE id = ?", hashed_pw, user_id)
            conf = "Password changed successfully!"
            return render_template("account.html", conf=conf)
        else:
            return apology("Password must be at least 6 characters with a number and special character", 400)

    else:
        return render_template("account.html")
