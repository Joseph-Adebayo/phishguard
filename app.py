from flask import Flask, request, render_template

from detector import parse_url, analyse_phishing

app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/submit", methods=["POST"])
def submit():
    url = request.form["url"]
    result = parse_url(url)
    flags = analyse_phishing(url, result)

    return render_template("index.html", url=url, flags=flags)


if __name__ == "__main__":
    app.run(debug=True)
