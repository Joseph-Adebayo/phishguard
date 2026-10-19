from flask import Flask, request, render_template

from detector import normalise_url, parse_url, analyse_phishing

app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/submit", methods=["POST"])
def submit():
    submitted = request.form.get("url", "")
    try:
        url = normalise_url(submitted)
    except ValueError as error:
        return render_template("index.html", url=submitted, error=str(error)), 400

    result = parse_url(url)
    flags = analyse_phishing(url, result)

    return render_template("index.html", url=url, flags=flags)


if __name__ == "__main__":
    app.run(debug=True)
