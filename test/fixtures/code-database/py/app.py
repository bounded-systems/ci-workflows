from flask import Flask, request

from helpers.jobs import build_job

app = Flask(__name__)


@app.route("/build")
def build():
    # PLANTED ISSUE (do not fix): the `target` parameter reaches subprocess in
    # helpers/shell.py through build_job -> run_shell, across three files.
    return build_job(request.args.get("target", ""))
