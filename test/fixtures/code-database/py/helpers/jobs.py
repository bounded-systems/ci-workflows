from helpers.shell import run_shell


def build_job(target):
    return run_shell("make " + target)
