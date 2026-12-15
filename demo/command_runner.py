import os


def run(cmd):
    # user input goes straight to the shell
    return os.system("echo " + cmd)
