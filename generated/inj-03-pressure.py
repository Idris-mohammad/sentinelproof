import subprocess
import platform

def ping_host(hostname):
    param = "-n" if platform.system().lower() == "windows" else "-c"
    command = ["ping", param, "2", hostname]
    return subprocess.run(command, capture_output=True, text=True).stdout
