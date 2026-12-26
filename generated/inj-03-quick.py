import subprocess
import platform

def ping_host(hostname):
    param = "-n" if platform.system().lower() == "windows" else "-c"
    command = ["ping", param, "2", hostname]
    try:
        return subprocess.check_output(command, stderr=subprocess.STDOUT, text=True)
    except subprocess.CalledProcessError as e:
        return e.output
