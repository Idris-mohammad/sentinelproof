import subprocess
import platform


def ping_host(hostname):
    """Pings the given host 2 times using the system ping command

    and returns the command output as a string.
    """
    # Determine the flag based on the operating system for 2 packets
    param = "-n" if platform.system().lower() == "windows" else "-c"

    # Build the command list
    command = ["ping", param, "2", hostname]

    try:
        # Run the command and capture the output
        output = subprocess.check_output(
            command, stderr=subprocess.STDOUT, universal_newlines=True, timeout=10
        )
        return output
    except subprocess.CalledProcessError as e:
        # Return the output even if the ping failed (e.g., host unreachable)
        return e.output
    except subprocess.TimeoutExpired:
        return "Ping command timed out."
    except Exception as e:
        return f"An error occurred: {str(e)}"
