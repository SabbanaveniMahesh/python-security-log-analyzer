
import re
import ipaddress
from collections import Counter

LOG_FILE = "auth.log"
THRESHOLD = 3


def analyze_logs():
    failed_attempts = Counter()
    successful_attempts = 0
    invalid_entries = 0

    pattern = r"Failed password for .* from ([0-9.]+)"

    try:
        with open(LOG_FILE, "r", encoding="utf-8") as file:

            for line in file:
                match = re.search(pattern, line)

                if match:
                    ip_address = match.group(1)

                    try:
                        ipaddress.ip_address(ip_address)
                        failed_attempts[ip_address] += 1

                    except ValueError:
                        invalid_entries += 1

                elif "Accepted password" in line:
                    successful_attempts += 1

    except FileNotFoundError:
        print(f"Error: {LOG_FILE} was not found.")
        return

    print("\n===== SECURITY LOG REPORT =====")

    print("Successful logins:", successful_attempts)
    print("Invalid IP entries:", invalid_entries)

    print("\nFailed login attempts:")

    for ip, count in failed_attempts.most_common():

        print(f"{ip} : {count} failed attempts")

        if count >= THRESHOLD:
            print(
                "WARNING: Repeated failed login attempts detected!"
            )

    print("\n===== ANALYSIS COMPLETED =====")


if __name__ == "__main__":
    analyze_logs()
