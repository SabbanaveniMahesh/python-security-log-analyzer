
import re
from collections import Counter

LOG_FILE = "auth.log"
THRESHOLD = 3


def analyze_logs():
    failed_attempts = Counter()
    successful_attempts = 0

    pattern = r"Failed password for .* from (\d{1,3}(?:\.\d{1,3}){3})"

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        for line in file:
            match = re.search(pattern, line)

            if match:
                ip_address = match.group(1)
                failed_attempts[ip_address] += 1

            elif "Accepted password" in line:
                successful_attempts += 1

    print("\n===== SECURITY LOG REPORT =====")

    print("Successful logins:", successful_attempts)
    print("\nFailed login attempts:")

    for ip, count in failed_attempts.most_common():
        print(f"{ip} : {count} failed attempts")

        if count >= THRESHOLD:
            print("WARNING: Repeated failed login attempts detected!")


if __name__ == "__main__":
    analyze_logs()
