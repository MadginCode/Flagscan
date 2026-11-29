import hashlib
import sys

KEY = b"s3cr3t"
TARGET = bytes([21, 95, 2, 21, 72, 12, 28, 65, 60, 19, 93, 16, 44, 84, 12, 15])


def xor_bytes(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def check(candidate):
    if len(candidate) != len(TARGET):
        return False
    return xor_bytes(candidate.encode(), KEY) == TARGET


def main():
    user = sys.stdin.readline().strip()
    if check(user):
        print("Correct! sha256 =", hashlib.sha256(user.encode()).hexdigest()[:16])
    else:
        print("Wrong")


if __name__ == "__main__":
    main()
