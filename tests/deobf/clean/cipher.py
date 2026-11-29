import base64


class Vigenere:
    def __init__(self, key):
        self.key = key
        self.rounds = 0

    def shift(self, ch, k, sign):
        if not ch.isalpha():
            return ch
        base = ord("A") if ch.isupper() else ord("a")
        return chr((ord(ch) - base + sign * (ord(k.lower()) - ord("a"))) % 26 + base)

    def encrypt(self, text):
        self.rounds += 1
        out = []
        for i, ch in enumerate(text):
            out.append(self.shift(ch, self.key[i % len(self.key)], 1))
        return "".join(out)

    def decrypt(self, text):
        return "".join(self.shift(ch, self.key[i % len(self.key)], -1) for i, ch in enumerate(text))


def main():
    line = input()
    v = Vigenere("lemon")
    enc = v.encrypt(line)
    print(enc)
    print(base64.b64encode(enc.encode()).decode())
    print(v.decrypt(enc) == line, v.rounds)


main()
