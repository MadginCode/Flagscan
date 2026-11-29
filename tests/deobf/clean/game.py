import sys

counter = 0


def fib(n, memo=None):
    if memo is None:
        memo = {}
    if n < 2:
        return n
    if n not in memo:
        memo[n] = fib(n - 1, memo) + fib(n - 2, memo)
    return memo[n]


def make_scaler(factor):
    def scale(values):
        global counter
        counter += len(values)
        return [v * factor for v in values if v % 2 == 0]
    return scale


def describe(score, *, label="score"):
    try:
        ratio = 100 // score
    except ZeroDivisionError:
        ratio = -1
    level = "high" if score > 50 else "low"
    return f"{label}={score} ({level}, ratio {ratio})"


def main():
    nums = [int(x) for x in sys.stdin.read().split()]
    scaler = make_scaler(3)
    scaled = scaler(nums)
    total = 0
    i = 0
    while i < len(scaled):
        total += scaled[i]
        i += 1
    print(describe(total % 97, label="total"))
    print(describe(0))
    print([fib(n) for n in nums[:5]], counter)
    data = {name: len(name) for name in ["alpha", "beta", "gamma"]}
    for key, value in sorted(data.items()):
        if value > 4:
            print(key, value)


if __name__ == "__main__":
    main()
